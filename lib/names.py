"""Deterministic bidirectional name codec derived strictly from facts.yaml."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml

from lib.ssot import get_internal_domain, get_shared_internal_host

REPO_ROOT = Path(__file__).resolve().parents[1]
FACTS_PATH = REPO_ROOT / "facts.yaml"
NAMES_PATH = REPO_ROOT / "names.json"
VALID_ENVS = ("preview", "staging", "production")


def load_facts(path: Path = FACTS_PATH) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must parse to a YAML mapping")
    return data


def _env_suffix(env: str) -> str:
    if env == "production":
        return ""
    if env == "staging":
        return "-staging"
    if env == "preview":
        return "-preview"
    raise ValueError(f"unsupported env: {env!r}")


def _s3_host_for(app: str, env: str, facts: dict[str, Any]) -> str:
    rustfs = facts["apps"]["rustfs"]
    label = rustfs.get("internal_label") or rustfs["label"]
    internal_domain = get_internal_domain(facts)
    if env == "preview":
        return f"{app.replace('_', '-')}-s3-preview.{internal_domain}"
    return (
        f"{label}.{internal_domain}"
        if env == "production"
        else f"{label}-staging.{internal_domain}"
    )


def encode(app: str, env: str, facts: dict[str, Any]) -> dict[str, Any]:
    """Encode an (app, env) coordinate into all derived runtime/infra names."""
    if env not in VALID_ENVS:
        raise ValueError(f"unknown environment {env!r}; expected one of {VALID_ENVS}")
    spec = facts["apps"][app]
    if env not in spec["envs"]:
        raise ValueError(f"app {app!r} does not define environment {env!r}")

    suffix = _env_suffix(env)
    app_domain = spec.get("domain") or facts["domain"]
    internal_domain = get_internal_domain(facts)
    label = spec["label"]
    if env == "production" and spec.get("bare_prod_domain"):
        domain = app_domain
    else:
        domain = f"{label}{suffix}.{app_domain}"
    machine = (spec.get("at") or {}).get(env) or facts["envs"][env]["at"]

    internal_host = None
    if spec.get("internal_label"):
        internal_host = f"{spec['internal_label']}{suffix}.{internal_domain}"

    store_containers = (
        {store: f"{app}-{store}{suffix}" for store in spec.get("stores", ())}
        if env != "preview"
        else {}
    )
    part_containers = {part: f"{app}-{part}{suffix}" for part in spec.get("parts", ())}
    vault_agents = {"app": f"{app}-app-vault-agent{suffix}"}
    secret_paths = {"app": f"{app}/{env}/app"}
    for store in store_containers:
        vault_agents[store] = f"{app}-{store}-vault-agent{suffix}"
        secret_paths[store] = f"{app}/{env}/{store}"
    for part in part_containers:
        vault_agents[part] = f"{app}-{part}-vault-agent{suffix}"
        secret_paths[part] = f"{app}/{env}/{part}"

    s3_target = None
    if spec.get("bucket"):
        s3_target = f"{_s3_host_for(app, env, facts)}/{spec['bucket']}"

    backup_dir = f"/srv/backup/services/{app}/{env}" if env != "preview" else None

    return {
        "app": app,
        "env": env,
        "machine": machine,
        "domain": domain,
        "internal_host": internal_host,
        "container": f"{app}-app{suffix}",
        "store_containers": store_containers,
        "part_containers": part_containers,
        "vault_agents": vault_agents,
        "secret_paths": secret_paths,
        "s3_target": s3_target,
        "backup_dir": backup_dir,
    }


def _register(
    reverse: dict[str, dict[str, str]],
    value: str,
    app: str,
    env: str,
    kind: str,
) -> None:
    coord = {"app": app, "env": env, "kind": kind}
    if value in reverse:
        raise ValueError(f"name collision for {value!r}: {reverse[value]} vs {coord}")
    reverse[value] = coord


def build_names_table(facts: dict[str, Any]) -> dict[str, Any]:
    """Generate the forward instance map and collision-free reverse lookup table."""
    instances: dict[str, dict[str, Any]] = {}
    reverse: dict[str, dict[str, str]] = {}

    for app, spec in facts["apps"].items():
        for env in spec["envs"]:
            key = f"{app}:{env}"
            entry = encode(app, env, facts)
            instances[key] = entry
            _register(reverse, entry["domain"], app, env, "domain")
            if entry["internal_host"]:
                _register(reverse, entry["internal_host"], app, env, "internal_host")
            _register(reverse, entry["container"], app, env, "container")
            for store, cname in entry["store_containers"].items():
                _register(reverse, cname, app, env, f"store:{store}")
            for part, cname in entry["part_containers"].items():
                _register(reverse, cname, app, env, f"part:{part}")
            for owner, cname in entry["vault_agents"].items():
                _register(reverse, cname, app, env, f"vault_agent:{owner}")
            for owner, spath in entry["secret_paths"].items():
                _register(reverse, spath, app, env, f"secret_path:{owner}")
            if entry["s3_target"]:
                _register(reverse, entry["s3_target"], app, env, "s3_target")
            if entry["backup_dir"]:
                _register(reverse, entry["backup_dir"], app, env, "backup_dir")

    shared = {}
    seen_shared_internal: dict[str, str] = {}
    seen_shared_public: dict[str, str] = {}
    base_domain = facts["domain"]
    for name, spec in facts.get("shared", {}).items():
        ihost = get_shared_internal_host(name, spec, facts)
        if ihost in reverse:
            raise ValueError(
                f"shared service {name!r} internal_host {ihost!r} collides with {reverse[ihost]}"
            )
        if ihost in seen_shared_internal:
            raise ValueError(
                f"duplicate shared internal_host {ihost!r}: {seen_shared_internal[ihost]} vs {name}"
            )
        seen_shared_internal[ihost] = name
        public_label = spec.get("public_label")
        if public_label:
            phost = f"{public_label}.{base_domain}"
            if phost in reverse:
                raise ValueError(
                    f"shared service {name!r} public host {phost!r} collides with {reverse[phost]}"
                )
            if phost in seen_shared_public:
                raise ValueError(
                    f"duplicate shared public host {phost!r}: "
                    f"{seen_shared_public[phost]} vs {name}"
                )
            seen_shared_public[phost] = name
        shared[name] = {
            "at": spec["at"],
            "port": spec["port"],
            "internal_host": ihost,
            "public_label": public_label,
        }
    return {
        "meta": {
            "generated_by": "python3 -m lib.names --generate",
            "do_not_edit": True,
        },
        "shared": shared,
        "instances": instances,
        "reverse": dict(sorted(reverse.items())),
    }


def decode(name: str, table: dict[str, Any]) -> dict[str, str]:
    """Decode any invertible generated name back to its (app, env, kind) coordinate."""
    if name not in table["reverse"]:
        raise KeyError(f"unknown generated name: {name!r}")
    return table["reverse"][name]


def render_json(table: dict[str, Any]) -> str:
    return json.dumps(table, indent=2, sort_keys=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--generate", action="store_true", help="Write names.json from facts.yaml")
    mode.add_argument("--check", action="store_true", help="Verify names.json matches facts.yaml")
    parser.add_argument("--facts", type=Path, default=FACTS_PATH)
    parser.add_argument("--names", type=Path, default=NAMES_PATH)
    args = parser.parse_args(argv)

    table = build_names_table(load_facts(args.facts))
    rendered = render_json(table)

    if args.generate:
        args.names.write_text(rendered, encoding="utf-8")
        print(
            f"generated {args.names}: {len(table['instances'])} instances, "
            f"{len(table['reverse'])} invertible names"
        )
        return 0

    if not args.names.is_file():
        print(
            f"ERROR: {args.names} does not exist; run python3 -m lib.names --generate",
            file=sys.stderr,
        )
        return 1

    actual = args.names.read_text(encoding="utf-8")
    if actual != rendered:
        print(
            f"ERROR: {args.names} is out of date with {args.facts}; "
            "run python3 -m lib.names --generate",
            file=sys.stderr,
        )
        return 1

    for name, coord in table["reverse"].items():
        if decode(name, table) != coord:
            print(f"ERROR: round-trip failed for {name!r}", file=sys.stderr)
            return 1

    print(
        f"names OK: {len(table['instances'])} instances, "
        f"{len(table['reverse'])} unique invertible names"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
