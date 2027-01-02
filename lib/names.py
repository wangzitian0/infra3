"""Deterministic bidirectional name codec derived strictly from facts.yaml."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from lib.ssot import (
    FACTS_PATH,
    NAMES_PATH,
    get_internal_domain,
    get_shared_internal_host,
    load_facts,
)

__all__ = [
    "CODEC_ENVS",
    "VALID_ENVS",
    "build_names_table",
    "decode",
    "encode",
    "encode_instance",
    "main",
    "render_json",
    "validate_codec_bijectivity",
    "validate_names_parity",
]

VALID_ENVS = ("staging", "production")
CODEC_ENVS = ("preview", "staging", "production")
_VERSION_RE = re.compile(r"^v\d+\.\d+\.\d+\Z")
_SLUG_VERSION_RE = re.compile(r"^v\d+-\d+-\d+\Z")


def _env_suffix(env: str, version_slug: str | None = None) -> str:
    if env == "production":
        base = ""
    elif env in ("staging", "preview"):
        base = f"-{env}"
    else:
        raise ValueError(f"unsupported env: {env!r}")
    return f"{base}-{version_slug}" if version_slug else base


def _normalize_version(env: str, version: str | None) -> tuple[str | None, str | None]:
    if version is None:
        if env == "preview":
            raise ValueError("ephemeral 'preview' environment requires an explicit vX.Y.Z version")
        return None, None
    if not isinstance(version, str) or not _VERSION_RE.match(version):
        raise ValueError(f"version must match vX.Y.Z (got {version!r})")
    return version, version.replace(".", "-")


def _s3_host_for(env: str, facts: dict[str, Any]) -> str:
    rustfs = facts["apps"]["rustfs"]
    label = rustfs.get("internal_label") or rustfs["label"]
    internal_domain = get_internal_domain(facts)
    return (
        f"{label}.{internal_domain}"
        if env == "production"
        else f"{label}-staging.{internal_domain}"
    )


def _valid_owners_for(spec: dict[str, Any]) -> set[str]:
    return {"app", *spec.get("stores", ()), *spec.get("parts", ())}


def encode(
    app: str,
    env: str,
    version: str | None,
    kind: str,
    *,
    facts: dict[str, Any] | None = None,
) -> str:
    """Encode (app, env, version, kind) into a single collision-free resource identifier."""
    ref_facts = facts if facts is not None else load_facts(FACTS_PATH)
    apps = ref_facts.get("apps") or {}
    if app not in apps:
        raise ValueError(f"unknown app {app!r}")
    if env not in CODEC_ENVS:
        raise ValueError(f"unknown environment {env!r}; expected one of {CODEC_ENVS}")
    spec = apps[app]
    app_envs = set(spec.get("envs") or ())
    if env == "preview":
        if "staging" not in app_envs:
            raise ValueError(f"app {app!r} does not support preview/staging")
    elif env not in app_envs:
        raise ValueError(f"app {app!r} does not define environment {env!r}")

    ver, v_slug = _normalize_version(env, version)
    suffix = _env_suffix(env, v_slug)
    app_domain = spec.get("domain") or ref_facts["domain"]
    internal_domain = get_internal_domain(ref_facts)
    label = spec["label"]

    if kind == "domain":
        if env == "production" and ver is None and spec.get("bare_prod_domain"):
            return str(app_domain)
        return f"{label}{suffix}.{app_domain}"

    if kind == "internal_host":
        ilabel = spec.get("internal_label")
        if not ilabel:
            raise ValueError(f"app {app!r} does not declare internal_label")
        return f"{ilabel}{suffix}.{internal_domain}"

    if kind == "container":
        return f"{app}-app{suffix}"

    if kind.startswith("store:"):
        store = kind.removeprefix("store:")
        if store not in set(spec.get("stores", ())):
            raise ValueError(f"app {app!r} does not declare store {store!r}")
        return f"{app}-{store}{suffix}"

    if kind.startswith("part:"):
        part = kind.removeprefix("part:")
        if part not in set(spec.get("parts", ())):
            raise ValueError(f"app {app!r} does not declare part {part!r}")
        return f"{app}-{part}{suffix}"

    if kind.startswith("volume:"):
        target = kind.removeprefix("volume:")
        if target not in _valid_owners_for(spec):
            raise ValueError(f"app {app!r} does not declare volume owner {target!r}")
        return f"{app}-{target}-vol{suffix}"

    if kind.startswith("vault_agent:"):
        owner = kind.removeprefix("vault_agent:")
        if owner not in _valid_owners_for(spec):
            raise ValueError(f"app {app!r} does not declare vault_agent owner {owner!r}")
        return f"{app}-{owner}-vault-agent{suffix}"

    if kind.startswith("secret_path:"):
        owner = kind.removeprefix("secret_path:")
        if owner not in _valid_owners_for(spec):
            raise ValueError(f"app {app!r} does not declare secret_path owner {owner!r}")
        return f"{app}/{env}/{ver}/{owner}" if ver else f"{app}/{env}/{owner}"

    if kind == "state_key":
        return (
            f"stacks/30-apps/{env}/{app}/{ver}/terraform.tfstate"
            if ver
            else f"stacks/30-apps/{env}/{app}/terraform.tfstate"
        )

    if kind == "s3_target":
        bucket = spec.get("bucket")
        if not bucket:
            raise ValueError(f"app {app!r} does not declare bucket")
        b_suffix = f"-preview-{v_slug}" if env == "preview" else (f"-{v_slug}" if v_slug else "")
        return f"{_s3_host_for(env, ref_facts)}/{bucket}{b_suffix}"

    if kind == "backup_dir":
        return (
            f"/srv/backup/services/{app}/{env}/{ver}"
            if ver
            else f"/srv/backup/services/{app}/{env}"
        )

    raise ValueError(f"unsupported resource kind: {kind!r}")


def _split_env_and_version_tail(tail: str) -> tuple[str, str | None] | None:
    """Parse '', '-staging', '-preview-v1-2-3', '-staging-v1-2-3', or '-v1-2-3'."""
    if tail == "":
        return "production", None
    if tail == "-staging":
        return "staging", None
    for env in ("preview", "staging"):
        prefix = f"-{env}-"
        if tail.startswith(prefix):
            slug = tail.removeprefix(prefix)
            if _SLUG_VERSION_RE.match(slug):
                return env, "v" + slug[1:].replace("-", ".")
            return None
    if tail.startswith("-v") and _SLUG_VERSION_RE.match(tail[1:]):
        return "production", "v" + tail[2:].replace("-", ".")
    return None


def decode(
    name: str,
    kind: str,
    *,
    facts: dict[str, Any] | None = None,
) -> dict[str, str | None]:
    """Deterministically invert a generated resource name using its kind separator grammar."""
    ref_facts = facts if facts is not None else load_facts(FACTS_PATH)
    apps = ref_facts.get("apps") or {}
    internal_domain = get_internal_domain(ref_facts)
    candidates: list[tuple[str, str, str | None]] = []

    if kind == "domain":
        for app, spec in apps.items():
            app_dom = str(spec.get("domain") or ref_facts["domain"])
            if name == app_dom and spec.get("bare_prod_domain"):
                candidates.append((app, "production", None))
                continue
            dom_suf = f".{app_dom}"
            lbl = str(spec["label"])
            if name.endswith(dom_suf):
                host_part = name[: -len(dom_suf)]
                if host_part.startswith(lbl):
                    parsed = _split_env_and_version_tail(host_part[len(lbl) :])
                    if parsed is not None:
                        candidates.append((app, parsed[0], parsed[1]))

    elif kind == "internal_host":
        dom_suf = f".{internal_domain}"
        if name.endswith(dom_suf):
            host_part = name[: -len(dom_suf)]
            for app, spec in apps.items():
                ilbl = spec.get("internal_label")
                if ilbl and host_part.startswith(str(ilbl)):
                    parsed = _split_env_and_version_tail(host_part[len(str(ilbl)) :])
                    if parsed is not None:
                        candidates.append((app, parsed[0], parsed[1]))

    elif (
        kind == "container"
        or kind.startswith("store:")
        or kind.startswith("part:")
        or kind.startswith("volume:")
        or kind.startswith("vault_agent:")
    ):
        if kind == "container":
            mid = "-app"
        elif kind.startswith("store:"):
            mid = f"-{kind.removeprefix('store:')}"
        elif kind.startswith("part:"):
            mid = f"-{kind.removeprefix('part:')}"
        elif kind.startswith("volume:"):
            mid = f"-{kind.removeprefix('volume:')}-vol"
        else:
            mid = f"-{kind.removeprefix('vault_agent:')}-vault-agent"
        for app in apps:
            prefix = f"{app}{mid}"
            if name.startswith(prefix):
                parsed = _split_env_and_version_tail(name[len(prefix) :])
                if parsed is not None:
                    candidates.append((app, parsed[0], parsed[1]))

    elif kind.startswith("secret_path:"):
        owner = kind.removeprefix("secret_path:")
        parts = name.split("/")
        if len(parts) == 3 and parts[2] == owner:
            candidates.append((parts[0], parts[1], None))
        elif len(parts) == 4 and parts[3] == owner and _VERSION_RE.match(parts[2]):
            candidates.append((parts[0], parts[1], parts[2]))

    elif kind == "state_key":
        parts = name.split("/")
        if (
            len(parts) == 5
            and parts[:2] == ["stacks", "30-apps"]
            and parts[4] == "terraform.tfstate"
        ):
            candidates.append((parts[3], parts[2], None))
        elif (
            len(parts) == 6
            and parts[:2] == ["stacks", "30-apps"]
            and parts[5] == "terraform.tfstate"
            and _VERSION_RE.match(parts[4])
        ):
            candidates.append((parts[3], parts[2], parts[4]))

    elif kind == "s3_target":
        if "/" in name:
            host, bpart = name.split("/", 1)
            for app, spec in apps.items():
                bucket = spec.get("bucket")
                if not bucket or not bpart.startswith(str(bucket)):
                    continue
                tail = bpart[len(str(bucket)) :]
                if tail == "":
                    for env in ("production", "staging"):
                        if host == _s3_host_for(env, ref_facts):
                            candidates.append((app, env, None))
                elif tail.startswith("-preview-") and _SLUG_VERSION_RE.match(
                    tail.removeprefix("-preview-")
                ):
                    slug = tail.removeprefix("-preview-")
                    if host == _s3_host_for("preview", ref_facts):
                        candidates.append((app, "preview", "v" + slug[1:].replace("-", ".")))
                elif tail.startswith("-v") and _SLUG_VERSION_RE.match(tail[1:]):
                    ver = "v" + tail[2:].replace("-", ".")
                    for env in ("production", "staging"):
                        if host == _s3_host_for(env, ref_facts):
                            candidates.append((app, env, ver))

    elif kind == "backup_dir":
        prefix = "/srv/backup/services/"
        if name.startswith(prefix):
            parts = name[len(prefix) :].split("/")
            if len(parts) == 2:
                candidates.append((parts[0], parts[1], None))
            elif len(parts) == 3 and _VERSION_RE.match(parts[2]):
                candidates.append((parts[0], parts[1], parts[2]))
    else:
        raise ValueError(f"unsupported resource kind: {kind!r}")

    matches: list[dict[str, str | None]] = []
    for app, env, ver in candidates:
        try:
            reencoded = encode(app, env, ver, kind, facts=ref_facts)
        except ValueError:
            continue
        if reencoded == name:
            matches.append({"app": app, "env": env, "version": ver, "kind": kind})
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise ValueError(f"ambiguous generated name {name!r} for kind {kind!r}: {matches}")
    raise KeyError(f"unknown generated name {name!r} for kind {kind!r}")


def _public_files(env: str, facts: dict[str, Any]) -> str | None:
    """The address that a signed file link names: none until the object store has a route that asks
    for no sign-in, so that no app signs a link that nobody can open. Staging routes always ask."""
    store = facts["apps"].get("rustfs") or {}
    if env != "production" or store.get("access") != "public":
        return None
    if f"rustfs:{env}" not in (facts.get("public_routes") or ()):
        return None
    return f"https://{encode('rustfs', env, None, 'domain', facts=facts)}"


def encode_instance(app: str, env: str, facts: dict[str, Any]) -> dict[str, Any]:
    """Encode all resident unversioned names for an (app, env) instance via encode()."""
    if env not in VALID_ENVS:
        raise ValueError(f"unknown environment {env!r}; expected one of {VALID_ENVS}")
    spec = facts["apps"][app]
    if env not in spec["envs"]:
        raise ValueError(f"app {app!r} does not define environment {env!r}")

    machine = (spec.get("at") or {}).get(env) or facts["envs"][env]["at"]
    internal_host = (
        encode(app, env, None, "internal_host", facts=facts)
        if spec.get("internal_label")
        else None
    )
    store_containers = {
        store: encode(app, env, None, f"store:{store}", facts=facts)
        for store in spec.get("stores", ())
    }
    part_containers = {
        part: encode(app, env, None, f"part:{part}", facts=facts)
        for part in spec.get("parts", ())
    }
    vault_agents = {"app": encode(app, env, None, "vault_agent:app", facts=facts)}
    secret_paths = {"app": encode(app, env, None, "secret_path:app", facts=facts)}
    for store in store_containers:
        vault_agents[store] = encode(app, env, None, f"vault_agent:{store}", facts=facts)
        secret_paths[store] = encode(app, env, None, f"secret_path:{store}", facts=facts)
    for part in part_containers:
        vault_agents[part] = encode(app, env, None, f"vault_agent:{part}", facts=facts)
        secret_paths[part] = encode(app, env, None, f"secret_path:{part}", facts=facts)

    s3_target = (
        encode(app, env, None, "s3_target", facts=facts) if spec.get("bucket") else None
    )
    backup_dir = encode(app, env, None, "backup_dir", facts=facts)

    return {
        "app": app,
        "env": env,
        "machine": machine,
        "domain": encode(app, env, None, "domain", facts=facts),
        "internal_host": internal_host,
        "container": encode(app, env, None, "container", facts=facts),
        "store_containers": store_containers,
        "part_containers": part_containers,
        "vault_agents": vault_agents,
        "secret_paths": secret_paths,
        "s3_target": s3_target,
        "s3_public_endpoint": _public_files(env, facts) if s3_target else None,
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


def _reject_slashes(label: str, value: str) -> None:
    if "/" in value:
        raise ValueError(f"{label} must not contain '/': {value!r}")


def _validate_fact_slugs(facts: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    for sec in ("apps", "shared"):
        for name, spec in (facts.get(sec) or {}).items():
            try:
                _reject_slashes(f"{sec} key", str(name))
            except ValueError as exc:
                errs.append(str(exc))
            if not isinstance(spec, dict):
                continue
            for field in ("label", "internal_label", "public_label", "ingest_label"):
                raw = spec.get(field)
                if raw is not None:
                    try:
                        _reject_slashes(f"{sec}.{name}.{field}", str(raw))
                    except ValueError as exc:
                        errs.append(str(exc))
            for list_field in ("stores", "parts"):
                for item in spec.get(list_field) or ():
                    try:
                        _reject_slashes(f"{sec}.{name}.{list_field}", str(item))
                    except ValueError as exc:
                        errs.append(str(exc))
    return errs


def build_names_table(facts: dict[str, Any]) -> dict[str, Any]:
    """Generate the forward instance map and collision-free reverse lookup table."""
    slug_errs = _validate_fact_slugs(facts)
    if slug_errs:
        raise ValueError(f"invalid name slug(s): {slug_errs}")
    instances: dict[str, dict[str, Any]] = {}
    reverse: dict[str, dict[str, str]] = {}

    for app, spec in facts["apps"].items():
        for env in spec["envs"]:
            key = f"{app}:{env}"
            entry = encode_instance(app, env, facts)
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
        phost = None
        if public_label:
            phost = f"{public_label}.{spec.get('domain') or base_domain}"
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
        ingest_label = spec.get("ingest_label")
        ihost_pub = None
        if ingest_label:
            ihost_pub = f"{ingest_label}.{spec.get('domain') or base_domain}"
            if ihost_pub in reverse:
                raise ValueError(
                    f"shared service {name!r} ingest host {ihost_pub!r} "
                    f"collides with {reverse[ihost_pub]}"
                )
            if ihost_pub in seen_shared_public:
                raise ValueError(
                    f"duplicate shared public host {ihost_pub!r}: "
                    f"{seen_shared_public[ihost_pub]} vs {name}"
                )
            seen_shared_public[ihost_pub] = name
        entry = {
            "at": spec["at"],
            "port": spec["port"],
            "internal_host": ihost,
            "public_label": public_label,
            "public_host": phost,
        }
        if ingest_label:
            entry["ingest_label"] = ingest_label
            entry["ingest_host"] = ihost_pub
        if name == "otlp":
            # Where a browser sends its traces, once the route is open.
            is_open = ingest_label and f"{name}:ingest" in (facts.get("public_routes") or ())
            entry["browser_endpoint"] = f"https://{ihost_pub}" if is_open else None
        shared[name] = entry
    return {
        "meta": {
            "generated_by": "python3 -m lib.names --generate",
            "do_not_edit": True,
        },
        # Whom an app takes a visitor's address from: Traefik, and the tunnel in front of it.
        "proxies": f"dokploy-traefik,gateway00.{get_internal_domain(facts)}",
        "shared": shared,
        "instances": instances,
        "reverse": dict(sorted(reverse.items())),
    }


def render_json(table: dict[str, Any]) -> str:
    return json.dumps(table, indent=2, sort_keys=False) + "\n"


def _all_kinds_for_app(spec: dict[str, Any]) -> list[str]:
    kinds = ["domain", "container", "state_key", "backup_dir"]
    if spec.get("internal_label"):
        kinds.append("internal_host")
    if spec.get("bucket"):
        kinds.append("s3_target")
    stores = list(spec.get("stores", ()))
    parts = list(spec.get("parts", ()))
    owners = ["app", *stores, *parts]
    for store in stores:
        kinds.append(f"store:{store}")
    for part in parts:
        kinds.append(f"part:{part}")
    for owner in owners:
        kinds.append(f"volume:{owner}")
        kinds.append(f"vault_agent:{owner}")
        kinds.append(f"secret_path:{owner}")
    return kinds


def validate_codec_bijectivity(facts: dict[str, Any]) -> list[str]:
    """Verify collision-freedom and decode(encode(...)) invertibility across all 11 kinds/envs."""
    seen: dict[str, tuple[str, str, str | None, str]] = {}
    errs: list[str] = _validate_fact_slugs(facts)
    base_domain = facts["domain"]
    for sname, sspec in (facts.get("shared") or {}).items():
        if not isinstance(sspec, dict):
            continue
        ihost = get_shared_internal_host(sname, sspec, facts)
        scoord = (f"shared:{sname}", "shared", None, "internal_host")
        if ihost in seen:
            errs.append(f"codec collision for {ihost!r}: {seen[ihost]} vs {scoord}")
        else:
            seen[ihost] = scoord
        plabel = sspec.get("public_label")
        if plabel:
            phost = f"{plabel}.{sspec.get('domain') or base_domain}"
            pcoord = (f"shared:{sname}", "shared", None, "domain")
            if phost in seen:
                errs.append(f"codec collision for {phost!r}: {seen[phost]} vs {pcoord}")
            else:
                seen[phost] = pcoord
        ilabel = sspec.get("ingest_label")
        if ilabel:
            ihost_pub = f"{ilabel}.{sspec.get('domain') or base_domain}"
            icoord = (f"shared:{sname}", "shared:ingest", None, "domain")
            if ihost_pub in seen:
                errs.append(f"codec collision for {ihost_pub!r}: {seen[ihost_pub]} vs {icoord}")
            else:
                seen[ihost_pub] = icoord
    for app, spec in (facts.get("apps") or {}).items():
        if not isinstance(spec, dict):
            continue
        app_envs = set(spec.get("envs") or ())
        envs = [
            e for e in CODEC_ENVS if e in app_envs or (e == "preview" and "staging" in app_envs)
        ]
        kinds = _all_kinds_for_app(spec)
        for env in envs:
            versions: tuple[str | None, ...] = ("v0.0.0",) if env == "preview" else (None, "v0.0.0")
            for ver in versions:
                for kind in kinds:
                    coord = (app, env, ver, kind)
                    try:
                        val = encode(app, env, ver, kind, facts=facts)
                    except ValueError as exc:
                        errs.append(f"encode{coord} failed: {exc}")
                        continue
                    if val in seen and seen[val] != coord:
                        errs.append(f"codec collision for {val!r}: {seen[val]} vs {coord}")
                        continue
                    seen[val] = coord
                    try:
                        dec = decode(val, kind, facts=facts)
                    except (KeyError, ValueError) as exc:
                        errs.append(f"decode({val!r}, {kind!r}) failed: {exc}")
                        continue
                    exp = {"app": app, "env": env, "version": ver, "kind": kind}
                    if dec != exp:
                        errs.append(f"round-trip mismatch for {val!r}: got {dec}, expected {exp}")
    return errs


def validate_names_parity(facts: dict[str, Any], names_path: Path = NAMES_PATH) -> list[str]:
    if not names_path.is_file():
        return [f"missing {names_path}; run python3 -m lib.names --generate"]
    expected = render_json(build_names_table(facts))
    errs: list[str] = []
    if names_path.read_text(encoding="utf-8") != expected:
        errs.append(f"{names_path} differs from generated output of facts.yaml")
    errs.extend(validate_codec_bijectivity(facts))
    return errs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--generate", action="store_true", help="Write names.json from facts.yaml")
    mode.add_argument("--check", action="store_true", help="Verify names.json matches facts.yaml")
    parser.add_argument("--facts", type=Path, default=FACTS_PATH)
    parser.add_argument("--names", type=Path, default=NAMES_PATH)
    args = parser.parse_args(argv)

    facts = load_facts(args.facts)
    table = build_names_table(facts)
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
        if decode(name, coord["kind"], facts=facts) != {**coord, "version": None}:
            print(f"ERROR: round-trip failed for {name!r}", file=sys.stderr)
            return 1
    bij_errs = validate_codec_bijectivity(facts)
    if bij_errs:
        for err in bij_errs:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"names OK: {len(table['instances'])} instances, "
        f"{len(table['reverse'])} unique invertible names"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
