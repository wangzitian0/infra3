#!/usr/bin/env python3
"""Read GitHub settings with `gh` (read only) and record them in laws/live_facts.json."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "laws" / "live_facts.json"
ENV_KEYS_OUT = ROOT / "laws" / "live_env_keys.json"
OWNER = "wangzitian0"
REPO = f"repos/{OWNER}/infra3"
REQUIRED_MAIN_CHECKS = frozenset({"ci", "iac_gate"})
GH_ENVS = ("production", "production-plan", "staging", "preview", "watchdog")


def gh(path: str) -> Any:
    done = subprocess.run(["gh", "api", path], capture_output=True, text=True, check=True)
    return json.loads(done.stdout)


def main_requires_codeowner(rulesets: list[dict[str, Any]]) -> bool:
    return any(
        rs["enforcement"] == "active"
        and "~DEFAULT_BRANCH" in rs["conditions"]["ref_name"]["include"]
        and not rs["conditions"]["ref_name"]["exclude"]
        and rule["type"] == "pull_request"
        and rule["parameters"]["require_code_owner_review"] is True
        for rs in rulesets
        for rule in rs["rules"]
    )


def main_requires_checks(
    rulesets: list[dict[str, Any]], expected: frozenset[str] = REQUIRED_MAIN_CHECKS
) -> bool:
    found = {
        chk["context"]
        for rs in rulesets
        if rs["enforcement"] == "active"
        and "~DEFAULT_BRANCH" in rs["conditions"]["ref_name"]["include"]
        and not rs["conditions"]["ref_name"]["exclude"]
        for rule in rs["rules"]
        if rule["type"] == "required_status_checks"
        for chk in rule["parameters"]["required_status_checks"]
    }
    return expected <= found


def production_locked_to_owner_on_main(
    env: dict[str, Any],
    policies: dict[str, Any],
    rulesets: list[dict[str, Any]] | None = None,
) -> bool:
    del env
    branches = [(p["type"], p["name"]) for p in policies["branch_policies"]]
    if branches != [("branch", "main")]:
        return False
    if rulesets is not None:
        return main_requires_codeowner(rulesets)
    return False


def probe_gh_env_secret_names() -> dict[str, list[str]]:
    """Query GitHub Environment secret names only (zero values) across GH_ENVS."""
    result: dict[str, list[str]] = {}
    for env_name in sorted(GH_ENVS):
        try:
            data = gh(f"{REPO}/environments/{env_name}/secrets?per_page=100")
        except subprocess.CalledProcessError as exc:
            if "404" in (exc.stderr or "") or "Not Found" in (exc.stderr or ""):
                result[env_name] = []
                continue
            raise
        names = sorted(
            {str(s["name"]) for s in (data.get("secrets") or ()) if isinstance(s, dict)}
        )
        result[env_name] = names
    return result


def write_env_keys(today: str, root: Path = ROOT, out: Path = ENV_KEYS_OUT) -> dict[str, list[str]]:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from lib.formal.env_ir import extract_wf_secret_refs

    gh_secrets = probe_gh_env_secret_names()
    env_lines = ",\n".join(
        f"    {json.dumps(env)}: {json.dumps(names)}" for env, names in sorted(gh_secrets.items())
    )
    out.write_text(
        "{\n"
        '  "schema_version": 1,\n'
        f'  "observed_on": {json.dumps(today)},\n'
        '  "source": "GitHub API: environments/*/secrets names only (zero values)",\n'
        '  "github_environment_secrets": {\n'
        f"{env_lines}\n"
        "  }\n"
        "}\n",
        "utf-8",
    )
    refs, _fallbacks = extract_wf_secret_refs(root / ".github" / "workflows")
    orphans = sorted(
        f"{env}:{name}"
        for env, names in gh_secrets.items()
        for name in set(names) - refs.get(env, set())
    )
    unpopulated = sorted(
        f"{env}:{name}"
        for env, rnames in refs.items()
        if env in gh_secrets
        for name in set(rnames) - set(gh_secrets[env]) - {"STATE_ENCRYPTION_KEY"}
    )
    print(f"env_keys_out = {out.relative_to(ROOT) if out.is_relative_to(ROOT) else out}")
    print(f"gh_env_orphans ({len(orphans)}) = {orphans}")
    print(f"wf_unpopulated_secrets ({len(unpopulated)}) = {unpopulated}")
    return gh_secrets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-keys-only", action="store_true")
    args = parser.parse_args(argv)
    today = datetime.now(UTC).date().isoformat()
    write_env_keys(today)
    if args.env_keys_only:
        return 0
    env = f"{REPO}/environments/production"
    rulesets = [gh(f"{REPO}/rulesets/{rs['id']}") for rs in gh(f"{REPO}/rulesets")]
    readings = {
        "gh_prod_env_requires_owner_on_main": (
            production_locked_to_owner_on_main(
                gh(env), gh(f"{env}/deployment-branch-policies"), rulesets
            ),
            "GitHub API: environments/production branch policy + main ruleset CODEOWNERS",
        ),
        "repo_secrets_hold_prod_creds": (
            gh(f"{REPO}/actions/secrets")["total_count"] > 0,
            "GitHub API: actions/secrets; any repository-level secret counts",
        ),
        "ruleset_requires_codeowner": (
            main_requires_codeowner(rulesets),
            "GitHub API: rulesets",
        ),
        "gh_ruleset_requires_ci_and_iac_gate": (
            main_requires_checks(rulesets),
            "GitHub API: rulesets required_status_checks (ci, iac_gate)",
        ),
    }
    facts = {
        name: {"value": value, "observed_on": today, "source": source}
        for name, (value, source) in readings.items()
    }
    OUT.write_text(json.dumps({"schema_version": 1, "facts": facts}, indent=2) + "\n", "utf-8")
    for name, fact in facts.items():
        print(f"{name} = {fact['value']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
