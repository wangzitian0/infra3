#!/usr/bin/env python3
"""Read GitHub settings with `gh` (read only) and record them in laws/live_facts.json."""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

OUT = Path(__file__).resolve().parents[1] / "laws" / "live_facts.json"
OWNER = "wangzitian0"
REPO = f"repos/{OWNER}/infra3"
REQUIRED_MAIN_CHECKS = frozenset({"ci", "iac_gate"})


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


def main() -> int:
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
    today = datetime.now(UTC).date().isoformat()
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
