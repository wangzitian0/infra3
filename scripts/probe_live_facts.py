#!/usr/bin/env python3
"""Read GitHub settings with `gh` (read only) and record them in formal/pinned/live_facts.json."""

from __future__ import annotations

import argparse
import copy
import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "formal" / "pinned" / "live_facts.json"
OWNER = "wangzitian0"
OWNER_USER_ID = 8103666
REPO = f"repos/{OWNER}/infra3"
REQUIRED_MAIN_CHECKS = frozenset({"ci", "iac_gate"})


def gh(path: str) -> Any:
    done = subprocess.run(["gh", "api", path], capture_output=True, text=True, check=True)
    return json.loads(done.stdout)


def _is_active_default_branch_ruleset(rs: Any) -> bool:
    if not isinstance(rs, dict) or rs.get("enforcement") != "active":
        return False
    ref_name = (rs.get("conditions") or {}).get("ref_name")
    if not isinstance(ref_name, dict):
        return False
    return "~DEFAULT_BRANCH" in (ref_name.get("include") or ()) and not ref_name.get("exclude")


def main_requires_codeowner(rulesets: list[dict[str, Any]]) -> bool:
    return any(
        isinstance(rule, dict)
        and rule.get("type") == "pull_request"
        and isinstance(rule.get("parameters"), dict)
        and rule["parameters"].get("require_code_owner_review") is True
        for rs in rulesets
        if _is_active_default_branch_ruleset(rs)
        for rule in (rs.get("rules") or ())
    )


def main_requires_checks(
    rulesets: list[dict[str, Any]], expected: frozenset[str] = REQUIRED_MAIN_CHECKS
) -> bool:
    found = {
        chk["context"]
        for rs in rulesets
        if _is_active_default_branch_ruleset(rs)
        for rule in (rs.get("rules") or ())
        if isinstance(rule, dict)
        and rule.get("type") == "required_status_checks"
        and isinstance(rule.get("parameters"), dict)
        for chk in (rule["parameters"].get("required_status_checks") or ())
        if isinstance(chk, dict) and isinstance(chk.get("context"), str)
    }
    return expected <= found


def main_grants_admin_bypass(rulesets: list[dict[str, Any]]) -> bool:
    return any(
        isinstance(actor, dict)
        and actor.get("bypass_mode") in {"always", "pull_request"}
        and (
            (actor.get("actor_type") == "RepositoryRole" and actor.get("actor_id") == 5)
            or (actor.get("actor_type") == "User" and actor.get("actor_id") == OWNER_USER_ID)
        )
        for rs in rulesets
        if _is_active_default_branch_ruleset(rs)
        for actor in (rs.get("bypass_actors") or ())
    )


def production_locked_to_owner_on_main(
    _env: dict[str, Any] | None,
    policies: dict[str, Any],
    rulesets: list[dict[str, Any]] | None = None,
) -> bool:
    branches = [(p["type"], p["name"]) for p in policies["branch_policies"]]
    if branches != [("branch", "main")]:
        return False
    return rulesets is not None and main_requires_codeowner(rulesets)


def _load_existing_live_facts(path: Path) -> dict[str, Any] | None:
    """Load an existing live_facts JSON file, failing loudly if it is corrupt."""
    if not path.is_file():
        return None
    raw = path.read_text("utf-8")
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Corrupt JSON in {path}: {exc}") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"Expected JSON object in {path}, got {type(doc).__name__}")
    if "facts" in doc and not isinstance(doc["facts"], dict):
        raise ValueError(
            f"Expected 'facts' object in {path}, got {type(doc['facts']).__name__}"
        )
    return doc


def merge_live_facts(
    existing_doc: dict[str, Any] | None,
    new_readings: dict[str, tuple[Any, str]],
    observed_on: str,
) -> dict[str, Any]:
    """Merge newly probed readings into an existing live_facts document without dropping others."""
    raw_facts = existing_doc.get("facts") if isinstance(existing_doc, dict) else None
    merged_facts: dict[str, Any] = (
        copy.deepcopy(raw_facts) if isinstance(raw_facts, dict) else {}
    )
    for name, (value, source) in new_readings.items():
        merged_facts[name] = {
            "value": value,
            "observed_on": observed_on,
            "source": source,
        }
    return {"schema_version": 1, "facts": merged_facts}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args(argv)
    today = datetime.now(UTC).date().isoformat()
    existing_doc = _load_existing_live_facts(OUT)
    env = f"{REPO}/environments/production"
    rulesets = [gh(f"{REPO}/rulesets/{rs['id']}") for rs in gh(f"{REPO}/rulesets")]
    readings = {
        "gh_prod_env_requires_owner_on_main": (
            production_locked_to_owner_on_main(
                {}, gh(f"{env}/deployment-branch-policies"), rulesets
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
    merged = merge_live_facts(existing_doc, readings, today)
    OUT.write_text(json.dumps(merged, indent=2) + "\n", "utf-8")
    for name in readings:
        print(f"{name} = {merged['facts'][name]['value']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
