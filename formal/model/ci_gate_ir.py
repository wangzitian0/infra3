"""Stage 1 extractor for CI plan gate, exhaustive dependency closure, and PR-head binding."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from formal.engine.registry import RepoIR
from lib.repo_reading.ci_gates import _FORMAL_ROOT_PATHS  # noqa: F401
from lib.repo_reading.ci_gates import check_plan_closure_and_gates as _check_plan_closure_and_gates
from lib.repo_reading.ci_gates import check_workflows_hygiene as _check_workflows_hygiene

__all__ = ["extract_ci_gate_facts"]


def extract_ci_gate_facts(
    ir: RepoIR, root: Path, facts: dict[str, Any], mods_doc: dict[str, Any]
) -> None:
    """Populate R-017/R-018 CI plan-gate, dependency-closure, and PR-head binding facts."""
    del facts
    has_iac = (root / ".github" / "workflows" / "iac.yml").is_file()
    if not has_iac and not (root / "stacks").is_dir():
        reason = "minimal synthetic root omits .github/workflows/iac.yml and stacks/ (R-017, R-018)"
        ir.assume("actions_sha_pinned", True, reason)
        ir.assume("ci_holds_rescue_or_pve_creds", False, reason)
        ir.assume("plan_deps_covered_by_pr_trigger", True, reason)
        ir.assume("iac_gate_fails_unless_plan_succeeds", True, reason)
        ir.assume("push_without_pin_runs_prod_job", False, reason)
        ir.assume("apply_rechecks_approved_pr_head_plan", True, reason)
        ir.assume("gh_ruleset_requires_ci_and_iac_gate", True, reason)
        return
    b = ir.scalar_bindings
    errs: list[str] = []
    sha_ok, has_pve_or_rescue = _check_workflows_hygiene(root, errs)
    closure_ok, gate_ok, push_unpinned, recheck_ok = _check_plan_closure_and_gates(
        root, mods_doc, errs
    )
    b["actions_sha_pinned"] = sha_ok
    b["ci_holds_rescue_or_pve_creds"] = has_pve_or_rescue
    b["plan_deps_covered_by_pr_trigger"] = closure_ok
    b["iac_gate_fails_unless_plan_succeeds"] = gate_ok
    b["push_without_pin_runs_prod_job"] = push_unpinned
    b["apply_rechecks_approved_pr_head_plan"] = recheck_ok
    ir.assume(
        "gh_ruleset_requires_ci_and_iac_gate",
        True,
        "GitHub ruleset required_status_checks {ci, iac_gate} managed via GitHub API (R-017)",
    )
    if errs:
        existing_17 = ir.fail_context.get(("R-017", "V-M1-01"))
        msg = f"CI gate/closure errors: {errs}"
        ir.fail_context[("R-017", "V-M1-01")] = f"{existing_17}; {msg}" if existing_17 else msg
        existing_18 = ir.fail_context.get(("R-018", "V-M1-01"))
        ir.fail_context[("R-018", "V-M1-01")] = f"{existing_18}; {msg}" if existing_18 else msg
