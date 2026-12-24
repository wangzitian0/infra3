"""Sovereignty, public-repo trust root, runner retirement, and promotion laws."""

from __future__ import annotations

import z3

from lib.formal.registry import register_gate_b, register_predicate
from lib.formal.world import RepoCheckContext, SymbolicWorld, build_world
from lib.ssot import REPO_ROOT
from lib.validate import validate_production_json, validate_public_hygiene, validate_workflows


@register_predicate("r001_sovereignty")
def r001_sovereignty(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        z3.Not(w.owner_creds_on_servers),
        w.ai_holds_infra_custody,
        z3.Not(w.bot_holds_ai_or_prod_creds),
        w.prod_and_laws_require_owner_approval,
        w.owner_can_self_merge,
    )


@register_predicate("r007_no_pool_runner")
def r007_no_pool_runner(w: SymbolicWorld) -> z3.BoolRef:
    return z3.Not(w.pool_ci_runner_present)


@register_predicate("r017_public_repo_trust_root")
def r017_public_repo_trust_root(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        w.collaborators_only_pr,
        w.external_wf_approval_required,
        w.public_hygiene_clean,
        w.actions_sha_pinned,
        z3.Not(w.ai_can_weaken_own_gate),
    )


@register_predicate("r018_single_iac_promotion")
def r018_single_iac_promotion(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        z3.Not(w.main_merge_mutates_prod),
        w.single_iac_pointer,
        w.prod_requires_dual_owner_approval,
    )


@register_gate_b("R-001")
def check_r001(ctx: RepoCheckContext) -> tuple[bool, str]:
    co_locks_prod = "/production.json" in ctx.codeowners_paths
    detail = (
        "CODEOWNERS protects /production.json"
        if co_locks_prod
        else "CODEOWNERS missing /production.json lock"
    )
    return co_locks_prod, detail


@register_gate_b("R-017")
def check_r017(ctx: RepoCheckContext) -> tuple[bool, str]:
    req_co = set(ctx.laws_by_id["R-017"].get("required_codeowners") or ())
    missing_co = sorted(req_co - ctx.codeowners_paths)
    wf_errs = validate_workflows(ctx.root) if ctx.root == REPO_ROOT else []
    hyg_errs = validate_public_hygiene(ctx.root, facts=ctx.facts) if ctx.root == REPO_ROOT else []
    ok = not missing_co and not wf_errs and not hyg_errs
    detail = (
        f"all {len(req_co)} trust-root CODEOWNERS paths locked, actions SHA-pinned, hygiene clean"
        if ok
        else f"trust-root errors: missing_co={missing_co} wf={wf_errs} hygiene={hyg_errs}"
    )
    return ok, detail


@register_gate_b("R-018")
def check_r018(ctx: RepoCheckContext) -> tuple[bool, str]:
    prod_errs = validate_production_json(ctx.production_path)
    ok = not prod_errs
    detail = (
        "production.json enforces single .iac pointer"
        if ok
        else f"production.json violations: {prod_errs}"
    )
    return ok, detail


@register_gate_b("R-007")
def check_r007(ctx: RepoCheckContext) -> tuple[bool, str]:
    runner_present = "runner00" in ctx.facts["machines"]
    w7 = build_world("b7_")
    s7 = z3.Solver()
    s7.add(w7.pool_ci_runner_present == runner_present, r007_no_pool_runner(w7))
    ok = s7.check() == z3.sat
    detail = (
        "retired CI runner absent from facts.yaml"
        if not runner_present
        else "retired CI runner still present in facts.yaml"
    )
    return ok, detail
