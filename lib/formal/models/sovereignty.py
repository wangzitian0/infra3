"""L0 sovereignty, public-repo trust root, runner retirement, and promotion Z3 models."""

from __future__ import annotations

from typing import Any

import z3

from lib.formal.prove import law_assertions, prove_non_vacuous
from lib.formal.registry import (
    register_axioms,
    register_clauses,
    register_predicate,
    register_theorems,
)
from lib.formal.world import ClauseSpec, World, build_axioms, build_world

register_clauses(
    "R-001",
    (
        ClauseSpec(1, "live_probe", "V-M1-01"),
        ClauseSpec(2, "live_probe", "V-M1-01"),
        ClauseSpec(3, "repo_check", "V-M2-01"),
        ClauseSpec(4, "formal_proof"),
        ClauseSpec(5, "live_probe", "V-M1-01"),
    ),
)
register_clauses("R-007", (ClauseSpec(1, "repo_check", "V-M2-01"),))
register_clauses(
    "R-017",
    (
        ClauseSpec(1, "live_probe", "V-M1-01"),
        ClauseSpec(2, "live_probe", "V-M1-01"),
        ClauseSpec(3, "repo_check", "V-M1-01"),
        ClauseSpec(4, "repo_check", "V-M1-01"),
        ClauseSpec(5, "repo_check", "V-M1-01"),
    ),
)
register_clauses(
    "R-018",
    (
        ClauseSpec(1, "repo_check", "V-M1-01"),
        ClauseSpec(2, "repo_check", "V-M1-01"),
        ClauseSpec(3, "live_probe", "V-M1-01"),
    ),
)


@register_axioms
def sovereignty_axioms(
    w: World,
    facts: dict[str, Any],
    priors: dict[str, Any],
    laws: list[dict[str, Any]],
) -> list[z3.BoolRef]:
    del facts, priors, laws
    return [
        w.owner_can_self_merge
        == z3.Or(z3.Not(w.ruleset_requires_codeowner), w.owner_in_bypass_actors),
        w.ai_can_weaken_own_gate == z3.Not(w.codeowners_locks_10_trust_root),
        w.main_merge_mutates_prod
        == z3.Or(
            z3.Not(w.single_iac_pointer),
            w.unapproved_main_facts_read,
            z3.Not(w.gh_prod_env_requires_owner_on_main),
            w.repo_secrets_hold_prod_creds,
        ),
        w.prod_mutated_without_owner
        == z3.Or(
            z3.And(w.fault_bot_merges_unapproved_main_pr, w.main_merge_mutates_prod),
            w.ai_can_weaken_own_gate,
        ),
        w.attacker_gains_owner_sovereignty
        == z3.And(w.fault_host_and_ai_compromised, w.owner_cred_on_any_machine),
        w.attacker_hijacks_gh_prod_deploy
        == z3.And(
            w.fault_host_and_ai_compromised,
            z3.Or(
                z3.Not(w.gh_prod_env_requires_owner_on_main),
                w.repo_secrets_hold_prod_creds,
                z3.Not(w.codeowners_locks_10_trust_root),
            ),
        ),
    ]


@register_predicate("r001_sovereignty")
def r001_sovereignty(w: World) -> z3.BoolRef:
    return z3.And(
        z3.Not(w.owner_cred_on_any_machine),
        w.ai_holds_infra_custody,
        z3.Not(w.bot_access_ai_or_prod_vault),
        z3.Not(w.bot_access_prod_or_backup_r2),
        z3.Not(w.bot_access_ops_shared_chrome),
        w.owner_pr_includes_causal_closure,
        w.owner_can_self_merge,
    )


@register_predicate("r007_no_pool_runner")
def r007_no_pool_runner(w: World) -> z3.BoolRef:
    return z3.Not(w.pool_ci_runner_present)


@register_predicate("r017_public_repo_trust_root")
def r017_public_repo_trust_root(w: World) -> z3.BoolRef:
    return z3.And(
        w.collaborators_only_pr,
        w.external_wf_approval_required,
        w.gh_prod_env_requires_owner_on_main,
        z3.Not(w.repo_secrets_hold_prod_creds),
        w.public_hygiene_clean,
        w.actions_sha_pinned,
        z3.Not(w.ai_can_weaken_own_gate),
    )


@register_predicate("r018_single_iac_promotion")
def r018_single_iac_promotion(w: World) -> z3.BoolRef:
    return z3.And(
        z3.Not(w.main_merge_mutates_prod),
        w.single_iac_pointer,
        z3.Not(w.unapproved_main_facts_read),
        w.prod_uses_train_tag_and_dual_approval,
    )


@register_theorems
def sovereignty_theorems(
    laws: list[dict[str, Any]],
    facts: dict[str, Any],
    priors: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    confirmed = [law for law in laws if law.get("status") == "Confirmed"]
    out: dict[str, dict[str, Any]] = {}

    w7 = build_world("t_r17_18_")
    ax7 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w7, facts, priors, laws))]
    out["F-R017-R018-COMPROMISED-COLLABORATOR-MAIN-MERGE"] = prove_non_vacuous(
        [
            *ax7,
            *law_assertions(w7, confirmed, {"R-017", "R-018"}),
            ("fault_bot_merges_unapproved_main_pr", w7.fault_bot_merges_unapproved_main_pr),
        ],
        (
            "neg_isolation",
            z3.Or(w7.prod_mutated_without_owner, z3.Not(w7.codeowners_locks_10_trust_root)),
        ),
        required_laws={"R-017", "R-018"},
    )

    w8 = build_world("t_mod01_")
    ax8 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w8, facts, priors, laws))]
    out["F-MOD01-EXTREME-HOST-OR-AI-COMPROMISE"] = prove_non_vacuous(
        [
            *ax8,
            *law_assertions(w8, confirmed, {"R-001", "R-017"}),
            ("fault_host_and_ai_compromised", w8.fault_host_and_ai_compromised),
        ],
        (
            "neg_l0_survival",
            z3.Or(w8.attacker_gains_owner_sovereignty, w8.attacker_hijacks_gh_prod_deploy),
        ),
        required_laws={"R-001", "R-017"},
    )
    return out
