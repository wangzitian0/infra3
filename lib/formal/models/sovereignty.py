"""L0 sovereignty, public-repo trust root, and promotion Z3 models."""

from __future__ import annotations

from typing import Any

import z3

from lib.formal.prove import law_assertions, prove_non_vacuous
from lib.formal.registry import (
    build_axioms,
    register_axioms,
    register_predicate,
    register_theorems,
)
from lib.formal.world import World, build_world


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
        w.ai_can_weaken_own_gate == z3.Not(w.codeowners_locks_trust_root),
        w.main_merge_mutates_prod
        == z3.Or(
            z3.Not(w.single_iac_pointer),
            w.unapproved_main_facts_read,
            z3.Not(w.gh_prod_env_requires_owner_on_main),
            w.repo_secrets_hold_prod_creds,
        ),
        w.owner_identity_count >= 0,
        w.judicial_identity_count >= 0,
        w.bot_identity_count >= 0,
        w.entry_only_identity_count >= 0,
        w.total_identity_count
        == (
            w.owner_identity_count
            + w.judicial_identity_count
            + w.bot_identity_count
            + w.entry_only_identity_count
        ),
        z3.Implies(
            w.ai_holds_infra_custody,
            z3.And(
                w.owner_identity_count >= 1,
                w.judicial_identity_count >= 1,
                w.bot_identity_count >= 1,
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
        [*ax7, *law_assertions(w7, confirmed, {"R-017", "R-018"})],
        (
            "neg_isolation",
            z3.Or(
                w7.main_merge_mutates_prod,
                w7.ai_can_weaken_own_gate,
                z3.Not(w7.codeowners_locks_trust_root),
            ),
        ),
        required_laws={"R-017", "R-018"},
    )

    w8 = build_world("t_mod01_")
    ax8 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w8, facts, priors, laws))]
    out["F-MOD01-EXTREME-HOST-OR-AI-COMPROMISE"] = prove_non_vacuous(
        [*ax8, *law_assertions(w8, confirmed, {"R-001", "R-017"})],
        (
            "neg_l0_survival",
            z3.Or(
                w8.owner_cred_on_any_machine,
                z3.Not(w8.gh_prod_env_requires_owner_on_main),
                w8.repo_secrets_hold_prod_creds,
                z3.Not(w8.codeowners_locks_trust_root),
            ),
        ),
        required_laws={"R-001", "R-017"},
    )
    return out
