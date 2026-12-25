"""L0 sovereignty, public-repo trust root, and promotion unified Z3 specs."""

from __future__ import annotations

from typing import Any

import z3

from lib.formal.prove import law_assertions, prove_non_vacuous
from lib.formal.registry import build_axioms, register_spec, register_theorems
from lib.formal.world import World, build_world


@register_spec("R-001", "r001_sovereignty")
def r001_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M1-01", "no_owner_cred_on_machine", z3.Not(w.owner_cred_on_any_machine)),
        ("V-M1-01", "ai_holds_infra_custody", w.ai_holds_infra_custody),
        ("V-M1-01", "no_fourth_entry_account", w.entry_only_identity_count == 0),
        ("V-M1-01", "owner_pr_causal_closure", w.owner_pr_includes_causal_closure),
        ("V-M1-01", "owner_can_self_merge", w.owner_can_self_merge),
        ("V-M2-01", "bot_no_ai_or_prod_vault", z3.Not(w.bot_access_ai_or_prod_vault)),
        ("V-M2-01", "bot_no_prod_or_backup_r2", z3.Not(w.bot_access_prod_or_backup_r2)),
        ("V-M2-01", "bot_no_ops_shared_chrome", z3.Not(w.bot_access_ops_shared_chrome)),
    ]


@register_spec("R-017", "r017_public_repo_trust_root")
def r017_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M1-01", "collaborators_only_pr", w.collaborators_only_pr),
        ("V-M1-01", "external_wf_approval_required", w.external_wf_approval_required),
        ("V-M1-01", "gh_prod_env_owner_on_main", w.gh_prod_env_requires_owner_on_main),
        ("V-M1-01", "no_repo_prod_secrets", z3.Not(w.repo_secrets_hold_prod_creds)),
        ("V-M1-01", "public_hygiene_clean", w.public_hygiene_clean),
        ("V-M1-01", "actions_sha_pinned", w.actions_sha_pinned),
        ("V-M1-01", "no_retired_runner", z3.Not(w.retired_runner_present)),
        ("V-M1-01", "ai_cannot_weaken_own_gate", z3.Not(w.ai_can_weaken_own_gate)),
    ]


@register_spec("R-018", "r018_single_iac_promotion")
def r018_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M1-01", "main_merge_no_prod_mutation", z3.Not(w.main_merge_mutates_prod)),
        ("V-M1-01", "single_iac_pointer", w.single_iac_pointer),
        ("V-M1-01", "no_unapproved_main_facts_read", z3.Not(w.unapproved_main_facts_read)),
        ("V-M1-01", "prod_train_tag_dual_approval", w.prod_uses_train_tag_and_dual_approval),
    ]


@register_theorems
def sovereignty_theorems(
    laws: list[dict[str, Any]],
    facts: dict[str, Any],
    priors: dict[str, Any],
    ctx: z3.Context | None = None,
) -> dict[str, dict[str, Any]]:
    confirmed = [law for law in laws if law.get("status") == "Confirmed"]
    out: dict[str, dict[str, Any]] = {}

    w7 = build_world("t_r17_18_", facts=facts, ctx=ctx)
    ax7 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w7, facts, priors, laws))]
    out["F-R017-R018-COMPROMISED-COLLABORATOR-MAIN-MERGE"] = prove_non_vacuous(
        [
            *ax7,
            *law_assertions(w7, confirmed, {"R-017", "R-018"}),
            ("fault_collaborator_push", w7.fault_compromised_collaborator_pushes_main),
        ],
        ("neg_no_takeover", w7.unauthorized_prod_takeover),
        required_laws={"R-017", "R-018"},
        world=w7,
    )

    w8 = build_world("t_mod01_", facts=facts, ctx=ctx)
    ax8 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w8, facts, priors, laws))]
    out["F-MOD01-EXTREME-HOST-OR-AI-COMPROMISE"] = prove_non_vacuous(
        [
            *ax8,
            *law_assertions(w8, confirmed, {"R-001", "R-017"}),
            ("fault_ai_or_host", w8.fault_ai_or_host_compromised),
        ],
        ("neg_l0_survival", w8.owner_personal_or_prod_approval_breached),
        required_laws={"R-001", "R-017"},
        world=w8,
    )
    return out
