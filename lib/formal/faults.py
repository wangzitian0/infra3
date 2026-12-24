"""Universal non-vacuous fault-survival Z3 theorem suite (Premise SAT & Premise&~Survival UNSAT)."""

from __future__ import annotations

from typing import Any

import z3

from lib.formal.priors import effective_outage_c_hr, load_priors
from lib.formal.registry import PREDICATES
from lib.formal.world import build_world, domain_axioms
from lib.ssot import compute_disk_summary, compute_ram_summary, load_facts


def _prove_non_vacuous(
    premise: list[tuple[str, z3.BoolRef]],
    neg_survival: tuple[str, z3.BoolRef],
    *,
    advisory: bool = False,
) -> dict[str, Any]:
    """Prove both Premise is SAT (non-vacuous) and Premise & neg_survival is UNSAT."""
    sp = z3.Solver()
    for label, expr in premise:
        sp.assert_and_track(expr, label)
    if sp.check() != z3.sat:
        return {
            "proven": False,
            "vacuous": True,
            "advisory": advisory,
            "solver_result": "vacuous_premise_unsat",
            "unsat_core": sorted(str(c) for c in sp.unsat_core()),
            "counterexample": {},
        }

    s = z3.Solver()
    for label, expr in premise:
        s.assert_and_track(expr, label)
    s.assert_and_track(neg_survival[1], neg_survival[0])
    chk = s.check()
    proven = chk == z3.unsat
    return {
        "proven": proven,
        "vacuous": False,
        "advisory": advisory,
        "solver_result": str(chk),
        "unsat_core": sorted(str(c) for c in s.unsat_core()) if proven else [],
        "counterexample": {} if proven else {str(d): str(s.model()[d]) for d in s.model().decls()},
    }


def _law_assertions(
    w: Any,
    confirmed: list[dict[str, Any]],
    ids: set[str] | None = None,
) -> list[tuple[str, z3.BoolRef]]:
    return [
        (law["id"], PREDICATES[law["predicate"]](w))
        for law in confirmed
        if ids is None or law["id"] in ids
    ]


def prove_fault_survival(
    laws: list[dict[str, Any]],
    facts: dict[str, Any] | None = None,
    priors: dict[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Prove 10 universal fault-survival theorems non-vacuously via Z3."""
    ref_facts = facts if facts is not None else load_facts()
    ref_priors = priors if priors is not None else load_priors()
    confirmed = [law for law in laws if law.get("status") == "Confirmed"]
    proposals = {law["id"]: law for law in laws if law.get("status") == "Proposal"}
    out: dict[str, dict[str, Any]] = {}

    # 1. Single-door outage + gateway00 down with zero inbound WAN still preserves rescue.
    w1 = build_world("f1_")
    ax1 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w1, ref_facts, ref_priors))]
    out["F-R004-SINGLE-DOOR-AND-GW-DOWN"] = _prove_non_vacuous(
        [
            *ax1,
            *_law_assertions(w1, confirmed, {"R-004", "R-010"}),
            ("fault_gw_down", z3.Not(w1.gw_up)),
            ("fault_single_or_both_up", z3.Or(w1.cf_up, w1.ts_up)),
            ("host_cf_configured", w1.host_outbound_cf),
            ("host_ts_configured", w1.host_outbound_ts),
        ],
        ("neg_survival", z3.Not(w1.rescue_survives)),
    )

    # 2. Edge Cloudflare Access policy deletion fails closed via local audTag enforcement.
    w2 = build_world("f2_")
    ax2 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w2, ref_facts, ref_priors))]
    out["F-R004-EDGE-ACCESS-DELETED"] = _prove_non_vacuous(
        [
            *ax2,
            *_law_assertions(w2, confirmed, {"R-004"}),
            ("fault_edge_access_deleted", z3.Not(w2.cf_edge_policy_present)),
        ],
        ("neg_fail_closed", w2.cf_rescue_unauthed_exposed),
    )

    # 3. Bad IaC apply or manual host fw edit leaves rescue base intact with <=10m rollback.
    w3 = build_world("f3_")
    ax3 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w3, ref_facts, ref_priors))]
    out["F-R005-IAC-OR-HOST-FW-FAULT"] = _prove_non_vacuous(
        [
            *ax3,
            *_law_assertions(w3, confirmed, {"R-005"}),
        ],
        (
            "neg_survival",
            z3.Or(
                w3.rescue_managed_by_iac,
                z3.Not(w3.iac_token_scoped_to_pool),
                w3.host_rollback_timer_minutes <= 0,
                w3.host_rollback_timer_minutes > 10,
            ),
        ),
    )

    # 4. Compromised ubuntu102 / ubuntu100 lateral pivot cannot reach protected planes or vaults.
    w4 = build_world("f4_")
    ax4 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w4, ref_facts, ref_priors))]
    out["F-R011-COMPROMISED-SANDBOX-LATERAL-PIVOT"] = _prove_non_vacuous(
        [
            *ax4,
            *_law_assertions(w4, confirmed, {"R-001", "R-011"}),
        ],
        (
            "neg_isolation",
            z3.Or(
                w4.pool_reaches_home_lan_multihop,
                w4.nonprod_reaches_prod_multihop,
                w4.nonprod_reaches_prod_s3_multihop,
                w4.bot_reaches_prod_multihop,
                w4.bot_reaches_prod_s3_multihop,
                w4.bot_reaches_openbao_or_dokploy_multihop,
                w4.bot_access_ops_shared_chrome,
                w4.bot_access_ai_or_prod_vault,
                w4.bot_access_prod_or_backup_r2,
                w4.staging_access_prod_vault_or_dokploy,
                w4.staging_access_prod_or_backup_r2,
            ),
        ),
    )

    # 5. Prolonged cold-boot WAN outage obeys 1Password hourly & daily HTTP limits (non-vacuous).
    op_q = ref_priors["vendor_and_platform_priors"]["onepassword_individual_quota"]
    w5 = build_world("f5_")
    ax5 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w5, ref_facts, ref_priors))]
    out["F-R013-COLD-BOOT-OUTAGE-QUOTA"] = _prove_non_vacuous(
        [
            *ax5,
            ("cfg_initial", w5.unseal_backoff_initial_sec == op_q["unseal_backoff_initial_sec"]),
            ("cfg_mult", w5.unseal_backoff_multiplier == op_q["unseal_backoff_multiplier"]),
            ("cfg_cap", w5.unseal_backoff_cap_sec == op_q["unseal_backoff_cap_sec"]),
            (
                "cfg_daily_cli_cap",
                w5.daily_op_cli_calls <= op_q["system_max_cli_calls_per_day"],
            ),
        ],
        (
            "neg_quota",
            z3.Or(
                w5.unseal_11th_call_elapsed_sec <= 3600,
                w5.unseal_calls_per_hour > op_q["host_unseal_max_cli_calls_per_hr"],
                w5.daily_op_cli_calls * w5.op_cli_http_fanout > w5.op_account_daily_http_limit,
            ),
        ),
    )

    # 6. Empirical outage priors survive 2x drift and 20h black-swan; rejected items fail floor.
    sla = ref_priors["sla"]
    baseline_sum = sum(effective_outage_c_hr(item) for item in ref_priors["outage_priors"])
    w6 = build_world("f6_")
    ax6 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w6, ref_facts, ref_priors))]
    rej_clauses = [
        z3.And(
            w6.mitigation_has_cost == z3.BoolVal(m["has_cost_or_maint"]),
            w6.mitigation_downtime_only == z3.BoolVal(True),
            w6.mitigation_saved_c_hr == int(m["saved_c_hr"]),
        )
        for m in ref_priors["rejected_mitigations"]
    ]
    out["F-R003-PRIORS-SHOCK-AND-PRUNING"] = _prove_non_vacuous(
        [
            *ax6,
            *_law_assertions(w6, confirmed, {"R-003"}),
            ("prior_budget", w6.annual_downtime_budget_c_hr == sla["annual_downtime_budget_c_hr"]),
            ("prior_baseline", w6.baseline_expected_downtime_c_hr == baseline_sum),
        ],
        ("try_admit_rejected", z3.Or(*rej_clauses)),
    )

    # 7. Compromised collaborator merging to main cannot mutate prod or weaken 10-path trust root.
    w7 = build_world("f7_")
    ax7 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w7, ref_facts, ref_priors))]
    out["F-R017-R018-COMPROMISED-COLLABORATOR-MAIN-MERGE"] = _prove_non_vacuous(
        [
            *ax7,
            *_law_assertions(w7, confirmed, {"R-017", "R-018"}),
        ],
        ("neg_isolation", z3.Or(w7.main_merge_mutates_prod, w7.ai_can_weaken_own_gate)),
    )

    # 8. Extreme host / .ai compromise still preserves off-host L0 owner sovereignty & prod lock.
    w8 = build_world("f8_")
    ax8 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w8, ref_facts, ref_priors))]
    out["F-MOD01-EXTREME-HOST-OR-AI-COMPROMISE"] = _prove_non_vacuous(
        [
            *ax8,
            *_law_assertions(w8, confirmed, {"R-001", "R-017"}),
        ],
        (
            "neg_l0_survival",
            z3.Or(
                w8.owner_cred_on_any_machine,
                z3.Not(w8.gh_prod_env_requires_owner_on_main),
                w8.repo_secrets_hold_prod_creds,
            ),
        ),
    )

    # 9. Concurrent burst under R-026 cannot double-page, overfill thin pool, or wipe VPS early.
    ram = compute_ram_summary(ref_facts)
    disk = compute_disk_summary(ref_facts)
    w9 = build_world("f9_")
    ax9 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w9, ref_facts, ref_priors))]
    out["F-R026-CONCURRENT-BURST-NO-DOUBLE-PAGING"] = _prove_non_vacuous(
        [
            *ax9,
            *_law_assertions(w9, confirmed, {"R-026"}),
            ("fact_disk", w9.total_disk_gib == disk["total_disk_gib"]),
            ("fact_pool", w9.thin_pool_gib == disk["thin_pool_gib"]),
            ("fact_min", w9.total_min_ram_gb == ram["ops00_min_ram_gb"] + ram["pool_min_ram_gb"]),
            ("fact_max", w9.total_max_ram_gb == ram["ops00_max_ram_gb"] + ram["pool_max_ram_gb"]),
            ("fact_host", w9.host_reserved_ram_gb == ram["host_ram_gb"]),
        ],
        (
            "neg_safety",
            z3.Or(
                z3.And(w9.burst_balloon, w9.burst_container_dynamic_overcommit),
                w9.data_db_container_swap,
                w9.total_disk_gib * 100 > w9.thin_pool_gib * w9.thin_pool_max_pct,
                w9.vps_restore_drills_before_wipe < w9.vps_min_restore_drills,
            ),
        ),
    )

    # 10. Advisory theorem for Proposal R-028: compromised external VPS cannot initiate inbound.
    r028 = proposals.get("R-028")
    if r028 and r028.get("predicate"):
        w10 = build_world("f10_")
        ax10 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w10, ref_facts, ref_priors))]
        out["F-R028-COMPROMISED-EXTERNAL-VPS"] = _prove_non_vacuous(
            [
                *ax10,
                *_law_assertions(w10, confirmed, {"R-010", "R-011"}),
                ("R-028", PREDICATES[r028["predicate"]](w10)),
            ],
            (
                "neg_vps_isolation",
                z3.Or(
                    w10.vps_initiates_to_home_or_ctrl,
                    z3.Not(w10.wg_home_initiated_only),
                    w10.vps_public_non_wg_open_ports > 0,
                ),
            ),
            advisory=True,
        )

    return out
