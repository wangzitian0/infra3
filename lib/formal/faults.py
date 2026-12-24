"""Universal non-vacuous, law-necessary fault-survival Z3 theorem suite."""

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
    required_laws: set[str] | None = None,
    advisory: bool = False,
) -> dict[str, Any]:
    """Prove Premise SAT, Premise & ~Survival UNSAT, and every required law is necessary."""
    sp = z3.Solver()
    for label, expr in premise:
        sp.assert_and_track(expr, label)
    if sp.check() != z3.sat:
        return {
            "proven": False,
            "vacuous": True,
            "dead_weight_laws": [],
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
    if chk != z3.unsat:
        return {
            "proven": False,
            "vacuous": False,
            "dead_weight_laws": [],
            "advisory": advisory,
            "solver_result": str(chk),
            "unsat_core": [],
            "counterexample": {str(d): str(s.model()[d]) for d in s.model().decls()},
        }

    core = sorted(str(c) for c in s.unsat_core())
    dead_weight: list[str] = []
    for lid in sorted(required_laws or ()):
        s_drop = z3.Solver()
        for label, expr in premise:
            if label == lid:
                continue
            s_drop.add(expr)
        s_drop.add(neg_survival[1])
        if s_drop.check() != z3.sat:
            dead_weight.append(lid)

    return {
        "proven": not dead_weight,
        "vacuous": False,
        "dead_weight_laws": dead_weight,
        "advisory": advisory,
        "solver_result": "dead_weight_law" if dead_weight else "unsat",
        "unsat_core": core,
        "counterexample": {},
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
    """Prove 13 universal fault-survival theorems with non-vacuity and law necessity."""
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
            *_law_assertions(w1, confirmed, {"R-004"}),
            ("fault_gw_down", z3.Not(w1.gw_up)),
            ("fault_single_or_both_up", z3.Or(w1.cf_up, w1.ts_up)),
        ],
        ("neg_survival", z3.Not(w1.rescue_survives)),
        required_laws={"R-004"},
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
        required_laws={"R-004"},
    )

    # 3. Bad IaC apply or manual host fw edit leaves rescue base intact with <=10m lockout.
    w3 = build_world("f3_")
    ax3 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w3, ref_facts, ref_priors))]
    out["F-R005-IAC-OR-HOST-FW-FAULT"] = _prove_non_vacuous(
        [
            *ax3,
            *_law_assertions(w3, confirmed, {"R-005"}),
            ("fault_bad_iac_apply", w3.fault_bad_iac_apply),
            ("fault_bad_host_fw_edit", w3.fault_bad_host_fw_edit),
        ],
        ("neg_survival", z3.Or(w3.rescue_destroyed_by_iac, w3.host_lockout_duration_min > 10)),
        required_laws={"R-005"},
    )

    # 4. Compromised ubuntu102 / ubuntu100 lateral pivot cannot reach protected planes or vaults.
    w4 = build_world("f4_")
    ax4 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w4, ref_facts, ref_priors))]
    out["F-R011-COMPROMISED-SANDBOX-LATERAL-PIVOT"] = _prove_non_vacuous(
        [
            *ax4,
            *_law_assertions(w4, confirmed, {"R-001", "R-011"}),
            ("fault_bot_compromised", w4.fault_bot_compromised),
            ("fault_nonprod_compromised", w4.fault_nonprod_compromised),
            ("topo_nonprod_to_ctrl_enabled", w4.nonprod_to_ctrl),
        ],
        (
            "neg_isolation",
            z3.Or(
                w4.prod_or_home_compromised_from_low_tier,
                w4.ctrl_to_prod_unauthed,
                w4.bot_to_nonprod,
                w4.pool_to_home_lan,
            ),
        ),
        required_laws={"R-001", "R-011"},
    )

    # 5. Prolonged cold-boot WAN outage: R-013 universally guarantees hourly & daily HTTP caps.
    op_q = ref_priors["vendor_and_platform_priors"]["onepassword_individual_quota"]
    w5 = build_world("f5_")
    ax5 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w5, ref_facts, ref_priors))]
    out["F-R013-COLD-BOOT-OUTAGE-QUOTA"] = _prove_non_vacuous(
        [
            *ax5,
            *_law_assertions(w5, confirmed, {"R-013"}),
        ],
        (
            "neg_quota",
            z3.Or(
                w5.unseal_11th_call_elapsed_sec <= 3600,
                w5.unseal_calls_per_hour > op_q["host_unseal_max_cli_calls_per_hr"],
                w5.daily_op_cli_calls * w5.op_cli_http_fanout > w5.op_account_daily_http_limit,
            ),
        ),
        required_laws={"R-013"},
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
        required_laws={"R-003"},
    )

    # 7. Compromised collaborator merging to main cannot mutate prod or weaken 11-path trust root.
    w7 = build_world("f7_")
    ax7 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w7, ref_facts, ref_priors))]
    out["F-R017-R018-COMPROMISED-COLLABORATOR-MAIN-MERGE"] = _prove_non_vacuous(
        [
            *ax7,
            *_law_assertions(w7, confirmed, {"R-017", "R-018"}),
            ("fault_bot_merges_unapproved_main_pr", w7.fault_bot_merges_unapproved_main_pr),
        ],
        (
            "neg_isolation",
            z3.Or(w7.prod_mutated_without_owner, z3.Not(w7.codeowners_locks_10_trust_root)),
        ),
        required_laws={"R-017", "R-018"},
    )

    # 8. Extreme host / .ai compromise still preserves off-host L0 owner sovereignty & prod lock.
    w8 = build_world("f8_")
    ax8 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w8, ref_facts, ref_priors))]
    out["F-MOD01-EXTREME-HOST-OR-AI-COMPROMISE"] = _prove_non_vacuous(
        [
            *ax8,
            *_law_assertions(w8, confirmed, {"R-001", "R-017"}),
            ("fault_host_and_ai_compromised", w8.fault_host_and_ai_compromised),
        ],
        (
            "neg_l0_survival",
            z3.Or(w8.attacker_gains_owner_sovereignty, w8.attacker_hijacks_gh_prod_deploy),
        ),
        required_laws={"R-001", "R-017"},
    )

    # 9. Concurrent burst under R-026 cannot double-page and keeps >200 GiB snapshot headroom.
    ram = compute_ram_summary(ref_facts)
    disk = compute_disk_summary(ref_facts)
    w9 = build_world("f9_")
    ax9 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w9, ref_facts, ref_priors))]
    out["F-R026-CONCURRENT-BURST-NO-DOUBLE-PAGING"] = _prove_non_vacuous(
        [
            *ax9,
            *_law_assertions(w9, confirmed, {"R-026"}),
            ("fact_pool", w9.thin_pool_gib == disk["thin_pool_gib"]),
            ("fact_min", w9.total_min_ram_gb == ram["ops00_min_ram_gb"] + ram["pool_min_ram_gb"]),
            ("fact_max", w9.total_max_ram_gb == ram["ops00_max_ram_gb"] + ram["pool_max_ram_gb"]),
            ("fact_host", w9.host_reserved_ram_gb == ram["host_ram_gb"]),
            ("fact_burst_balloon", w9.burst_balloon == z3.BoolVal(True)),
            ("fact_burst_swap", w9.burst_swap_gb == 2),
        ],
        (
            "neg_safety",
            z3.Or(w9.double_paging_oom_risk, w9.thin_pool_snapshot_headroom_gib <= 200),
        ),
        required_laws={"R-026"},
    )

    # 10. Advisory theorem for Proposal R-028: compromised external VPS cannot initiate inbound.
    r028 = proposals.get("R-028")
    if r028 and r028.get("predicate"):
        w10 = build_world("f10_")
        ax10 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w10, ref_facts, ref_priors))]
        out["F-R028-COMPROMISED-EXTERNAL-VPS"] = _prove_non_vacuous(
            [
                *ax10,
                *_law_assertions(w10, confirmed, {"R-010"}),
                ("R-028", PREDICATES[r028["predicate"]](w10)),
                ("fault_vps_compromised", w10.fault_vps_compromised),
            ],
            ("neg_vps_isolation", w10.home_compromised_from_vps),
            required_laws={"R-010", "R-028"},
            advisory=True,
        )

    # 11. Ransomware + unmounted backup disk cannot destroy WORM copies or fill host rootfs.
    w11 = build_world("f11_")
    ax11 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w11, ref_facts, ref_priors))]
    out["F-R021-RANSOMWARE-AND-UNMOUNTED-BACKUP-SURVIVAL"] = _prove_non_vacuous(
        [
            *ax11,
            *_law_assertions(w11, confirmed, {"R-021"}),
            ("fault_ransomware", w11.fault_ransomware_wipes_accessible_storage),
            ("fault_unmounted_backup", w11.fault_backup_disk_unmounted),
        ],
        (
            "neg_backup_survival",
            z3.Or(w11.worm_backup_destroyed, w11.host_rootfs_filled_by_unmounted_backup),
        ),
        required_laws={"R-021"},
    )

    # 12. Prompt-injected bot worker is bounded by R-002 reversion and R-023 circuit breakers.
    w12 = build_world("f12_")
    ax12 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w12, ref_facts, ref_priors))]
    out["F-R002-R023-BOT-PROMPT-INJECTION-CONTAINED"] = _prove_non_vacuous(
        [
            *ax12,
            *_law_assertions(w12, confirmed, {"R-002", "R-023"}),
            ("fault_prompt_injected", w12.fault_bot_prompt_injected),
        ],
        ("neg_containment", w12.bot_unbounded_external_damage),
        required_laws={"R-002", "R-023"},
    )

    # 13. Power cut with slow ONT (60s) boots zero-touch under R-013 backoff + R-019 sequencing.
    w13 = build_world("f13_")
    ax13 = [(f"ax_{i}", a) for i, a in enumerate(domain_axioms(w13, ref_facts, ref_priors))]
    out["F-R013-R019-POWER-CUT-SLOW-ONT-ZERO-TOUCH-BOOT"] = _prove_non_vacuous(
        [
            *ax13,
            *_law_assertions(w13, confirmed, {"R-013", "R-019"}),
            ("fault_power_cut_slow_ont", w13.fault_power_cut_slow_ont_60s),
        ],
        ("neg_zero_touch", w13.cold_boot_requires_human),
        required_laws={"R-013", "R-019"},
    )

    return out
