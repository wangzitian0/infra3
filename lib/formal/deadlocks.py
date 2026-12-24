"""Adversarial deadlock probes proving Z3 catches real legislative traps."""

from __future__ import annotations

from typing import Any

import z3

from lib.formal.registry import PREDICATES
from lib.formal.world import build_world, domain_axioms


def simulate_deadlocks(
    laws: list[dict[str, Any]],
    facts: dict[str, Any] | None = None,
    priors: dict[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Run adversarial deadlock probes proving Z3 catches real legislative traps."""
    confirmed = [law for law in laws if law["status"] == "Confirmed"]
    out: dict[str, dict[str, Any]] = {}

    # 1. Contradictory proposal: bot role reaches OpenBao/Dokploy.
    w1 = build_world("d1_")
    s1 = z3.Solver()
    for idx, ax in enumerate(domain_axioms(w1, facts=facts, priors=priors)):
        s1.assert_and_track(ax, f"axiom_{idx}")
    for law in confirmed:
        s1.assert_and_track(PREDICATES[law["predicate"]](w1), law["id"])
    s1.assert_and_track(w1.bot_to_ctrl, "PROPOSAL_bot_ctrl")
    c1 = s1.check()
    out["contradictory_proposal"] = {
        "caught": c1 == z3.unsat,
        "result": str(c1),
        "unsat_core": sorted(str(c) for c in s1.unsat_core()) if c1 == z3.unsat else [],
    }

    # 2. Redundant proposal: already implied by R-001 and R-011.
    w2 = build_world("d2_")
    s2 = z3.Solver()
    for ax in domain_axioms(w2, facts=facts, priors=priors):
        s2.add(ax)
    for law in confirmed:
        s2.add(PREDICATES[law["predicate"]](w2))
    redundant_prop = z3.And(
        z3.Not(w2.bot_reaches_prod_multihop),
        z3.Not(w2.owner_cred_on_any_machine),
    )
    s2.add(z3.Not(redundant_prop))
    c2 = s2.check()
    out["redundant_proposal"] = {
        "caught": c2 == z3.unsat,
        "result": "REDUNDANT" if c2 == z3.unsat else "NON_REDUNDANT",
    }

    # 3. Owner self-review deadlock: require_code_owner_review without bypass.
    w3 = build_world("d3_")
    s3 = z3.Solver()
    for idx, ax in enumerate(domain_axioms(w3, facts=facts, priors=priors)):
        s3.assert_and_track(ax, f"axiom_{idx}")
    s3.assert_and_track(PREDICATES["r001_sovereignty"](w3), "R-001")
    s3.assert_and_track(w3.ruleset_requires_codeowner, "ruleset_codeowner")
    s3.assert_and_track(z3.Not(w3.owner_in_bypass_actors), "ruleset_no_bypass")
    c3 = s3.check()
    out["owner_self_review_deadlock"] = {
        "caught": c3 == z3.unsat,
        "result": str(c3),
        "unsat_core": sorted(str(c) for c in s3.unsat_core()) if c3 == z3.unsat else [],
    }

    # 4. Naive R-010 ("zero external reachability") vs R-004 dual rescue.
    w4 = build_world("d4_")
    s4 = z3.Solver()
    for idx, ax in enumerate(domain_axioms(w4, facts=facts, priors=priors)):
        s4.assert_and_track(ax, f"axiom_{idx}")
    s4.assert_and_track(PREDICATES["r004_dual_rescue"](w4), "R-004")
    s4.assert_and_track(z3.Not(w4.gw_up), "gw_down")
    s4.assert_and_track(z3.Not(w4.external_reachability_any), "R-010_naive")
    s4.assert_and_track(w4.ts_up, "ts_up")
    c4 = s4.check()
    out["naive_wan_vs_rescue_deadlock"] = {
        "caught": c4 == z3.unsat,
        "result": str(c4),
        "unsat_core": sorted(str(c) for c in s4.unsat_core()) if c4 == z3.unsat else [],
    }

    # 5. Missing trust-root lock in CODEOWNERS breaches R-017.
    w5 = build_world("d5_")
    s5 = z3.Solver()
    for idx, ax in enumerate(domain_axioms(w5, facts=facts, priors=priors)):
        s5.assert_and_track(ax, f"axiom_{idx}")
    s5.assert_and_track(PREDICATES["r017_public_repo_trust_root"](w5), "R-017")
    s5.assert_and_track(z3.Not(w5.codeowners_locks_10_trust_root), "unlocked_trust_root")
    c5 = s5.check()
    out["unlocked_judge_deadlock"] = {
        "caught": c5 == z3.unsat,
        "result": str(c5),
        "unsat_core": sorted(str(c) for c in s5.unsat_core()) if c5 == z3.unsat else [],
    }

    # 6. Reading unapproved main facts.yaml lets main bypass production.json (R-018).
    w6 = build_world("d6_")
    s6 = z3.Solver()
    for idx, ax in enumerate(domain_axioms(w6, facts=facts, priors=priors)):
        s6.assert_and_track(ax, f"axiom_{idx}")
    s6.assert_and_track(PREDICATES["r018_single_iac_promotion"](w6), "R-018")
    s6.assert_and_track(w6.unapproved_main_facts_read, "main_facts_read")
    c6 = s6.check()
    out["unapproved_facts_follow_main_escalation"] = {
        "caught": c6 == z3.unsat,
        "result": str(c6),
        "unsat_core": sorted(str(c) for c in s6.unsat_core()) if c6 == z3.unsat else [],
    }

    # 7. Expanding pool VMs with Tailscale installed breaches R-004 node cap and R-024.
    w7 = build_world("d7_")
    s7 = z3.Solver()
    for idx, ax in enumerate(domain_axioms(w7, facts=facts, priors=priors)):
        s7.assert_and_track(ax, f"axiom_{idx}")
    s7.assert_and_track(PREDICATES["r004_dual_rescue"](w7), "R-004")
    s7.assert_and_track(PREDICATES["r024_zero_intrusion_vm_expansion"](w7), "R-024")
    s7.assert_and_track(w7.new_internal_vm_installs_tailscale, "expand_vm_with_ts")
    s7.assert_and_track(w7.ts_node_count == 4, "ts_node_overflow")
    c7 = s7.check()
    out["pool_vm_expansion_with_tailscale_breaches_cap"] = {
        "caught": c7 == z3.unsat,
        "result": str(c7),
        "unsat_core": sorted(str(c) for c in s7.unsat_core()) if c7 == z3.unsat else [],
    }

    # 8. Installing Tailscale in ubuntu102 or shortening recall window breaches R-002/R-023/R-024.
    w8 = build_world("d8_")
    s8 = z3.Solver()
    for idx, ax in enumerate(domain_axioms(w8, facts=facts, priors=priors)):
        s8.assert_and_track(ax, f"axiom_{idx}")
    s8.assert_and_track(PREDICATES["r002_reversion_sla"](w8), "R-002")
    s8.assert_and_track(PREDICATES["r023_circuit_breakers"](w8), "R-023")
    s8.assert_and_track(PREDICATES["r024_zero_intrusion_vm_expansion"](w8), "R-024")
    s8.assert_and_track(
        z3.Or(w8.bot_sandbox_installs_tailscale, w8.code_egress_recall_delay_sec < 600),
        "bot_ts_or_short_recall",
    )
    c8 = s8.check()
    out["bot_tailscale_or_short_recall_breaches_isolation"] = {
        "caught": c8 == z3.unsat,
        "result": str(c8),
        "unsat_core": sorted(str(c) for c in s8.unsat_core()) if c8 == z3.unsat else [],
    }

    # 9. Unlocked R2 object lock or inverted cold-boot ordering breaches R-019/R-021.
    w9 = build_world("d9_")
    s9 = z3.Solver()
    for idx, ax in enumerate(domain_axioms(w9, facts=facts, priors=priors)):
        s9.assert_and_track(ax, f"axiom_{idx}")
    s9.assert_and_track(PREDICATES["r019_cold_boot_self_healing"](w9), "R-019")
    s9.assert_and_track(PREDICATES["r021_worm_backup_protection"](w9), "R-021")
    s9.assert_and_track(
        z3.Or(z3.Not(w9.worm_lock_enabled), z3.Not(w9.all_vms_onboot_and_ordered)),
        "unlocked_r2_or_inverted_boot",
    )
    c9 = s9.check()
    out["unlocked_r2_or_inverted_boot_order_trap"] = {
        "caught": c9 == z3.unsat,
        "result": str(c9),
        "unsat_core": sorted(str(c) for c in s9.unsat_core()) if c9 == z3.unsat else [],
    }

    # 10. Dead alert, cron-jitter flap, or missing compensating TCP tunnel breaches R-021/R-023.
    w10 = build_world("d10_")
    s10 = z3.Solver()
    for idx, ax in enumerate(domain_axioms(w10, facts=facts, priors=priors)):
        s10.assert_and_track(ax, f"axiom_{idx}")
    s10.assert_and_track(PREDICATES["r021_worm_backup_protection"](w10), "R-021")
    s10.assert_and_track(PREDICATES["r023_circuit_breakers"](w10), "R-023")
    s10.assert_and_track(
        z3.Or(
            z3.And(w10.alert_storage_warn_pct == 75, w10.code_storage_halt_pct == 70),
            w10.alert_daily_backup_stale_hours == w10.code_prod_backup_period_hours,
            z3.Not(w10.deploy_uses_cf_tcp_tunnel_forwarder),
        ),
        "alert_inversion_or_missing_tunnel",
    )
    c10 = s10.check()
    out["code_alert_inversion_and_missing_tunnel_trap"] = {
        "caught": c10 == z3.unsat,
        "result": str(c10),
        "unsat_core": sorted(str(c) for c in s10.unsat_core()) if c10 == z3.unsat else [],
    }

    return out
