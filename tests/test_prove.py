"""Z3 proof engine tests: consistency, non-redundancy, theorems, traps, and Wiki parity."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
import z3

from formal.engine import (
    PREDICATES,
    build_axioms,
    compute_backoff_11th_call_sec,
    compute_impact,
    load_laws,
    load_priors,
    prove_laws,
    validate_law_files,
    validate_laws,
    validate_priors,
    validate_world_coupling,
)
from formal.engine.priors import version_in_capability_interval
from formal.engine.prove import prove_non_vacuous
from formal.model.world import build_world
from lib.ssot import FACTS_PATH, load_facts


def _solve_unsat_core(
    prefix: str, pred_ids: list[str], extra: list[tuple[str, z3.BoolRef]], laws: list[dict]
) -> set[str]:
    w = build_world(prefix)
    s = z3.Solver()
    for idx, ax in enumerate(build_axioms(w, laws=laws)):
        s.assert_and_track(ax, f"axiom_{idx}")
    by_id = {law["id"]: law for law in laws}
    for lid in pred_ids:
        s.assert_and_track(PREDICATES[by_id[lid]["predicate"]](w), lid)
    for label, expr in extra:
        s.assert_and_track(expr, label)
    assert s.check() == z3.unsat
    return {str(c) for c in s.unsat_core()}


@pytest.mark.proof
def test_laws_prove_consistent_non_redundant_and_necessary() -> None:
    facts = load_facts(FACTS_PATH)
    priors = load_priors()
    laws = load_laws()
    assert validate_law_files() == []
    assert validate_priors(priors) == []
    assert validate_laws(laws, facts=facts, priors=priors) == []

    pr = prove_laws(laws, facts=facts, priors=priors)
    assert pr.consistent is True
    assert pr.errors == []
    assert pr.unsat_core == []
    assert len(pr.theorem_proofs) == 9
    assert {
        "F-R008-ZERO-CLIENT-MOBILE-RESCUE-NO-VPN",
        "F-R009-VPS-SEVEN-DAY-DISCONNECT-AUTONOMY",
        "F-STRATA-UPPER-CRASH-LOWER-UNAFFECTED",
    } <= set(pr.theorem_proofs)
    for tid, info in pr.theorem_proofs.items():
        assert info["proven"] is True, f"{tid} failed: {info}"
        assert info["vacuous"] is False, f"{tid} vacuous"
        assert info["dead_weight_laws"] == [], f"{tid} dead weight: {info['dead_weight_laws']}"

    for lid, info in pr.redundancy.items():
        assert info["non_redundant"] is True, f"{lid} unexpectedly redundant"
        assert info["omission_witness"], f"{lid} missing omission witness"

    for pid in ("R-027", "R-028", "R-029", "R-030"):
        assert pr.proposal_checks[pid]["consistent"] is True
        assert pr.proposal_checks[pid]["non_redundant"] is True

    by_id = {law["id"]: law for law in laws}
    assert by_id["R-006"]["status"] == "Deprecated"
    assert by_id["R-006"]["superseded_by"] == "R-001"
    assert by_id["R-006"].get("predicate") is None
    for lid in ("R-008", "R-009", "R-015", "R-016"):
        assert by_id[lid]["status"] == "Confirmed"


@pytest.mark.proof
def test_conflicting_and_text_only_proposals_are_advisory() -> None:
    laws = load_laws()
    laws.append(
        {
            "id": "R-999",
            "title": "Text-only draft proposal",
            "status": "Proposal",
            "priority": "P2",
            "depends_on": ["R-001"],
            "enforced_by": ["MOD-01"],
            "ratchet_at": "V-M4-01",
            "predicate": None,
            "clauses": ["Draft placeholder."],
        }
    )
    laws.append(
        {
            "id": "R-998",
            "title": "Conflicting amendment proposal",
            "status": "Proposal",
            "priority": "P2",
            "depends_on": ["R-011"],
            "enforced_by": ["MOD-03"],
            "ratchet_at": "V-M4-01",
            "predicate": "prop_bot_openbao",
            "clauses": ["Allow bot sandbox to reach OpenBao."],
        }
    )
    pr = prove_laws(
        laws,
        proposal_predicates={
            "prop_bot_openbao": lambda w: w.bao_edge(w.nodes["ubuntu102"], w.nodes["dokploy00"])
        },
    )
    assert pr.consistent is True
    assert pr.errors == []
    assert pr.proposal_checks["R-999"]["mode"] == "text_only"
    assert pr.proposal_checks["R-998"]["consistent"] is False
    assert "R-011" in pr.proposal_checks["R-998"]["advisory_conflicts"]


@pytest.mark.proof
def test_law_file_status_boundaries_and_schema_guards(tmp_path: Path) -> None:
    bad_confirmed = tmp_path / "confirmed.yaml"
    bad_confirmed.write_text(
        "schema_version: 1\nlaws:\n"
        "  - id: R-901\n    title: Stray proposal\n    status: Proposal\n"
        "    priority: P2\n    clauses: ['Draft.']\n",
        encoding="utf-8",
    )
    bad_proposals = tmp_path / "proposals.yaml"
    bad_proposals.write_text(
        "schema_version: 1\nproposals:\n"
        "  - id: R-902\n    title: Promoted entry\n    status: Confirmed\n"
        "    priority: P2\n    predicate: r001_sovereignty\n    clauses: ['Bad.']\n",
        encoding="utf-8",
    )
    ratchet = tmp_path / "ratchet.yaml"
    ratchet.write_text("schema_version: 1\n")
    errs = validate_law_files(bad_confirmed, bad_proposals, ratchet)
    assert any("Proposal status is disallowed in confirmed.yaml" in e for e in errs)
    assert any("only allows status 'Proposal'" in e for e in errs)

    bad_laws = copy.deepcopy(load_laws())
    bad_laws.append(
        {
            "id": "R-007",
            "title": "Duplicate",
            "status": "Deprecated",
            "priority": "P0",
            "superseded_by": "R-999",
            "enforced_by": ["MOD-99"],
            "predicate": "r001_sovereignty",
            "clauses": ["Dup."],
        }
    )
    gerrs = validate_laws(bad_laws)
    assert any("duplicate law id" in e for e in gerrs)

    dep_laws = copy.deepcopy(load_laws())
    dep_laws[4]["superseded_by"] = "R-999"
    dep_laws[4]["enforced_by"] = ["MOD-99"]
    dep_laws[4]["status"] = "Deprecated-Pending"
    derrs = validate_laws(dep_laws)
    assert any("MOD-99" in e for e in derrs)

    # Deprecated tombstone with an active predicate is rejected.
    zombie_laws = [
        {**law, "predicate": "r001_sovereignty"} if law["id"] == "R-007" else law
        for law in load_laws()
    ]
    assert any("tombstone" in e for e in validate_laws(zombie_laws))

    pr_pending = prove_laws(
        [
            {**law, "status": "Deprecated-Pending", "predicate": "r018_single_iac_promotion"}
            if law["id"] == "R-007"
            else law
            for law in load_laws()
        ]
    )
    assert pr_pending.consistent is True
    assert any("Deprecated-Pending law R-007" in n for n in pr_pending.advisory_notices)

    assert validate_world_coupling() == []
    bad_prior = copy.deepcopy(load_laws())
    bad_prior[1]["prior_refs"].append("nonexistent_prior")
    assert any("nonexistent_prior" in e for e in validate_laws(bad_prior))


@pytest.mark.proof
def test_dead_weight_law_detection_and_r028_promotion_stays_proven() -> None:
    w = build_world("dw_")
    res = prove_non_vacuous(
        [("R-A", w.gw_up), ("R-B", w.cf_up)],
        ("neg", z3.Not(w.gw_up)),
        required_laws={"R-A", "R-B"},
    )
    assert res["proven"] is False
    assert res["dead_weight_laws"] == ["R-B"]

    # Promoting R-028 and R-030, or tightening an R-005 param, keeps the laws consistent.
    promoted = [
        {**law, "status": "Confirmed"} if law["id"] in {"R-028", "R-030"} else law
        for law in load_laws()
    ]
    tighter_r5 = [
        {**law, "params": {"host_rollback_max_minutes": 5}} if law["id"] == "R-005" else law
        for law in load_laws()
    ]
    for changed in (promoted, tighter_r5):
        pr = prove_laws(changed)
        assert pr.consistent is True and pr.errors == []


def test_networkx_impact_closure_and_cycle_detection() -> None:
    laws = load_laws()
    r4_d, m4_d, v4_d = compute_impact(laws, "R-004")
    assert r4_d == ["R-004", "R-005", "R-008", "R-010", "R-022", "R-027", "R-028"]
    assert m4_d == ["MOD-02", "MOD-03", "MOD-04", "MOD-06", "MOD-08"]
    for req in ("V-M1-01", "V-M2-01", "V-M2-07", "V-M3-00", "V-M4-01", "V-M4-02"):
        assert req in v4_d
    # Unratified M4 gates not tied to R_delta must stay excluded.
    assert "V-M4-03" not in v4_d and "V-M4-04" not in v4_d

    r_d, m_d, v_d = compute_impact(laws, "R-002")
    assert r_d == ["R-002", "R-023"]
    assert m_d == ["MOD-07", "MOD-08"]
    assert "V-M2-08" in v_d and "V-M2-09" in v_d and "V-M3-07" in v_d

    # V2.2 worked example: deprecated R-007 traces to MOD-01/03/04 and active delivery gates.
    r7_d, m7_d, v7_d = compute_impact(laws, "R-007")
    assert r7_d == ["R-007"]
    assert m7_d == ["MOD-01", "MOD-03", "MOD-04"]
    assert "V-M2-01" in v7_d and "V-M2-04" in v7_d and "V-M2-07" in v7_d

    cyclic = copy.deepcopy(laws)
    for law in cyclic:
        if law["id"] == "R-001":
            law["depends_on"] = ["R-004"]
    assert any("dependency cycle" in e for e in validate_laws(cyclic))


def test_r013_backoff_math_and_topology_compensation_axioms() -> None:
    assert compute_backoff_11th_call_sec(5, 2, 1200) == 3675
    assert compute_backoff_11th_call_sec(5, 2, 1024) == 3323
    assert compute_backoff_11th_call_sec(5, 1, 1200) == 50

    laws = load_laws()
    facts = load_facts(FACTS_PATH)
    priors = load_priors()
    w = build_world("q_")
    s = z3.Solver()
    for idx, ax in enumerate(build_axioms(w, facts=facts, priors=priors, laws=laws)):
        s.assert_and_track(ax, f"axiom_{idx}")
    s.assert_and_track(PREDICATES["r013_secrets_and_op_quota"](w), "R-013")
    s.assert_and_track(w.daily_op_cli_calls == 250, "quota_overflow")
    assert s.check() == z3.unsat
    assert "R-013" in {str(c) for c in s.unsat_core()}

    w1 = build_world("topo1_")
    s1 = z3.Solver()
    s1.add(
        *build_axioms(w1, facts=facts, priors=priors, laws=laws),
        w1.reject_wan_write_coupling == z3.BoolVal(True),
        w1.prod_data_reproducible_in_diurnal_cycle == z3.BoolVal(False),
    )
    assert s1.check() == z3.sat
    assert z3.is_true(s1.model().evaluate(w1.prod_uses_sync_replication))
    assert s1.model().evaluate(w1.prod_derived_rpo_hours).as_long() == 0

    w2 = build_world("topo2_")
    s2 = z3.Solver()
    s2.add(
        *build_axioms(w2, facts=facts, priors=priors, laws=laws),
        w2.reject_wan_write_coupling == z3.BoolVal(True),
        w2.prod_data_reproducible_in_diurnal_cycle == z3.BoolVal(True),
        w2.code_prod_backup_period_hours == 24,
    )
    assert s2.check() == z3.sat
    assert z3.is_false(s2.model().evaluate(w2.prod_uses_sync_replication))
    assert s2.model().evaluate(w2.prod_derived_rpo_hours).as_long() == 24

    w3 = build_world("cap_")
    s3 = z3.Solver()
    s3.add(
        *build_axioms(w3, facts=facts, priors=priors, laws=laws),
        PREDICATES["r021_worm_backup_protection"](w3),
        z3.Not(w3.deploy_uses_cf_tcp_tunnel_forwarder),
    )
    assert s3.check() == z3.unsat

    rustfs_cap = priors["component_capabilities"]["rustfs_strict_full_disk_safety"]
    assert version_in_capability_interval("1.0.7", rustfs_cap) is True
    assert version_in_capability_interval("1.9.2", rustfs_cap) is True
    assert version_in_capability_interval("1.0.6", rustfs_cap) is False
    assert version_in_capability_interval("2.0.0", rustfs_cap) is False
    assert version_in_capability_interval("1.0.7-rc.1", rustfs_cap) is False
    assert version_in_capability_interval("latest", rustfs_cap) is False


def test_ten_adversarial_counterexample_traps_caught() -> None:
    """Prove Z3 catches all 10 historical legislative traps."""
    laws = load_laws()
    confirmed_ids = [law["id"] for law in laws if law["status"] == "Confirmed"]

    w_c = build_world("t1_")
    assert "R-011" in _solve_unsat_core(
        "t1_", confirmed_ids,
        [("bot_ctrl", w_c.bao_edge(w_c.nodes["ubuntu102"], w_c.nodes["dokploy00"]))], laws,
    )

    w_r = build_world("t2_")
    sr = z3.Solver()
    sr.add(*build_axioms(w_r, laws=laws))
    for lid in confirmed_ids:
        sr.add(PREDICATES[next(x["predicate"] for x in laws if x["id"] == lid)](w_r))
    sr.add(
        z3.Not(
            z3.And(z3.Not(w_r.bot_reaches_prod_multihop), z3.Not(w_r.owner_cred_on_any_machine))
        )
    )
    assert sr.check() == z3.unsat

    w3 = build_world("t3_")
    assert "R-001" in _solve_unsat_core(
        "t3_",
        ["R-001"],
        [("req", w3.ruleset_requires_codeowner), ("no_byp", z3.Not(w3.owner_in_bypass_actors))],
        laws,
    )
    w4 = build_world("t4_")
    assert "R-004" in _solve_unsat_core(
        "t4_",
        ["R-004"],
        [
            ("gw_dn", z3.Not(w4.gw_up)),
            ("naive", z3.Not(z3.Or(w4.inbound_wan_port_count > 0, w4.rescue_survives))),
            ("ts", w4.ts_up),
        ],
        laws,
    )
    w5 = build_world("t5_")
    assert "R-017" in _solve_unsat_core(
        "t5_", ["R-017"], [("unlock", z3.Not(w5.codeowners_locks_trust_root))], laws,
    )
    w6 = build_world("t6_")
    assert "R-018" in _solve_unsat_core(
        "t6_", ["R-018"], [("main_facts", w6.unapproved_main_facts_read)], laws,
    )
    w7 = build_world("t7_")
    assert "R-024" in _solve_unsat_core(
        "t7_", ["R-004", "R-024"],
        [("exp_ts", w7.new_internal_vm_installs_tailscale), ("ts4", w7.ts_node_count == 4)], laws,
    )
    w8 = build_world("t8_")
    core8 = _solve_unsat_core(
        "t8_", ["R-002", "R-023", "R-024"],
        [("bad", z3.Or(w8.bot_sandbox_installs_tailscale, w8.bot_snapshot_rollback_sec > 9))],
        laws,
    )
    assert "R-024" in core8 and ({"R-002", "R-023"} & core8)
    w9 = build_world("t9_")
    assert "R-021" in _solve_unsat_core(
        "t9_", ["R-019", "R-021"],
        [("bad", z3.Or(z3.Not(w9.worm_lock_enabled), z3.Not(w9.all_vms_onboot_and_ordered)))], laws,
    )
    w10 = build_world("t10_")
    core10 = _solve_unsat_core(
        "t10_", ["R-021", "R-023"],
        [("bad", z3.Or(
            z3.And(w10.alert_storage_warn_pct == 75, w10.code_storage_halt_pct == 70),
            w10.alert_daily_backup_stale_hours == w10.code_prod_backup_period_hours,
            z3.Not(w10.deploy_uses_cf_tcp_tunnel_forwarder),
        ))],
        laws,
    )
    assert {"R-021", "R-023"} <= core10


def test_v22_complete_30_laws_id_set_and_r025_param_bounds() -> None:
    """Assert full R-001..R-030 coverage matching Design V2.2 (#68 Done when)."""
    laws = load_laws()
    all_ids = [law["id"] for law in laws]
    assert len(all_ids) == 30
    assert set(all_ids) == {f"R-{i:03d}" for i in range(1, 31)}

    confirmed_ids = [law["id"] for law in laws if law["status"] == "Confirmed"]
    deprecated_ids = [law["id"] for law in laws if law["status"] == "Deprecated"]
    proposal_ids = [law["id"] for law in laws if law["status"] == "Proposal"]

    expected_v22_confirmed = [
        "R-001", "R-002", "R-003", "R-004", "R-005",
        "R-008", "R-009", "R-010", "R-011", "R-012", "R-013",
        "R-015", "R-016", "R-017", "R-018", "R-019", "R-020",
        "R-021", "R-022", "R-023", "R-024", "R-025", "R-026",
    ]
    assert confirmed_ids == expected_v22_confirmed
    assert deprecated_ids == ["R-006", "R-007", "R-014"]
    assert proposal_ids == ["R-027", "R-028", "R-029", "R-030"]

    bad_r25 = copy.deepcopy(laws)
    for law in bad_r25:
        if law["id"] == "R-025":
            law["params"]["max_glue_to_compose_ratio"] = 4
    errs = validate_laws(bad_r25, facts=load_facts(FACTS_PATH), priors=load_priors())
    assert any("max_glue_to_compose_ratio" in e for e in errs)
