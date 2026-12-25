"""Tests for formal laws, empirical priors, fault-survival proofs, and Gate B strictness."""

from __future__ import annotations

import copy
from pathlib import Path

import z3

from lib.formal import (
    PREDICATES,
    WIKI_PILOT_PATH,
    build_world,
    check_laws,
    check_repo,
    compute_backoff_11th_call_sec,
    compute_impact,
    domain_axioms,
    load_confirmed_laws,
    load_laws,
    load_priors,
    load_proposals,
    load_ratchet,
    render_wiki,
    simulate_deadlocks,
    validate_clause_coverage,
    validate_law_graph,
    validate_priors,
    validate_world_coupling,
)
from lib.names import FACTS_PATH, build_names_table, load_facts
from lib.remote_dev import build_probe_script
from lib.ssot import compute_disk_summary, get_internal_domain, vps_canary_allowlist
from lib.validate import validate_capacity, validate_flows


def test_law_graph_and_gate_a_consistent_and_non_redundant() -> None:
    facts = load_facts(FACTS_PATH)
    priors = load_priors()
    laws = load_laws()
    assert validate_priors(priors) == []
    assert validate_law_graph(laws, priors=priors) == []

    ga = check_laws(laws, facts=facts, priors=priors)
    assert ga.consistent is True
    assert ga.errors == []
    assert ga.unsat_core == []
    assert len(ga.fault_proofs) == 13
    assert all(info["proven"] is True for info in ga.fault_proofs.values())
    assert all(info["vacuous"] is False for info in ga.fault_proofs.values())
    assert all(info["dead_weight_laws"] == [] for info in ga.fault_proofs.values())

    for lid, info in ga.redundancy.items():
        assert info["non_redundant"] is True, f"{lid} unexpectedly redundant"
        assert info["omission_witness"], f"{lid} missing omission witness"

    assert ga.proposal_checks["R-028"]["consistent"] is True
    assert ga.proposal_checks["R-028"]["non_redundant"] is True


def test_conflicting_and_text_only_proposals_never_break_gate_a() -> None:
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
    ga = check_laws(laws, proposal_predicates={"prop_bot_openbao": lambda w: w.bot_to_ctrl})
    assert ga.consistent is True
    assert ga.errors == []
    assert ga.proposal_checks["R-999"]["mode"] == "text_only"
    assert ga.proposal_checks["R-998"]["consistent"] is False
    assert "R-011" in ga.proposal_checks["R-998"]["advisory_conflicts"]


def test_r013_backoff_math_and_fixed_retry_rejected() -> None:
    assert compute_backoff_11th_call_sec(5, 2, 1200) == 3675
    assert compute_backoff_11th_call_sec(5, 2, 1024) == 3323
    assert compute_backoff_11th_call_sec(5, 1, 1200) == 50

    laws = load_laws()
    facts = load_facts(FACTS_PATH)
    ratchet = load_ratchet()
    for bad_cap, bad_mult in ((300, 2), (1024, 2), (1200, 1)):
        bad_priors = copy.deepcopy(load_priors())
        op_q = bad_priors["vendor_and_platform_priors"]["onepassword_individual_quota"]
        op_q["unseal_backoff_cap_sec"] = bad_cap
        op_q["unseal_backoff_multiplier"] = bad_mult
        gb_bad = check_repo(facts, laws, ratchet, priors=bad_priors)
        assert any(
            e.startswith("R-013 ") and "backoff quota breach" in e for e in gb_bad.hard_errors
        )

    w = build_world("q_")
    s = z3.Solver()
    for idx, ax in enumerate(domain_axioms(w)):
        s.assert_and_track(ax, f"axiom_{idx}")
    s.assert_and_track(PREDICATES["r013_secrets_and_op_quota"](w), "R-013")
    s.assert_and_track(w.daily_op_cli_calls == 250, "quota_overflow")
    assert s.check() == z3.unsat
    assert "R-013" in {str(c) for c in s.unsat_core()}


def test_r003_priors_reject_low_value_mitigation_and_detect_shock() -> None:
    laws = load_laws()
    facts = load_facts(FACTS_PATH)
    ratchet = load_ratchet()

    bad_priors = copy.deepcopy(load_priors())
    # Pretend UPS (1 c_hr = 0.01h) is wrongly claimed to be valid; Gate B catches it.
    bad_priors["sla"]["mitigation_min_saved_c_hr"] = 0
    gb_bad = check_repo(facts, laws, ratchet, priors=bad_priors)
    assert any(e.startswith("R-003 ") for e in gb_bad.hard_errors)

    # Simulate observed ISP outage spiking to 35.00h -> baseline 47.55h > 43.80h budget.
    spike_priors = copy.deepcopy(load_priors())
    for item in spike_priors["outage_priors"]:
        if item["id"] == "isp_or_ont_fault":
            item["observed_override_c_hr"] = 3500
    gb_spike = check_repo(facts, laws, ratchet, priors=spike_priors)
    assert any(e.startswith("R-003 ") for e in gb_spike.hard_errors)


def test_r012_single_point_perturbation() -> None:
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    facts["domain"] = "perturbed.example"
    facts["shared"]["bao"]["port"] = 18200
    facts["apps"]["rustfs"]["port"] = 19000
    facts["networks"]["lan"]["cidr"] = "192.168.88.0/24"
    facts["networks"]["lan"]["reserved"] = {
        "pve_host": "192.168.88.200",
        "gateway00": "192.168.88.201",
        "router": "192.168.88.254",
    }
    facts["machines"]["gateway00"]["lan_ip"] = "192.168.88.201"
    facts["capacity"]["total_ram_gb"] = 90  # floor=60, ceil=120

    assert get_internal_domain(facts) == "in.perturbed.example"
    table = build_names_table(facts)
    assert table["shared"]["bao"]["internal_host"] == "bao.in.perturbed.example"
    assert table["shared"]["bao"]["port"] == 18200
    assert table["instances"]["canary:production"]["domain"] == "todo.perturbed.example"
    assert table["instances"]["rustfs:production"]["internal_host"] == "s3.in.perturbed.example"

    allow = vps_canary_allowlist(facts)
    assert 18200 in allow["dokploy00"]
    assert 19000 in allow["data00"]

    probe = build_probe_script(facts)
    assert "19000" in probe

    assert validate_capacity(facts) == []
    bad = copy.deepcopy(facts)
    bad["flows"].append({"from": "ubuntu102", "to": "dokploy00", "ports": [18200]})
    bad["flows"].append({"from": "ubuntu100", "to": "data00", "ports": [19000]})
    ferrs = validate_flows(bad)
    assert any("18200" in e for e in ferrs)
    assert any("19000" in e for e in ferrs)

    laws = load_laws()
    perturbed_priors = copy.deepcopy(load_priors())
    perturbed_priors["vendor_and_platform_priors"]["proxmox_memory_and_lvm_thin"][
        "host_usable_ram_gb_const"
    ] = 90
    ratchet = {"ratcheted_gates": ["V-M1-01", "V-M2-01"], "pending_gates": []}
    co_path = Path(__file__).resolve().parents[1] / ".github" / "CODEOWNERS"
    gb_bad = check_repo(bad, laws, ratchet, codeowners_path=co_path, priors=perturbed_priors)
    assert any("18200" in e and "19000" in e for e in gb_bad.hard_errors)
    assert not any(e.startswith("R-026 ") for e in gb_bad.hard_errors)


def test_three_hop_impact_closure() -> None:
    laws = load_laws()
    r_delta, mod_delta, v_delta = compute_impact(laws, "R-004")
    assert r_delta == ["R-004", "R-005", "R-010", "R-028"]
    assert mod_delta == ["MOD-02", "MOD-03", "MOD-04", "MOD-06"]
    assert v_delta == ["V-M1-01", "V-M2-01", "V-M4-01"]


def test_ten_adversarial_deadlock_simulations_caught() -> None:
    sims = simulate_deadlocks(load_laws())
    assert set(sims) == {
        "contradictory_proposal",
        "redundant_proposal",
        "owner_self_review_deadlock",
        "naive_wan_vs_rescue_deadlock",
        "unlocked_judge_deadlock",
        "unapproved_facts_follow_main_escalation",
        "pool_vm_expansion_with_tailscale_breaches_cap",
        "bot_tailscale_or_short_recall_breaches_isolation",
        "unlocked_r2_or_inverted_boot_order_trap",
        "code_alert_inversion_and_missing_tunnel_trap",
    }
    for name, info in sims.items():
        assert info["caught"] is True, f"deadlock probe failed: {name} -> {info}"
    assert "R-011" in sims["contradictory_proposal"]["unsat_core"]
    assert "R-001" in sims["owner_self_review_deadlock"]["unsat_core"]
    assert "R-004" in sims["naive_wan_vs_rescue_deadlock"]["unsat_core"]
    assert "R-017" in sims["unlocked_judge_deadlock"]["unsat_core"]
    assert "R-018" in sims["unapproved_facts_follow_main_escalation"]["unsat_core"]
    assert "R-024" in sims["pool_vm_expansion_with_tailscale_breaches_cap"]["unsat_core"]
    core8 = set(sims["bot_tailscale_or_short_recall_breaches_isolation"]["unsat_core"])
    assert "R-024" in core8 and ({"R-002", "R-023"} & core8)
    assert "R-021" in sims["unlocked_r2_or_inverted_boot_order_trap"]["unsat_core"]
    assert "R-021" in sims["code_alert_inversion_and_missing_tunnel_trap"]["unsat_core"]
    assert "R-023" in sims["code_alert_inversion_and_missing_tunnel_trap"]["unsat_core"]


def test_live_repo_gate_b_passes_all_ratcheted_gates() -> None:
    disk = compute_disk_summary(load_facts(FACTS_PATH))
    assert disk["total_disk_gib"] == 1216

    gb = check_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet())
    assert gb.hard_errors == []
    for lid in (
        "R-001",
        "R-003",
        "R-004",
        "R-005",
        "R-007",
        "R-010",
        "R-011",
        "R-012",
        "R-013",
        "R-014",
        "R-017",
        "R-018",
        "R-026",
    ):
        assert any(msg.startswith(f"{lid} ") for msg in gb.passed_checks), f"{lid} not passing"
    assert any(msg.startswith("R-005 [V-M2-02]:") for msg in gb.passed_checks)
    assert any(msg.startswith("R-026 [V-M2-02]:") for msg in gb.passed_checks)
    assert any(msg.startswith("R-013 [V-M2-03]:") for msg in gb.passed_checks)
    assert any(msg.startswith("R-026 [V-M2-06]:") for msg in gb.pending_findings)


def test_codeowners_owner_handle_and_exact_11_paths_enforced(tmp_path: Path) -> None:
    laws = load_laws()
    facts = load_facts(FACTS_PATH)
    ratchet = load_ratchet()
    real_co = Path(__file__).resolve().parents[1] / ".github" / "CODEOWNERS"
    co_lines = real_co.read_text(encoding="utf-8").splitlines()
    assert len(co_lines) == 11

    bad_owner = tmp_path / "CODEOWNERS_owner"
    bad_owner.write_text(
        "\n".join(line.replace("@wangzitian0", "@someone-else") for line in co_lines) + "\n",
        encoding="utf-8",
    )
    gb_owner = check_repo(facts, laws, ratchet, codeowners_path=bad_owner)
    assert any("R-017" in e and "bad_owners" in e for e in gb_owner.hard_errors)

    extra_path = tmp_path / "CODEOWNERS_extra"
    extra_path.write_text(
        "\n".join([*co_lines, "/README.md @wangzitian0"]) + "\n",
        encoding="utf-8",
    )
    gb_extra = check_repo(facts, laws, ratchet, codeowners_path=extra_path)
    assert any("R-017" in e and "extra=" in e for e in gb_extra.hard_errors)


def test_tristate_fail_blocks_unratcheted_and_pending_escalates_on_ratchet(tmp_path: Path) -> None:
    laws = load_laws()
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    co = Path(__file__).resolve().parents[1] / ".github" / "CODEOWNERS"

    bad_facts = copy.deepcopy(facts)
    bad_facts["machines"]["runner00"] = {"tier": "nonprod_app", "ip": "10.73.1.10", "ram_gb": 1}
    gb_fail = check_repo(bad_facts, laws, {"ratcheted_gates": ["V-M1-01"], "pending_gates": []})
    assert any(e.startswith("R-007 [V-M2-01]:") for e in gb_fail.hard_errors)

    bad_prod = tmp_path / "production.json"
    bad_prod.write_text('{"train": "train-0.0.0", "iac": "main", "apps": {}}\n', encoding="utf-8")
    gb_prod = check_repo(
        facts,
        laws,
        load_ratchet(),
        codeowners_path=co,
        production_path=bad_prod,
    )
    assert any(e.startswith("R-018 [V-M1-01]:") for e in gb_prod.hard_errors)

    # Ratcheting V-M2-02 passes on the live repo now that stacks/00-foundation/*.tf exists,
    # while an empty root still escalates PENDING artifact findings into hard errors.
    gb_m22_live = check_repo(facts, laws, {"ratcheted_gates": ["V-M1-01", "V-M2-02"]})
    assert gb_m22_live.hard_errors == []

    empty_root = tmp_path / "empty_repo"
    empty_root.mkdir()
    gb_m22_pending = check_repo(
        facts,
        laws,
        {"ratcheted_gates": ["V-M1-01", "V-M2-02"]},
        codeowners_path=co,
        root=empty_root,
    )
    assert any("R-005 [V-M2-02]:" in e for e in gb_m22_pending.hard_errors)
    assert any("R-026 [V-M2-02]:" in e for e in gb_m22_pending.hard_errors)

    gb_m23_live = check_repo(facts, laws, {"ratcheted_gates": ["V-M1-01", "V-M2-03"]})
    assert gb_m23_live.hard_errors == []

    gb_m23_pending = check_repo(
        facts,
        laws,
        {"ratcheted_gates": ["V-M1-01", "V-M2-03"]},
        codeowners_path=co,
        root=empty_root,
    )
    assert any("R-013 [V-M2-03]:" in e for e in gb_m23_pending.hard_errors)


def test_clause_coverage_and_world_coupling_invariants() -> None:
    laws = load_laws()
    assert validate_clause_coverage(laws) == []
    assert validate_world_coupling() == []

    bad = copy.deepcopy(laws)
    bad[0]["clauses"].append("Unmapped extra clause.")
    errs = validate_clause_coverage(bad)
    assert any(bad[0]["id"] in e and "CLAUSE_SPECS" in e for e in errs)

    bad_prior = copy.deepcopy(laws)
    bad_prior[1]["prior_refs"].append("nonexistent_prior")
    assert any("nonexistent_prior" in e for e in validate_law_graph(bad_prior))


def test_gate_b_multihop_ssh_pivot_all_vms_and_r026_bounds(tmp_path: Path) -> None:
    laws = load_laws()
    co = Path(__file__).resolve().parents[1] / ".github" / "CODEOWNERS"
    ratchet = {"ratcheted_gates": ["V-M1-01", "V-M2-01"], "pending_gates": []}

    good = copy.deepcopy(load_facts(FACTS_PATH))
    assert check_repo(good, laws, ratchet, codeowners_path=co).hard_errors == []

    # SSH-only flow from ubuntu102 to dokploy00:22 exposes local :8200/:3000 -> caught.
    ssh_pivot = copy.deepcopy(good)
    ssh_pivot["flows"].append(
        {"from": "ubuntu102", "to": "dokploy00", "ports": [22], "enabled": True}
    )
    gb_ssh = check_repo(ssh_pivot, laws, ratchet, codeowners_path=co)
    assert any(msg.startswith("R-011 ") and "dokploy00" in msg for msg in gb_ssh.hard_errors)

    # all_vms flow targeting prod00:443 -> caught by expanded _flow_edges.
    all_vms_bad = copy.deepcopy(good)
    all_vms_bad["flows"].append(
        {"from": "all_vms", "to": "prod00", "ports": [443], "enabled": True}
    )
    gb_all = check_repo(all_vms_bad, laws, ratchet, codeowners_path=co)
    assert any(msg.startswith("R-011 ") and "prod00" in msg for msg in gb_all.hard_errors)

    # Break R-026 floor, vcpu, and stateful min!=max.
    bad = copy.deepcopy(good)
    bad["capacity"]["ops00_min_ram_gb"] = 3  # total_min = 41 > 40
    bad["machines"]["ubuntu100"]["cpu"] = 16  # > 8
    bad["machines"]["dokploy00"]["min_ram_gb"] = 1  # stateful must lock min==max
    gb_bad = check_repo(bad, laws, ratchet, codeowners_path=co)
    assert any(msg.startswith("R-026 ") for msg in gb_bad.hard_errors)

    # Break R-026 ceiling (> 80 GB).
    over_ceil = copy.deepcopy(good)
    over_ceil["machines"]["ubuntu100"]["ram_gb"] = 35  # total_max = 84 > 80
    gb_ceil = check_repo(over_ceil, laws, ratchet, codeowners_path=co)
    assert any(msg.startswith("R-026 ") for msg in gb_ceil.hard_errors)


def test_r018_fails_closed_if_ansible_pull_script_missing(tmp_path: Path) -> None:
    (tmp_path / "scripts").mkdir()
    prod = tmp_path / "production.json"
    fake_sha = "1" * 40
    prod.write_text(
        f'{{"train": "train-0.0.0", "iac": "{fake_sha}", "apps": {{}}}}\n',
        encoding="utf-8",
    )
    co = Path(__file__).resolve().parents[1] / ".github" / "CODEOWNERS"
    gb = check_repo(
        load_facts(FACTS_PATH),
        load_laws(),
        load_ratchet(),
        codeowners_path=co,
        production_path=prod,
        root=tmp_path,
    )
    assert any("missing required scripts/ansible_pull_run.sh" in e for e in gb.hard_errors)


def test_wiki_pilot_page_matches_rendered_output() -> None:
    expected = render_wiki(
        load_confirmed_laws(),
        load_proposals(),
        load_ratchet(),
        priors=load_priors(),
    )
    assert WIKI_PILOT_PATH.is_file()
    assert WIKI_PILOT_PATH.read_text(encoding="utf-8") == expected
