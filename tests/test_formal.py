"""Tests for the Z3 legislative solver pilot (Gate A, Gate B, deadlocks, Wiki parity)."""

from __future__ import annotations

import copy
from pathlib import Path

from lib.formal import (
    WIKI_PILOT_PATH,
    check_laws,
    check_repo,
    compute_impact,
    load_laws,
    load_ratchet,
    render_wiki,
    simulate_deadlocks,
    validate_law_graph,
)
from lib.names import FACTS_PATH, load_facts


def test_law_graph_and_gate_a_consistent_and_non_redundant() -> None:
    laws = load_laws()
    assert validate_law_graph(laws) == []

    ga = check_laws(laws)
    assert ga.consistent is True
    assert ga.errors == []
    assert ga.unsat_core == []

    for lid, info in ga.redundancy.items():
        assert info["non_redundant"] is True, f"{lid} unexpectedly redundant"
        assert info["omission_witness"], f"{lid} missing omission witness"

    assert ga.proposal_checks["R-028"]["consistent"] is True
    assert ga.proposal_checks["R-028"]["non_redundant"] is True


def test_three_hop_impact_closure() -> None:
    laws = load_laws()
    r_delta, mod_delta, v_delta = compute_impact(laws, "R-004")
    assert r_delta == ["R-004", "R-010", "R-028"]
    assert mod_delta == ["MOD-02", "MOD-03", "MOD-04", "MOD-06"]
    assert v_delta == ["V-M1-01", "V-M4-01"]


def test_four_adversarial_deadlock_simulations_caught() -> None:
    sims = simulate_deadlocks(load_laws())
    assert set(sims) == {
        "contradictory_proposal",
        "redundant_proposal",
        "owner_self_review_deadlock",
        "naive_wan_vs_rescue_deadlock",
    }
    for name, info in sims.items():
        assert info["caught"] is True, f"deadlock probe failed: {name} -> {info}"
    assert "R-011" in sims["contradictory_proposal"]["unsat_core"]
    assert "R-001" in sims["owner_self_review_deadlock"]["unsat_core"]
    assert "R-004" in sims["naive_wan_vs_rescue_deadlock"]["unsat_core"]
    assert sims["naive_wan_vs_rescue_deadlock"]["deprecated_pending_unlock"] is True


def test_live_repo_gate_b_has_no_hard_errors() -> None:
    gb = check_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet())
    assert gb.hard_errors == []
    assert any(msg.startswith("R-001 ") for msg in gb.passed_checks)
    assert any(msg.startswith("R-004 ") for msg in gb.passed_checks)
    assert any(msg.startswith("R-010 ") for msg in gb.passed_checks)


def test_gate_b_ratcheted_catches_ram_runner00_and_openbao_violations(tmp_path: Path) -> None:
    laws = load_laws()
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    facts["machines"]["runner00"] = {"ip": "10.73.1.10", "ram_gb": 5, "disk_gib": 100}
    facts["machines"]["ubuntu102"] = {"ip": "10.73.1.102", "ram_gb": 8, "disk_gib": 160}
    facts["machines"]["data00"] = {"ip": "10.73.1.30", "ram_gb": 16, "disk_gib": 200}
    facts["machines"]["prod00"] = {"ip": "10.73.1.40", "ram_gb": 14, "disk_gib": 160}
    facts["machines"]["ubuntu100"] = {"ip": "10.73.1.100", "ram_gb": 10, "disk_gib": 160}
    facts["machines"]["dokploy00"] = {"ip": "10.73.1.20", "ram_gb": 4, "disk_gib": 60}
    facts["machines"]["gateway00"] = {"ip": "10.73.1.1", "ram_gb": 2, "disk_gib": 16}
    facts["capacity"]["host_ram_gb"] = 4
    facts["flows"] = [
        {"from": "ubuntu102", "to": "dokploy00", "ports": [8200], "enabled": True},
        {"from": "all_vms", "to": "internet", "ports": [443], "deny_ports": [25]},
    ]
    co = tmp_path / "CODEOWNERS"
    co.write_text("/production.json @example\n", encoding="utf-8")

    ratchet = {"ratcheted_gates": ["V-M1-01", "V-M2-01"], "pending_gates": []}
    gb = check_repo(facts, laws, ratchet, codeowners_path=co)
    err_ids = {msg.split(" ", 1)[0] for msg in gb.hard_errors}
    assert {"R-003", "R-007", "R-011"}.issubset(err_ids)


def test_wiki_pilot_page_matches_rendered_output() -> None:
    expected = render_wiki(load_laws(), load_ratchet())
    assert WIKI_PILOT_PATH.is_file()
    assert WIKI_PILOT_PATH.read_text(encoding="utf-8") == expected
