"""Tests for Batch 1 legislative codex, non-blocking proposals, and upgraded Z3 solver."""

from __future__ import annotations

import copy
from pathlib import Path

from lib.formal import (
    WIKI_PILOT_PATH,
    check_laws,
    check_repo,
    compute_impact,
    load_confirmed_laws,
    load_laws,
    load_proposals,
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
    assert any("R-998" in msg for msg in ga.advisory_notices)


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


def test_gate_b_multihop_r011_and_r026_overcommit_bounds(tmp_path: Path) -> None:
    laws = load_laws()
    co = tmp_path / "CODEOWNERS"
    co.write_text("/production.json @example\n", encoding="utf-8")
    ratchet = {"ratcheted_gates": ["V-M1-01", "V-M2-01"], "pending_gates": []}

    # Compliant 60 +/- 1/3 config: host(3)+fixed(1+3+16+12=32) + burst_min(2+2+1=5) = 40 <= 40,
    # total max = 3+32+8+9+6 = 58 <= 80, single-layer balloon on burst with swap >= 2.
    good = copy.deepcopy(load_facts(FACTS_PATH))
    good["capacity"] = {
        "host_ram_gb": 3,
        "ops00_ram_gb": 8,
        "ops00_min_ram_gb": 2,
        "total_ram_gb": 60,
        "thin_pool_gib": 1630,
        "thin_pool_max_ratio": 0.85,
        "host_backup_disk_gib": 200,
    }
    good["machines"] = {
        "gateway00": {"cpu": 2, "ram_gb": 1, "disk_gib": 16, "swap_gib": 0, "ipfilter": False},
        "dokploy00": {"cpu": 4, "ram_gb": 3, "disk_gib": 60, "swap_gib": 2, "ipfilter": True},
        "data00": {
            "cpu": 8,
            "ram_gb": 16,
            "disk_gib": 200,
            "extra_disks": [{"name": "rustfs", "size_gib": 300}],
            "ipfilter": True,
        },
        "prod00": {"cpu": 8, "ram_gb": 12, "disk_gib": 160, "weight": 400, "ipfilter": True},
        "ubuntu100": {
            "cpu": 8,
            "min_ram_gb": 2,
            "max_ram_gb": 9,
            "disk_gib": 160,
            "swap_gib": 2,
            "balloon": True,
            "weight": 50,
            "ipfilter": True,
        },
        "ubuntu102": {
            "cpu": 8,
            "min_ram_gb": 1,
            "max_ram_gb": 6,
            "disk_gib": 80,
            "swap_gib": 4,
            "balloon": True,
            "weight": 100,
            "ipfilter": True,
        },
    }
    good["flows"] = [
        {"from": "all_vms", "to": "internet", "ports": [443], "deny_ports": [25]},
    ]
    assert check_repo(good, laws, ratchet, codeowners_path=co).hard_errors == []

    # Break R-011 via 2-hop pivot (ubuntu102 -> ubuntu100:22 -> dokploy00:8200) and R-026 floor/cpu.
    bad = copy.deepcopy(good)
    bad["capacity"]["ops00_min_ram_gb"] = 3  # total_min = 41 > 40
    bad["machines"]["ubuntu100"]["cpu"] = 16  # > 8
    bad["flows"].extend(
        [
            {"from": "ubuntu102", "to": "ubuntu100", "ports": [22], "enabled": True},
            {"from": "ubuntu100", "to": "dokploy00", "ports": [8200], "enabled": True},
        ]
    )
    gb_bad = check_repo(bad, laws, ratchet, codeowners_path=co)
    err_ids = {msg.split(" ", 1)[0] for msg in gb_bad.hard_errors}
    assert {"R-011", "R-026"}.issubset(err_ids)

    # Break R-026 ceiling (> 80 GB).
    over_ceil = copy.deepcopy(good)
    over_ceil["machines"]["ubuntu100"]["max_ram_gb"] = 35  # total_max = 84 > 80
    gb_ceil = check_repo(over_ceil, laws, ratchet, codeowners_path=co)
    assert any(msg.startswith("R-026 ") for msg in gb_ceil.hard_errors)


def test_wiki_pilot_page_matches_rendered_output() -> None:
    expected = render_wiki(load_confirmed_laws(), load_proposals(), load_ratchet())
    assert WIKI_PILOT_PATH.is_file()
    assert WIKI_PILOT_PATH.read_text(encoding="utf-8") == expected
