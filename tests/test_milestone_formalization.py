"""Regression tests for single-source R x MOD x V orthogonality, milestone DAG, and V-M3 gates."""

from __future__ import annotations

import copy
import shutil
from pathlib import Path

import pytest

from formal.engine.laws import load_laws, load_ratchet, spec_gates_by_law
from formal.engine.milestones import (
    REQUIRED_V22_GATES,
    load_milestones,
    validate_milestone_orthogonality,
    validate_milestones_doc,
)
from formal.engine.modules import (
    load_modules,
    validate_module_law_orthogonality,
    validate_modules_doc,
)
from formal.engine.paths import FACTS_PATH, REPO_ROOT, load_facts
from formal.engine.registry import SPECS, ensure_formal_registered
from formal.engine.verify import verify_repo
from tests.pinned_copy import pin_canary_to_production


def _copy_minimal_repo(dst: Path) -> None:
    for rel in ("facts.yaml", "names.json", "production.json", "RUNBOOK.md"):
        shutil.copy2(REPO_ROOT / rel, dst / rel)
    for d in ("stacks", "modules", "services", "hosts", "scripts", ".github", "formal", "lib"):
        shutil.copytree(
            REPO_ROOT / d,
            dst / d,
            ignore=shutil.ignore_patterns("__pycache__", ".terraform", "*.pyc"),
        )
    pin_canary_to_production(dst)


def test_milestones_yaml_covers_all_23_v22_gates_and_barriers() -> None:
    doc = load_milestones()
    assert validate_milestones_doc(doc) == []
    assert {g["id"] for g in doc["gates"]} == REQUIRED_V22_GATES

    # Cycle in exec_after fails validation.
    cyclic = copy.deepcopy(doc)
    next(g for g in cyclic["gates"] if g["id"] == "V-M1-01")["exec_after"] = ["V-M2-02"]
    assert any("cycle" in e for e in validate_milestones_doc(cyclic))

    # M3 gate bypassing V-M2-10 fails validation.
    skip_barrier = copy.deepcopy(doc)
    next(g for g in skip_barrier["gates"] if g["id"] == "V-M3-00")["exec_after"] = ["V-M1-01"]
    assert any("V-M2-10" in e for e in validate_milestones_doc(skip_barrier))


@pytest.mark.proof
def test_milestone_orthogonality_catches_blank_drift_and_bad_ratchet() -> None:
    ensure_formal_registered()
    doc = load_milestones()
    laws = load_laws()
    ratchet = load_ratchet()
    spec_gates = spec_gates_by_law()
    assert validate_milestone_orthogonality(doc, laws, spec_gates, ratchet=ratchet) == []

    # Blank gate with zero Z3 clauses fails.
    blank_gates = copy.deepcopy(spec_gates)
    blank_gates["R-011"].discard("V-M3-00")
    assert any(
        "gate V-M3-00: has zero Z3 clauses in SPECS" in e
        for e in validate_milestone_orthogonality(doc, laws, blank_gates, ratchet=ratchet)
    )

    # Undeclared gate referenced by SPECS fails.
    extra_gates = copy.deepcopy(spec_gates)
    extra_gates["R-011"].add("V-M9-99")
    assert any(
        "undeclared milestone gates" in e
        for e in validate_milestone_orthogonality(doc, laws, extra_gates, ratchet=ratchet)
    )

    # Dangling ratchet_at on active law fails.
    bad_laws = copy.deepcopy(laws)
    next(law for law in bad_laws if law["id"] == "R-009")["ratchet_at"] = "V-M9-99"
    assert any(
        "V-M9-99" in e
        for e in validate_milestone_orthogonality(doc, bad_laws, spec_gates, ratchet=ratchet)
    )

    # Earlier non-closing ratchet_at fails downstream barrier check.
    early_laws = copy.deepcopy(laws)
    next(law for law in early_laws if law["id"] == "R-016")["ratchet_at"] = "V-M1-01"
    assert any(
        "neither verifies R-016 nor closes" in e
        for e in validate_milestone_orthogonality(doc, early_laws, spec_gates, ratchet=ratchet)
    )

    # Out-of-order ratchet and unratified M4 proposal gate fail MILESTONES check.
    bad_ratchet_order = {**ratchet, "ratcheted_gates": ["V-M1-01", "V-M2-03"]}
    vr_order = verify_repo(load_facts(FACTS_PATH), laws, bad_ratchet_order)
    assert any(
        e.startswith("MILESTONES:") and "without prerequisites" in e for e in vr_order.hard_errors
    )

    bad_ratchet_prop = {
        **ratchet,
        "ratcheted_gates": [
            "V-M1-01",
            *(f"V-M2-{i:02d}" for i in range(1, 11)),
            "V-M4-01",
        ],
    }
    vr_prop = verify_repo(load_facts(FACTS_PATH), laws, bad_ratchet_prop)
    assert any(
        e.startswith("MILESTONES:") and "before R-028 is Confirmed" in e
        for e in vr_prop.hard_errors
    )


def test_module_consumes_and_enforces_orthogonality() -> None:
    ensure_formal_registered()
    mods = load_modules()
    laws = load_laws()
    assert validate_modules_doc(mods) == []
    assert validate_module_law_orthogonality(laws, set(SPECS)) == []

    # Upward consumes (L0 consuming L5 capability) fails.
    bad_consume = copy.deepcopy(mods)
    next(u for u in bad_consume["units"] if u["id"] == "MOD-01")["consumes"] = [
        "prod_app_endpoints"
    ]
    assert any("non-lower unit" in e for e in validate_modules_doc(bad_consume))

    # Reverse-pruning failure: module enforced by zero Confirmed laws fails.
    bad_laws = copy.deepcopy(laws)
    for law in bad_laws:
        if law.get("status") == "Confirmed" and "MOD-02" in (law.get("enforced_by") or ()):
            law["enforced_by"] = [m for m in law["enforced_by"] if m != "MOD-02"]
    assert any(
        "module MOD-02: reverse-pruning violation" in e
        for e in validate_module_law_orthogonality(bad_laws, set(SPECS))
    )


@pytest.mark.proof
def test_upward_inventory_runtime_flow_fails_r016_poset() -> None:
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    facts["flows"].append(
        {"from": "gateway00", "to": "dokploy00", "ports": [8200], "purpose": "bad_upward"}
    )
    vr = verify_repo(facts, load_laws(), load_ratchet())
    r16 = [e for e in vr.hard_errors if e.startswith("R-016 [V-M2-07]:")]
    assert r16 and "unit_run_dep[MOD-03->MOD-04.ctrl]" in r16[0]


@pytest.mark.proof
def test_m3_gates_fail_on_break_it_mutations(tmp_path: Path) -> None:
    facts_base = load_facts(FACTS_PATH)
    laws = load_laws()
    ratchet = load_ratchet()

    # V-M3-00 (R-011): inbound VPS -> prod00 m3_migration flow fails.
    f_mig = copy.deepcopy(facts_base)
    f_mig["flows"].append(
        {
            "from": "vps00",
            "to": "prod00",
            "ports": [22],
            "phase": "m3_migration",
            "enabled": False,
        }
    )
    vr_mig = verify_repo(f_mig, laws, ratchet)
    assert any(e.startswith("R-011 [V-M3-00]:") for e in vr_mig.hard_errors)

    # V-M3-01 (R-012): loopback 127.0.0.1 passes; hardcoded private IP in compose fails.
    vr_clean = verify_repo(facts_base, laws, ratchet)
    assert any(msg.startswith("R-012 [V-M3-01]:") for msg in vr_clean.passed_checks)
    _copy_minimal_repo(tmp_path)
    canary = tmp_path / "services" / "canary" / "compose.yaml"
    canary.write_text(
        canary.read_text(encoding="utf-8") + "\n# bad: 10.73.1.30\n", encoding="utf-8"
    )
    vr_ip = verify_repo(facts_base, laws, ratchet, root=tmp_path)
    assert any(e.startswith("R-012 [V-M3-01]:") for e in vr_ip.hard_errors)

    # V-M3-02 (R-015): portal switched away from Cloudflare Access fails.
    f_portal = copy.deepcopy(facts_base)
    f_portal["apps"]["portal"]["access"] = "public"
    vr_portal = verify_repo(f_portal, laws, ratchet)
    assert any(e.startswith("R-015 [V-M3-02]:") for e in vr_portal.hard_errors)

    # V-M3-03 (R-026): data00 dedicated rustfs disk shrunk below 300 GiB fails.
    f_disk = copy.deepcopy(facts_base)
    f_disk["machines"]["data00"]["extra_disks"][0]["size_gib"] = 200
    vr_disk = verify_repo(f_disk, laws, ratchet)
    assert any(e.startswith("R-026 [V-M3-03]:") for e in vr_disk.hard_errors)

    # V-M3-05 (R-018): unpinned production route enabled in public_routes fails.
    f_route = copy.deepcopy(facts_base)
    f_route["public_routes"] = ["finance_report:production"]
    vr_route = verify_repo(f_route, laws, ratchet)
    assert any(e.startswith("R-018 [V-M3-05]:") for e in vr_route.hard_errors)
