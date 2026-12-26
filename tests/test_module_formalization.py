"""Tests for MOD-01..08 11-stratum poset, file partition, and downward fault immunity."""

from __future__ import annotations

import copy
import shutil
from pathlib import Path
from typing import Any

import pytest

from lib.engine import verify as verify_mod
from lib.engine.laws import load_laws, load_ratchet
from lib.engine.modules import (
    REQUIRED_MODULES,
    compute_stratum_poset,
    load_modules,
    validate_modules_doc,
)
from lib.engine.paths import FACTS_PATH, REPO_ROOT, load_facts
from lib.engine.priors import load_priors
from lib.engine.verify import verify_repo
from lib.formal.ir import build_repo_ir


def _copy_minimal_repo(dst: Path) -> None:
    for rel in ("facts.yaml", "names.json", "production.json", "RUNBOOK.md"):
        shutil.copy2(REPO_ROOT / rel, dst / rel)
    for d in ("stacks", "modules", "services", "hosts", "scripts", ".github", "laws", "lib"):
        shutil.copytree(
            REPO_ROOT / d,
            dst / d,
            ignore=shutil.ignore_patterns("__pycache__", ".terraform", "*.pyc"),
        )


def test_modules_yaml_covers_all_eight_modules_and_valid_poset() -> None:
    doc = load_modules()
    assert validate_modules_doc(doc) == []
    assert {u["module"] for u in doc["units"]} == REQUIRED_MODULES
    poset = compute_stratum_poset(doc)
    assert "MOD-01" in poset["MOD-04.edge"]
    assert "MOD-04.ctrl" not in poset["MOD-04.edge"]
    assert "MOD-04.ctrl" not in poset["MOD-06.vps"]
    assert "MOD-05.obs" not in poset["MOD-06.prod"]
    assert "MOD-02" in poset["MOD-03"]

    bad_cycle = copy.deepcopy(doc)
    bad_cycle["strata"]["L0_Cloud"]["below"] = ["L3_HomeCtrl"]
    assert any("cycle" in e for e in validate_modules_doc(bad_cycle))


def test_unowned_file_fails_r016_partition(tmp_path: Path) -> None:
    _copy_minimal_repo(tmp_path)
    (tmp_path / "scripts" / "stray_unowned_helper.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    vr = verify_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet(), root=tmp_path)
    r16 = [e for e in vr.hard_errors if e.startswith("R-016 [V-M2-07]:")]
    assert r16 and "unowned:scripts/stray_unowned_helper.sh" in r16[0]


@pytest.mark.parametrize(
    ("edge_kind", "src", "dst", "expected_label"),
    [
        ("unit_run_dep", "MOD-04.edge", "MOD-04.ctrl", "unit_run_dep[MOD-04.edge->MOD-04.ctrl]"),
        (
            "unit_converge_dep",
            "MOD-06.vps",
            "MOD-04.ctrl",
            "unit_converge_dep[MOD-06.vps->MOD-04.ctrl]",
        ),
        (
            "unit_can_damage",
            "MOD-06.prod",
            "MOD-05.store",
            "unit_can_damage[MOD-06.prod->MOD-05.store]",
        ),
        (
            "unit_run_dep",
            "MOD-06.prod",
            "MOD-05.obs",
            "unit_run_dep[MOD-06.prod->MOD-05.obs]",
        ),
    ],
)
def test_forbidden_poset_edges_fail_r016(
    monkeypatch: pytest.MonkeyPatch,
    edge_kind: str,
    src: str,
    dst: str,
    expected_label: str,
) -> None:
    facts, priors, laws, ratchet = (
        load_facts(FACTS_PATH),
        load_priors(),
        load_laws(),
        load_ratchet(),
    )
    ir = build_repo_ir(facts, priors, laws)
    ir.unit_edges_by_kind[edge_kind][(src, dst)] = "injected_test_edge"
    monkeypatch.setattr(verify_mod, "build_repo_ir", lambda *_a, **_k: ir)
    vr: Any = verify_repo(facts, laws, ratchet, priors=priors)
    r16 = [e for e in vr.hard_errors if e.startswith("R-016 [V-M2-07]:")]
    assert r16 and expected_label in r16[0]


def test_same_stratum_two_cycle_fails_r016(monkeypatch: pytest.MonkeyPatch) -> None:
    facts, priors, laws, ratchet = (
        load_facts(FACTS_PATH),
        load_priors(),
        load_laws(),
        load_ratchet(),
    )
    ir = build_repo_ir(facts, priors, laws)
    ir.unit_edges_by_kind["unit_run_dep"][("MOD-05.store", "MOD-05.obs")] = "cycle_a"
    ir.unit_edges_by_kind["unit_run_dep"][("MOD-05.obs", "MOD-05.store")] = "cycle_b"
    monkeypatch.setattr(verify_mod, "build_repo_ir", lambda *_a, **_k: ir)
    vr = verify_repo(facts, laws, ratchet, priors=priors)
    r16 = [e for e in vr.hard_errors if e.startswith("R-016 [V-M2-07]:")]
    assert r16 and "stratified_downward_fault_immunity" in r16[0]
