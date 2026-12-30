"""Tests for Issue #337: align rollback ceiling (10s), R-027 RAM (16 GB), and facts envs."""

from __future__ import annotations

import copy
from pathlib import Path

import z3

from formal.engine import load_laws, load_priors, load_ratchet, validate_priors, verify_repo
from formal.model.specs.rescue_net import r027_spec
from formal.model.world import build_world
from lib.ssot import FACTS_PATH, load_facts

ROOT = Path(__file__).resolve().parents[1]


def test_lvm_thin_rollback_ceiling_is_10s_and_decoupled_from_post_wan_15s() -> None:
    priors = load_priors()
    ops = priors["measured_baselines"]["operations"]
    assert ops["lvm_thin_snapshot_rollback"]["sync_wait_ceiling_sec"] == 10
    op_q = priors["vendor_and_platform_priors"]["onepassword_individual_quota"]
    assert op_q["post_wan_recovery_ceiling_sec"] == 15

    # 4s * 3 = 12s > 10s must fail priors validation and formal check.
    bad = copy.deepcopy(priors)
    bad["measured_baselines"]["operations"]["lvm_thin_snapshot_rollback"]["measured_p50_sec"] = 4
    errs = validate_priors(bad)
    assert any("12s exceeds ceiling 10s" in e for e in errs), errs

    facts, laws, ratchet = load_facts(FACTS_PATH), load_laws(), load_ratchet()
    vr = verify_repo(facts, laws, ratchet, root=ROOT)
    assert vr.hard_errors == []


def test_r027_requires_16gb_freed_host_ram() -> None:
    w = build_world("t337_")
    clauses = {tag: expr for _gate, tag, expr in r027_spec(w)}
    assert "ops00_frees_at_least_16gb" in clauses
    assert "ops00_frees_at_least_8gb" not in clauses

    s15 = z3.Solver()
    s15.add(w.ops00_freed_host_ram_gb == 15)
    s15.add(clauses["ops00_frees_at_least_16gb"])
    assert s15.check() == z3.unsat

    s16 = z3.Solver()
    s16.add(w.ops00_freed_host_ram_gb == 16)
    s16.add(clauses["ops00_frees_at_least_16gb"])
    assert s16.check() == z3.sat


def test_facts_envs_has_no_unread_version_keys() -> None:
    facts = load_facts(FACTS_PATH)
    for env_name, spec in (facts.get("envs") or {}).items():
        assert "version" not in spec, f"facts.yaml envs.{env_name} keeps unread 'version' key"
