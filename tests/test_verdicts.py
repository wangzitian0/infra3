"""A gate passes only when facts prove it; live readings expire back to an assumption."""

from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest
import z3

from lib.formal import load_laws, load_priors, load_ratchet, verify_repo
from lib.formal import verify as verify_mod
from lib.formal.ir import build_repo_ir
from lib.formal.live import LIVE_FACTS_REL, MAX_VALID_DAYS, apply_live_facts
from lib.ssot import FACTS_PATH, REPO_ROOT, load_facts
from scripts.probe_live_facts import main_requires_codeowner, production_locked_to_owner_on_main

FACTS, LAWS, PRIORS, RATCHET = load_facts(FACTS_PATH), load_laws(), load_priors(), load_ratchet()
DAY = date(2026, 12, 25)


def _verify_without(
    monkeypatch: pytest.MonkeyPatch, drop: set[str] | None, ratchet: dict[str, Any] = RATCHET
) -> Any:
    """Verify the live repository after dropping the named facts (None drops every fact)."""
    ir = build_repo_ir(FACTS, PRIORS, LAWS)
    kept = {} if drop is None else {k: v for k, v in ir.scalar_bindings.items() if k not in drop}
    ir.scalar_bindings = kept
    monkeypatch.setattr(verify_mod, "build_repo_ir", lambda *_a, **_k: ir)
    monkeypatch.setattr(verify_mod, "apply_live_facts", lambda *_a: [])
    return verify_repo(FACTS, LAWS, ratchet, priors=PRIORS)


def test_no_gate_passes_without_facts(monkeypatch: pytest.MonkeyPatch) -> None:
    vr = _verify_without(monkeypatch, None)
    assert vr.passed_checks == [] and vr.assumed_checks == []
    assert {status for _law, _gate, status, _rests in vr.board} == {"FAIL"}


def test_one_missing_fact_names_the_law_and_clause(monkeypatch: pytest.MonkeyPatch) -> None:
    errors = _verify_without(monkeypatch, {"worm_lock_enabled"}).hard_errors
    assert len(errors) == 1
    assert errors[0].startswith("R-021 [V-M2-01]:") and "R-021:worm_lock_enabled" in errors[0]


def test_undecided_list_matches_exactly(monkeypatch: pytest.MonkeyPatch) -> None:
    listed = RATCHET["undecided_clauses"]
    shorter = {**RATCHET, "undecided_clauses": listed[1:]}
    assert any(listed[0] in e for e in _verify_without(monkeypatch, set(), shorter).hard_errors)
    stale = {**RATCHET, "undecided_clauses": [*listed, "R-021:worm_lock_enabled"]}
    assert any("remove from" in e for e in _verify_without(monkeypatch, set(), stale).hard_errors)


def test_undecided_clauses_separates_possible_from_proved() -> None:
    x = z3.Int("x")
    premises = verify_mod.premise_solver([("p", x > 5)])
    assert verify_mod.undecided_clauses(premises, [("ge", x > 3), ("lt", x < 9)]) == ["lt"]


def _apply(tmp_path: Path, today: date, **over: Any) -> tuple[Any, list[str]]:
    reading = {"value": False, "observed_on": DAY.isoformat(), "source": "test"}
    path = tmp_path / "live_facts.json"
    facts = {over.pop("name", "worm_lock_enabled"): {**reading, **over}}
    path.write_text(json.dumps({"schema_version": 1, "facts": facts}), encoding="utf-8")
    ir = build_repo_ir(FACTS, PRIORS, LAWS)
    return ir, apply_live_facts(ir, path, today)


def test_live_reading_replaces_the_assumption_until_it_expires(tmp_path: Path) -> None:
    ir, errs = _apply(tmp_path, DAY + timedelta(days=MAX_VALID_DAYS))
    assert errs == [] and ir.scalar_bindings["worm_lock_enabled"] is False
    ir, errs = _apply(tmp_path, DAY + timedelta(days=MAX_VALID_DAYS + 1))
    assert errs == [] and ir.scalar_bindings["worm_lock_enabled"] is True and not ir.live_facts


def test_false_live_reading_breaks_its_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ir, _errs = _apply(tmp_path, DAY)
    monkeypatch.setattr(verify_mod, "build_repo_ir", lambda *_a, **_k: ir)
    monkeypatch.setattr(verify_mod, "apply_live_facts", lambda *_a: [])
    errors = verify_repo(FACTS, LAWS, RATCHET, priors=PRIORS).hard_errors
    assert any(e.startswith("R-021 [V-M2-01]:") and "worm_lock_enabled" in e for e in errors)


@pytest.mark.parametrize(
    "over",
    [
        {"name": "no_such_fact"},
        {"value": 1},
        {"observed_on": (DAY + timedelta(days=1)).isoformat()},
        {"source": ""},
    ],
)
def test_bad_live_reading_is_an_error(tmp_path: Path, over: dict[str, Any]) -> None:
    assert _apply(tmp_path, DAY, **over)[1]


def test_expired_readings_do_not_break_unrelated_changes() -> None:
    vr = verify_repo(FACTS, LAWS, RATCHET, priors=PRIORS, as_of=DAY + timedelta(days=3650))
    assert vr.hard_errors == [] and vr.live_facts == {}


def test_probe_reads_github_settings_strictly() -> None:
    def env(*logins: str) -> dict[str, Any]:
        reviewers = [{"reviewer": {"login": x}} for x in logins]
        return {"protection_rules": [{"type": "required_reviewers", "reviewers": reviewers}]}

    def branches(*names: str) -> dict[str, Any]:
        return {"branch_policies": [{"type": "branch", "name": n} for n in names]}

    locked = production_locked_to_owner_on_main
    assert locked(env("wangzitian0"), branches("main")) is True
    assert locked(env("wangzitian0", "other"), branches("main")) is False
    assert locked(env(), branches("main")) is False
    assert locked(env("wangzitian0"), branches("main", "*")) is False

    def ruleset(enforcement: str, review: bool) -> dict[str, Any]:
        rule = {"type": "pull_request", "parameters": {"require_code_owner_review": review}}
        include = {"ref_name": {"include": ["~DEFAULT_BRANCH"]}}
        return {"enforcement": enforcement, "conditions": include, "rules": [rule]}

    assert main_requires_codeowner([ruleset("active", True)]) is True
    assert main_requires_codeowner([ruleset("disabled", True), ruleset("active", False)]) is False


def test_recorded_live_facts_name_real_assumptions() -> None:
    ir = build_repo_ir(FACTS, PRIORS, LAWS)
    assert apply_live_facts(ir, REPO_ROOT / LIVE_FACTS_REL, date(9999, 1, 1)) == []
