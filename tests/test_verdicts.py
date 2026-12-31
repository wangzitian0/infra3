"""A gate passes only when facts prove it; live readings expire back to an assumption."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import z3

from formal.engine import load_laws, load_priors, load_ratchet, verify_repo
from formal.engine import verify as verify_mod
from formal.engine.ledger import compare
from formal.engine.live import LIVE_FACTS_REL, MAX_VALID_DAYS, apply_live_facts
from formal.model.ir import build_repo_ir
from formal.model.probes.monitoring_probes import probe_python_monitoring_modules
from lib.ssot import FACTS_PATH, REPO_ROOT, load_facts
from scripts.probe_live_facts import main_requires_codeowner, production_locked_to_owner_on_main

FACTS, LAWS, PRIORS, RATCHET = load_facts(FACTS_PATH), load_laws(), load_priors(), load_ratchet()
DAY = date(2026, 12, 25)


def _verify_without(monkeypatch: pytest.MonkeyPatch, drop: set[str] | None) -> Any:
    """Verify the live repository after dropping the named facts (None drops every fact)."""
    ir = build_repo_ir(FACTS, PRIORS, LAWS)
    kept = {} if drop is None else {k: v for k, v in ir.scalar_bindings.items() if k not in drop}
    ir.scalar_bindings = kept
    if drop is None:
        ir.env_extracted = False  # the environment graph is a fact of the repository too
    monkeypatch.setattr(verify_mod, "build_repo_ir", lambda *_a, **_k: ir)
    monkeypatch.setattr(verify_mod, "apply_live_facts", lambda *_a: [])
    return verify_repo(FACTS, LAWS, RATCHET, priors=PRIORS)


@pytest.mark.proof
def test_no_gate_passes_without_facts(monkeypatch: pytest.MonkeyPatch) -> None:
    vr = _verify_without(monkeypatch, None)
    assert vr.passed_checks == [] and vr.assumed_checks == []
    by_row = {(law, gate): status for law, gate, status, _rests in vr.board}
    not_built = {("R-005", "V-M2-05"), ("R-016", "V-M2-10"), ("R-020", "V-M2-10")}
    popped = {by_row.pop(row) for row in not_built}
    assert popped == {"PENDING"}
    assert set(by_row.values()) == {"UNKNOWN"}
    # Such rows do not fail `check`; the ratchet names each obligation that held and now does not.
    monkeypatch.undo()
    full = _verify_without(monkeypatch, set()).obligations
    held = {o.id for o in full if o.state in ("proved", "assumed")}
    # A design value that the code no longer shows reads not built; a clause reads cannot tell.
    lost = held & {o.id for o in vr.obligations if o.state in ("cannot_tell", "not_built")}
    fell_back, _gained = compare(full, vr.obligations)
    assert len(lost) > 150 and {line.split()[0] for line in fell_back} == lost


@pytest.mark.proof
def test_one_missing_fact_names_the_clause_that_fell_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    full = _verify_without(monkeypatch, set()).obligations
    less = _verify_without(monkeypatch, {"worm_lock_enabled"}).obligations
    fell_back, _gained = compare(full, less)
    # The clause, the one requirement sentence that rests on it, and each step that shows it.
    assert [line.split()[0] for line in fell_back] == [
        "clause:R-021/worm_lock_enabled",
        "sentence:R-021/191a5d2ade10397c",
        "step:V-M3-03",
        "step:V-M3-05",
        "step:V-M3-07",
    ], fell_back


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


def test_expired_reading_is_no_evidence_but_keeps_its_value(tmp_path: Path) -> None:
    last_day = DAY + timedelta(days=MAX_VALID_DAYS)
    ir, errs = _apply(tmp_path, last_day, value=True)
    assert errs == [] and "worm_lock_enabled" in ir.live_facts
    ir, errs = _apply(tmp_path, last_day + timedelta(days=1), value=True)
    assert errs == [] and not ir.live_facts
    ir, errs = _apply(tmp_path, last_day + timedelta(days=1), value=False)
    assert errs == [] and not ir.live_facts
    assert ir.scalar_bindings["worm_lock_enabled"] is False
    ir, errs = _apply(tmp_path, date(2030, 1, 1), name="access_browser_app_count", value=6)
    assert errs == [] and not ir.live_facts


@pytest.mark.proof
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
        {"name": "openbao_boot_retries_until_wan"},  # computed, so not replaceable
        {"observed_on": 1},
        {"value": 1},
        {"observed_on": (DAY + timedelta(days=1)).isoformat()},
        {"source": ""},
    ],
)
def test_bad_live_reading_is_an_error(tmp_path: Path, over: dict[str, Any]) -> None:
    assert _apply(tmp_path, DAY, **over)[1]


@pytest.mark.proof
def test_expired_readings_do_not_break_unrelated_changes() -> None:
    vr = verify_repo(FACTS, LAWS, RATCHET, priors=PRIORS, as_of=DAY + timedelta(days=3650))
    assert vr.hard_errors == [] and vr.live_facts == {}


def test_probe_reads_github_settings_strictly() -> None:
    from scripts.probe_live_facts import main_requires_checks

    def branches(*names: str) -> dict[str, Any]:
        return {"branch_policies": [{"type": "branch", "name": n} for n in names]}

    def ruleset(
        enforcement: str, review: bool, checks: tuple[str, ...] = ("ci",)
    ) -> dict[str, Any]:
        rules: list[dict[str, Any]] = [
            {"type": "pull_request", "parameters": {"require_code_owner_review": review}},
            {
                "type": "required_status_checks",
                "parameters": {"required_status_checks": [{"context": c} for c in checks]},
            },
        ]
        include = {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}}
        return {"enforcement": enforcement, "conditions": include, "rules": rules}

    locked = production_locked_to_owner_on_main
    assert locked({}, branches("main"), [ruleset("active", True)]) is True
    assert locked({}, branches("main"), [ruleset("active", False)]) is False
    assert locked({}, branches("main", "*"), [ruleset("active", True)]) is False
    assert locked({}, branches("main")) is False

    assert main_requires_codeowner([ruleset("active", True)]) is True
    assert main_requires_codeowner([ruleset("disabled", True), ruleset("active", False)]) is False
    assert main_requires_checks([ruleset("active", True, ("ci",))]) is False
    assert main_requires_checks([ruleset("active", True, ("ci", "iac_gate"))]) is True


def test_recorded_live_facts_apply_today() -> None:
    path = REPO_ROOT / LIVE_FACTS_REL
    assert path.is_file()
    ir = build_repo_ir(FACTS, PRIORS, LAWS)
    assert apply_live_facts(ir, path, datetime.now(UTC).date()) == []


def _clause_edits() -> dict[str, Any]:
    tag = "no_repo_prod_secrets"
    return {
        "removed": lambda cs, w: [c for c in cs if c[1] != tag],
        "weakened": lambda cs, w: [
            (g, t, z3.Or(e, w.gh_prod_env_requires_owner_on_main) if t == tag else e)
            for g, t, e in cs
        ],
        "moved": lambda cs, w: [("V-M9-99" if t == tag else g, t, e) for g, t, e in cs],
        "added": lambda cs, w: [*cs, ("V-M1-01", tag + "_2", z3.BoolVal(True))],
    }


@pytest.mark.parametrize("edit", ["removed", "weakened", "moved", "added"])
def test_any_clause_edit_breaks_its_pin(monkeypatch: pytest.MonkeyPatch, edit: str) -> None:
    pins = RATCHET["pinned_clauses"]
    assert verify_mod.clause_pin_errors(pins) == []
    spec, change = verify_mod.SPECS["R-017"], _clause_edits()[edit]
    edited = replace(spec, clauses_fn=lambda w: change(spec.clauses_fn(w), w))
    monkeypatch.setitem(verify_mod.SPECS, "R-017", edited)
    errors = verify_mod.clause_pin_errors(pins)
    assert len(errors) == 1 and "R-017:no_repo_prod_secrets" in errors[0]


def test_clause_forms_that_the_digest_would_blur_are_rejected() -> None:
    r, p, q = z3.Real("r"), z3.Bool("p"), z3.Bool("q")
    for expr in (r > 1, z3.AtMost(p, q, 1), z3.ForAll([r], r > 1)):
        with pytest.raises(ValueError, match="cannot be pinned"):
            verify_mod._canonical(expr)


@pytest.mark.proof
def test_verify_repo_enforces_the_pins() -> None:
    bare = {**RATCHET, "pinned_clauses": {}}
    errors = "\n".join(verify_repo(FACTS, LAWS, bare, priors=PRIORS).hard_errors)
    assert "CLAUSE_PIN: R-001:" in errors


@pytest.mark.parametrize(
    "body",
    [
        "raise SystemExit(0)\n",
        "import formal.engine.verify as v\nv.undecided_clauses = lambda *a: []\n",
        "def evaluate_host_faults(*a, **k):\n    return []\nHOST_STALE_SEC = 300\n",
    ],
)
def test_evaluator_cannot_change_the_judge(tmp_path: Path, body: str) -> None:
    judge = verify_mod.undecided_clauses
    script = tmp_path / "alert_runner.py"
    script.write_text(body, encoding="utf-8")
    report = tmp_path / "watchdog_report.py"
    report.write_text("pass\n", encoding="utf-8")
    alerts = REPO_ROOT / "services" / "homer" / "alerts.yaml"
    res = probe_python_monitoring_modules(script, report, alerts)
    assert res["ok"] is False and res["error"]
    assert verify_mod.undecided_clauses is judge


@pytest.mark.proof
def test_a_clause_that_the_axioms_prove_alone_has_to_be_listed() -> None:
    unlisted = {**RATCHET, "true_by_model": []}
    errors = verify_repo(FACTS, LAWS, unlisted, priors=PRIORS).hard_errors
    named = [e.split()[1] for e in errors if e.startswith("PROVED_BY_MODEL:")]
    assert sorted(named) == sorted(RATCHET["true_by_model"])
