"""A module design is judged against the requirements from its values alone."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest
import z3

from formal.engine import load_laws, load_priors, load_ratchet, verify_repo
from formal.engine.assumptions import load_assumptions
from formal.engine.cli import main
from formal.engine.design import (
    Acceptance,
    Design,
    Step,
    Verdict,
    check_acceptance,
    check_ownership,
    compare_with_code,
    judge_formulas,
)
from formal.engine.paths import DESIGN_PATH, FACTS_PATH, load_facts


class _World:
    period = z3.Int("ir_period")
    alert = z3.Int("ir_alert")
    loss = z3.Int("ir_loss")


AXIOMS = [_World.loss == _World.period]
FORMULAS = {
    "R-021/loss": ("V-M3-03", _World.loss <= 24),
    "R-021/alert": ("V-M3-03", _World.period < _World.alert),
}


def _design(**values: int) -> Design:
    return Design(schema_version=1, covers=["V-M3-03"], units={"MOD-08.worm": values})


def _judge(design: Design) -> tuple[list[str], list[Verdict]]:
    return judge_formulas(_World, AXIOMS, design, FORMULAS, {}, {"R-021/loss": "Lose a day"})


def test_a_design_that_promises_enough_follows() -> None:
    errors, verdicts = _judge(_design(period=24, alert=48))
    assert errors == []
    assert [(v.state, v.uses) for v in verdicts] == [
        ("proved", ("period",)),
        ("proved", ("alert", "period")),
    ]


def test_a_conflict_names_the_sentence_the_values_and_a_way_out_of_all_formulas() -> None:
    errors, verdicts = _judge(_design(period=48, alert=40))
    assert [v.state for v in verdicts] == ["violated", "violated"]
    assert "Lose a day" in errors[0] and "period=48 (MOD-08.worm)" in errors[0]
    # Only a shorter period satisfies both; no alert threshold alone can.
    assert all("every covered formula holds with period=24" in e for e in errors), errors
    assert not any("alert=" in e.split("holds with")[1] for e in errors)


def test_a_value_that_the_design_leaves_open_is_not_promised() -> None:
    errors, verdicts = _judge(_design(period=24))
    assert [v.state for v in verdicts] == ["proved", "not_built"]
    assert "does not promise it" in errors[0] and "alert=" in errors[0]


def test_a_design_that_contradicts_itself_proves_nothing() -> None:
    errors, verdicts = _judge(_design(period=48, loss=24))
    assert verdicts == [] and "contradicts itself" in errors[0]


def test_no_answer_from_the_solver_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    answers = iter([z3.sat, *[z3.unknown] * 4])
    monkeypatch.setattr(z3.Solver, "check", lambda *_a: next(answers))
    monkeypatch.setattr(z3.Solver, "reason_unknown", lambda _s: "timeout")
    errors, verdicts = _judge(_design(period=24, alert=48))
    assert [v.state for v in verdicts] == ["cannot_tell", "cannot_tell"]
    assert len(errors) == 2


def test_a_value_the_code_contradicts_is_a_gap_and_a_missing_one_is_not_built() -> None:
    gaps, states = compare_with_code(_design(period=24, alert=48), {"period": 12}, {})
    assert gaps == ["the code reads period=12, the design says 24 (MOD-08.worm)"]
    assert [states[n][0] for n in ("period", "alert")] == ["violated", "not_built"]


def test_a_formula_needs_a_value_of_a_module_that_enforces_its_law() -> None:
    verdict = Verdict("R-021/loss", "V-M3-03", "proved", ("period",))
    design = _design(period=24)
    assert check_ownership(design, [verdict], {"R-021": ["MOD-05", "MOD-08"]}) == []
    errors = check_ownership(design, [verdict], {"R-021": ["MOD-03"]})
    assert "only MOD-08.worm decides" in errors[0] and "enforced by MOD-03" in errors[0]


def _acceptance(approved: date | None, *shows: str) -> Acceptance:
    step = Step(step="V-M3-05", approved_on=approved, shows=list(shows))
    return Acceptance(schema_version=1, steps=[step])


SENTENCES = {"R-021/aaaa": ["R-021/loss"], "R-018/bbbb": ["R-018/pinned"]}
GATES = {"R-021/loss": "V-M3-03", "R-018/pinned": "V-M3-05"}
STATES = {"sentence:R-021/aaaa": "proved", "sentence:R-018/bbbb": "proved"}


def _accept(acceptance: Acceptance, before: set[str]) -> tuple[list[str], list[str]]:
    errors, steps = check_acceptance(
        acceptance, ["V-M3-05"], SENTENCES, GATES, {"V-M3-05": before}, STATES
    )
    return errors, [o.state for o in steps]


@pytest.mark.parametrize(("approved", "state"), [(None, "assumed"), (date(2026, 1, 2), "proved")])
def test_a_step_is_proved_only_once_the_owner_approves_it(approved: date, state: str) -> None:
    acceptance = _acceptance(approved, "R-018/bbbb", "R-021/aaaa")
    assert _accept(acceptance, {"V-M3-03"}) == ([], [state])


def test_a_step_cannot_ask_for_what_no_earlier_step_delivers() -> None:
    errors, states = _accept(_acceptance(None, "R-018/bbbb", "R-021/aaaa"), set())
    assert states == ["not_built"]
    assert "V-M3-03 does not come before V-M3-05" in errors[0]


def test_a_step_lists_every_sentence_it_delivers() -> None:
    errors, _states = _accept(_acceptance(None, "R-021/aaaa"), {"V-M3-03"})
    assert errors == ["V-M3-05 delivers R-018/pinned and shows no sentence of it"]


def test_a_proposed_design_is_judged_without_changing_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    text = DESIGN_PATH.read_text(encoding="utf-8")
    old = "code_prod_backup_period_hours: 24"
    assert old in text
    proposed = tmp_path / "proposed.yaml"
    proposed.write_text(text.replace(old, "code_prod_backup_period_hours: 48"), encoding="utf-8")
    assert main(["design", "--design", str(proposed)]) == 1
    out = capsys.readouterr().out
    assert "R-021/prod_rpo_within_diurnal" in out and "recovery is designed in three classes" in out
    assert "holds with code_prod_backup_period_hours=24" in out
    assert "CODE TO CHANGE: the code reads code_prod_backup_period_hours=24" in out


@pytest.mark.proof
def test_the_ledger_names_only_assumptions_as_what_a_row_rests_on() -> None:
    """The ratchet fails a change for each name there that its base did not rest on."""
    facts = load_facts(FACTS_PATH)
    result = verify_repo(facts, load_laws(), load_ratchet(), priors=load_priors())
    rested = {s for o in result.obligations if o.state == "assumed" for s in o.rests_on}
    assert rested and rested <= set(load_assumptions()), rested - set(load_assumptions())
