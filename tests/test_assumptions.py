"""The registry of assumed facts: nothing is assumed silently, and a confirmation runs out."""

from __future__ import annotations

from datetime import date, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from formal.engine.assumptions import (
    CONFIRMED_FOR,
    Assumption,
    Confirmation,
    blocking,
    judge_assumptions,
    load_assumptions,
    load_confirmations,
)
from formal.engine.laws import load_laws, load_ratchet
from formal.engine.ledger import Obligation, compare
from formal.engine.paths import FACTS_PATH, load_facts
from formal.engine.priors import load_priors
from formal.engine.verify import VerifyResult, verify_repo

SINCE = date(2026, 1, 1)
ENTRY = Assumption(discharge="inspection", how="look", issue=1, since=SINCE)
LAST_DAY = SINCE + CONFIRMED_FOR


def _seen(day: date) -> Confirmation:
    return Confirmation(confirmed_by="wangzitian-ai", confirmed_on=day, evidence="looked")


def test_an_undeclared_assumption_is_an_error() -> None:
    errors, expired, obligations = judge_assumptions({"new"}, {}, {}, SINCE)
    assert errors == ["new: assumed, and not declared in assumptions.yaml"]
    assert expired == {} and obligations == []


def test_an_assumption_runs_out_unless_confirmed_again() -> None:
    registry = {"a": ENTRY}
    day_after = LAST_DAY + timedelta(days=1)

    def states(open_symbols: set[str], day: date, seen: dict[str, Confirmation]) -> tuple[Any, ...]:
        read = {"a"} - open_symbols
        errors, expired, obligations = judge_assumptions(open_symbols, registry, seen, day, read)
        assert errors == []
        return expired, [o.state for o in obligations]

    assert states({"a"}, LAST_DAY, {}) == ({}, ["assumed"])
    assert states({"a"}, day_after, {}) == (
        {"a": "a: last confirmed never; confirm it again or discharge it (#1)"},
        ["cannot_tell"],
    )
    assert states({"a"}, day_after, {"a": _seen(LAST_DAY)}) == ({}, ["assumed"])
    # A discharged assumption needs no confirmation.
    assert states(set(), day_after, {}) == ({}, ["proved"])


def test_a_future_confirmation_and_a_confirmation_of_nothing_are_errors() -> None:
    registry = {"a": ENTRY}
    assert judge_assumptions({"a"}, registry, {"a": _seen(date(2999, 1, 1))}, SINCE)[0] == [
        "a: confirmed on a future date"
    ]
    assert judge_assumptions(set(), registry, {"b": _seen(SINCE)}, SINCE, read={"a"})[0] == [
        "b: confirmed, and not declared in assumptions.yaml"
    ]


@pytest.mark.parametrize(
    "discharge", ["api_read", "host_probe", "drill", "inspection", "decision", "repository"]
)
def test_only_a_repository_assumption_is_closed_by_code(discharge: str) -> None:
    registry = {"a": Assumption(discharge=discharge, how="x", issue=1, since=SINCE)}
    errors, _expired, (row,) = judge_assumptions(set(), registry, {}, SINCE, bound={"a"})
    if discharge == "repository":
        assert errors == [] and row.state == "proved"
    else:
        assert "closes it" in errors[0] and row.state == "cannot_tell"


def test_only_a_top_priority_requirement_stops_a_deploy() -> None:
    rows = [Obligation("clause:R-001/x", "clause", "assumed", law="R-001", rests_on=("a",))]
    assert blocking({"a": "old"}, rows, {"R-001": "P0"}) == ["old (R-001 rests on it)"]
    assert blocking({"a": "old"}, rows, {"R-001": "P1"}) == []
    assert blocking({}, rows, {"R-001": "P0"}) == []


def test_only_the_owner_or_the_agent_account_confirms() -> None:
    with pytest.raises(ValidationError):
        Confirmation(confirmed_by="somebody", confirmed_on=SINCE, evidence="looked")
    with pytest.raises(ValidationError):
        Confirmation(confirmed_by="owner", confirmed_on=SINCE, evidence="")


def _row(state: str, *rests_on: str) -> Obligation:
    return Obligation("clause:R-001/x", "clause", state, gate="G", rests_on=rests_on)


def _declared(state: str, symbol: str = "a") -> Obligation:
    return Obligation(f"assumption:{symbol}", "assumption", state)


def test_a_change_may_start_on_an_assumption_that_it_declares() -> None:
    before = [_row("cannot_tell")]
    after = [_row("assumed", "a"), _declared("assumed")]
    assert compare(before, after)[0] == []


def test_an_assumption_declared_earlier_cannot_be_reused_silently() -> None:
    before = [_row("cannot_tell"), _declared("assumed")]
    after = [_row("assumed", "a"), _declared("assumed")]
    assert compare(before, after)[0] == [
        "assumption:a is new: the change assumes what its base did not"
    ]
    again = compare([_declared("proved")], [_declared("assumed")])[0]
    assert len(again) == 1 and "fell back from proved to assumed" in again[0]


def _verify(day: date) -> VerifyResult:
    return verify_repo(
        load_facts(FACTS_PATH), load_laws(), load_ratchet(), priors=load_priors(), as_of=day
    )


def test_the_repository_declares_everything_it_assumes() -> None:
    vr = _verify(date(2026, 12, 29))
    assert not [e for e in vr.hard_errors if e.startswith("ASSUMPTIONS:")]
    registry = load_assumptions()
    confirmations = load_confirmations()
    assert set(vr.assumed_facts) == set(registry)
    assert set(confirmations) <= set(registry)
    late_day = date(2026, 12, 29) + CONFIRMED_FOR + timedelta(days=1)
    # Time alone fails no unrelated change.
    assume_errs, expired, _obligs = judge_assumptions(
        set(vr.assumed_facts), registry, confirmations, late_day
    )
    assert assume_errs == []
    assert "worm_lock_enabled" in expired
    priority = {law["id"]: law["priority"] for law in load_laws()}
    assert any("worm_lock_enabled" in m for m in blocking(expired, vr.obligations, priority))


def test_the_owner_confirms_in_the_locked_registry() -> None:
    day_after = LAST_DAY + timedelta(days=1)
    mine = ENTRY.model_copy(update={"owner_confirmed_on": LAST_DAY})
    errors, expired, (row,) = judge_assumptions({"a"}, {"a": mine}, {}, day_after)
    assert errors == [] and expired == {} and row.state == "assumed"
    # The same words in the unlocked file count for nothing.
    claimed = Confirmation(confirmed_by="owner", confirmed_on=LAST_DAY, evidence="looked")
    errors, expired, (row,) = judge_assumptions({"a"}, {"a": ENTRY}, {"a": claimed}, day_after)
    assert "an owner confirmation goes in" in errors[0]
    assert "a" in expired and row.state == "cannot_tell"
