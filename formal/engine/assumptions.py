"""Assumed facts: how each one can stop being assumed, and when a person last confirmed it.

`formal/pinned/assumptions.yaml` is owner-locked and says what may be assumed.
Only a `repository` assumption may be closed by extractor code. Any other needs a reading in
`formal/pinned/live_facts.json` or the removal of its entry, both owner-locked: otherwise unlocked
code could prove it by computing `True`.
`formal/model/confirmations.yaml` records who looked and when. A confirmation lasts 90 days. After
that the assumption reads "cannot tell". Time alone fails no unrelated change; a deploy fails when a
top priority requirement rests on an expired assumption.
"""

from __future__ import annotations

from collections.abc import Set
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from formal.engine.ledger import Obligation
from formal.engine.paths import ASSUMPTIONS_PATH, CONFIRMATIONS_PATH

CONFIRMED_FOR = timedelta(days=90)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Assumption(_Strict):
    discharge: Literal["api_read", "host_probe", "drill", "inspection", "repository", "decision"]
    how: str = Field(min_length=1)
    issue: int = Field(gt=0)
    since: date
    owner_confirmed_on: date | None = None  # the owner's own look; only this locked file holds it


class Confirmation(_Strict):
    confirmed_by: Literal["owner", "wangzitian-ai"]
    confirmed_on: date
    evidence: str = Field(min_length=1)


class _Registry(_Strict):
    schema_version: Literal[1]
    assumptions: dict[str, Assumption]


class _Confirmations(_Strict):
    schema_version: Literal[1]
    confirmations: dict[str, Confirmation] = Field(default_factory=dict)


def load_assumptions(path: Path = ASSUMPTIONS_PATH) -> dict[str, Assumption]:
    return _Registry.model_validate(yaml.safe_load(path.read_text(encoding="utf-8"))).assumptions


def load_confirmations(path: Path = CONFIRMATIONS_PATH) -> dict[str, Confirmation]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    return _Confirmations.model_validate(doc).confirmations


def check_confirmations(
    confirmations: dict[str, Confirmation], registry: dict[str, Assumption]
) -> list[str]:
    """The confirmations file is not owner-reviewed, so it may only say what an agent saw."""
    errors: list[str] = []
    for symbol, seen in sorted(confirmations.items()):
        entry = registry.get(symbol)
        if entry is None:
            errors.append(f"{symbol}: confirmed, and not declared in assumptions.yaml")
        elif seen.confirmed_by == "owner":
            errors.append(
                f"{symbol}: an owner confirmation goes in assumptions.yaml "
                "(owner_confirmed_on), which the owner reviews"
            )
        elif entry.discharge == "decision":
            errors.append(f"{symbol}: a decision is the owner's to confirm")
    return errors


def last_confirmed(entry: Assumption, seen: Confirmation | None) -> date | None:
    """The latest confirmation that counts for this assumption."""
    by_agent = bool(seen) and seen.confirmed_by != "owner" and entry.discharge != "decision"
    days = [entry.owner_confirmed_on, seen.confirmed_on if by_agent else None]
    return max((d for d in days if d), default=None)


def due_on(entry: Assumption, seen: Confirmation | None) -> date:
    return (last_confirmed(entry, seen) or entry.since) + CONFIRMED_FOR


def judge_assumptions(
    open_symbols: set[str],
    registry: dict[str, Assumption],
    confirmations: dict[str, Confirmation],
    today: date,
    read: Set[str] = frozenset(),
    bound: Set[str] = frozenset(),
) -> tuple[list[str], dict[str, str], list[Obligation]]:
    """Errors, the expired assumptions, and one obligation for each declared one.

    `open_symbols` are still assumed; `read` are closed by a fresh live reading; `bound` are the
    symbols that code gives a value."""
    errors = [
        f"{s}: assumed, and not declared in assumptions.yaml"
        for s in sorted(open_symbols - set(registry))
    ]
    errors += check_confirmations(confirmations, registry)
    # One day of slack for time zones.
    latest = max(today, datetime.now(UTC).date()) + timedelta(days=1)
    expired: dict[str, str] = {}
    obligations: list[Obligation] = []
    for symbol, entry in sorted(registry.items()):
        seen = confirmations.get(symbol)
        dates = [entry.owner_confirmed_on, seen.confirmed_on if seen else None]
        if any(d and d > latest for d in dates):
            errors.append(f"{symbol}: confirmed on a future date")
        state = "assumed" if symbol in open_symbols else "proved"
        if state == "proved" and entry.discharge == "repository" and symbol not in bound | read:
            state = "cannot_tell"
            errors.append(f"{symbol}: nothing assumes it and no code gives it a value")
        if state == "proved" and entry.discharge != "repository" and symbol not in read:
            state = "cannot_tell"
            errors.append(
                f"{symbol}: declared {entry.discharge}, and nothing assumes it any more; only a "
                "reading in live_facts.json or removing the declaration closes it"
            )
        if state == "assumed" and today > due_on(entry, seen):
            state = "cannot_tell"
            confirmed = last_confirmed(entry, seen)
            last = confirmed.isoformat() if confirmed else "never"
            expired[symbol] = (
                f"{symbol}: last confirmed {last}; confirm it again or discharge it "
                f"(#{entry.issue})"
            )
        obligations.append(
            Obligation(f"assumption:{symbol}", "assumption", state, detail=entry.how)
        )
    return errors, expired, obligations


def blocking(
    expired: dict[str, str], obligations: list[Obligation], priority: dict[str, str]
) -> list[str]:
    """The expired assumptions that a P0 requirement rests on. These stop a deploy."""
    laws: dict[str, set[str]] = {}
    for o in obligations:
        if o.kind == "clause" and o.state == "assumed" and priority.get(o.law) == "P0":
            for symbol in set(o.rests_on) & set(expired):
                laws.setdefault(symbol, set()).add(o.law)
    return [
        f"{expired[s]} ({', '.join(sorted(ids))} rests on it)" for s, ids in sorted(laws.items())
    ]
