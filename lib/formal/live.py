"""Dated readings of live systems that replace an assumed literal until they expire."""

from __future__ import annotations

from datetime import date, timedelta
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, ValidationError

from lib.formal.ir_inventory import RepoIR

LIVE_FACTS_REL = Path("laws") / "live_facts.json"
MAX_VALID_DAYS = 30


class LiveFact(BaseModel):
    model_config = ConfigDict(extra="forbid")
    value: StrictBool | StrictInt
    observed_on: date
    source: str = Field(min_length=1)


class LiveFactsFile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: int = Field(ge=1, le=1)
    facts: dict[str, LiveFact]


def load_live_facts(path: Path) -> dict[str, LiveFact]:
    if not path.is_file():
        return {}
    text = path.read_text(encoding="utf-8")
    return LiveFactsFile.model_validate_json(text, strict=True).facts


def apply_live_facts(ir: RepoIR, path: Path, today: date) -> list[str]:
    """Bind readings over assumed literals; one that agrees with its literal lapses with age.

    A reading that contradicts the literal stays in force until a new reading replaces it.
    """
    try:
        readings = load_live_facts(path)
    except (OSError, ValidationError) as exc:
        return [f"{path.name}: {exc}"]
    errs: list[str] = []
    for sym, fact in sorted(readings.items()):
        if sym not in ir.assumed_facts:
            errs.append(f"{sym}: no assumed literal with this name")
        elif sym in ir.proxy_facts:
            errs.append(f"{sym}: computed from the repository; a reading cannot replace it")
        elif type(fact.value) is not type(ir.scalar_bindings[sym]):
            errs.append(f"{sym}: reading and assumed literal have different types")
        elif fact.observed_on > today:
            errs.append(f"{sym}: observed_on {fact.observed_on} is in the future")
        elif (
            fact.value != ir.scalar_bindings[sym]
            or today <= fact.observed_on + timedelta(days=MAX_VALID_DAYS)
        ):
            ir.scalar_bindings[sym] = fact.value
            ir.live_facts[sym] = fact.observed_on.isoformat()
    return errs
