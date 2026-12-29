"""Requirement sentences, the formulas that stand for them, and the stories that test them.

A link is keyed by the digest of the sentence, so a reworded sentence loses its link until someone
reads it again. A story is a concrete situation with a verdict, `pass` or `reject`. The owner judges
stories and does not read formulas: a formula that disagrees with a story is an error.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from datetime import date
from pathlib import Path
from typing import Any, Literal

import yaml
import z3
from pydantic import BaseModel, ConfigDict, Field, model_validator

from formal.engine.ledger import Obligation, worst
from formal.engine.paths import LINKS_PATH, STORIES_PATH

Facts = list[tuple[str, z3.BoolRef]]
# Clause ids are "R-010/zero_inbound_wan_ports"; a link may drop the law when it is its own.
Clauses = dict[str, z3.BoolRef]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Link(_Strict):
    sentence: str = Field(pattern=r"^[0-9a-f]{16}$")
    clauses: list[str] = Field(default_factory=list)
    missing: str = ""  # the part of the sentence that no formula states
    note: str = ""


class Unstated(_Strict):
    clause: str = Field(pattern=r"^R-\d{3}/[a-z0-9_]+$")
    note: str = Field(min_length=1)


class Links(_Strict):
    schema_version: Literal[1]
    links: dict[str, list[Link]] = Field(default_factory=dict)
    unstated: list[Unstated] = Field(default_factory=list)


class Story(_Strict):
    id: str = Field(pattern=r"^S-\d{3}-\d+$")
    law: str = Field(pattern=r"^R-\d{3}$")
    sentence: str = Field(pattern=r"^[0-9a-f]{16}$")
    story: str = Field(min_length=1)
    given: dict[str, bool | int] = Field(min_length=1)
    verdict: Literal["pass", "reject"]
    judged_on: date | None = Field(default=None, strict=False)
    judged_clauses: list[str] = Field(default_factory=list)  # the formulas the owner judged
    judged_missing: str = ""  # what the link then said no formula states

    @model_validator(mode="after")
    def _judged_together(self) -> Story:
        if bool(self.judged_on) != bool(self.judged_clauses):
            raise ValueError(f"{self.id}: judged_on and judged_clauses go together")
        if self.judged_missing and not self.judged_on:
            raise ValueError(f"{self.id}: judged_missing goes with judged_on")
        return self


class Stories(_Strict):
    schema_version: Literal[1]
    stories: list[Story] = Field(default_factory=list)


def sentence_digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _load[T: BaseModel](model: type[T], path: Path) -> T:
    return model.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))


def load_links(path: Path = LINKS_PATH) -> Links:
    return _load(Links, path)


def load_stories(path: Path = STORIES_PATH) -> Stories:
    return _load(Stories, path)


def full_ref(law_id: str, ref: str) -> str:
    return ref if "/" in ref else f"{law_id}/{ref}"


def active_sentences(laws: Iterable[dict[str, Any]]) -> dict[str, dict[str, str]]:
    """{law: {digest: sentence}} of the laws that the check enforces."""
    return {
        str(law["id"]): {sentence_digest(text): text for text in law.get("clauses") or ()}
        for law in laws
        if law.get("status") in {"Confirmed", "Deprecated-Pending"}
    }


def check_links(
    sentences: dict[str, dict[str, str]], clause_ids: set[str], links: Links
) -> list[str]:
    """Every sentence has one link, every link a sentence, every clause a sentence or a note."""
    errors: list[str] = []
    claimed: set[str] = set()
    for law_id, texts in sentences.items():
        seen: set[str] = set()
        for link in links.links.get(law_id) or ():
            digest = link.sentence
            if digest not in texts:
                errors.append(f"{law_id} link {digest} matches no sentence: reworded or deleted")
                continue
            if digest in seen:
                errors.append(f"{law_id} link {digest} is listed twice")
            seen.add(digest)
            if not link.clauses and not link.note:
                errors.append(f"{law_id} link {digest} names no clause and gives no note")
            for ref in link.clauses:
                full = full_ref(law_id, ref)
                claimed.add(full)
                if full not in clause_ids:
                    errors.append(f"{law_id} link {digest} names {full}, which is not a clause")
        errors.extend(
            f'{law_id} sentence "{text[:60]}..." has no link ({digest})'
            for digest, text in texts.items()
            if digest not in seen
        )
    errors.extend(
        f"{law_id} has links but is not an active law" for law_id in links.links.keys() - sentences
    )
    unstated = {entry.clause for entry in links.unstated}
    errors.extend(f"unstated {c} is not a clause" for c in sorted(unstated - clause_ids))
    errors.extend(f"unstated {c} is also linked to a sentence" for c in sorted(unstated & claimed))
    errors.extend(
        f"clause {c} stands for no sentence: link it or list it under unstated"
        for c in sorted(clause_ids - claimed - unstated)
    )
    return errors


def given(w: Any, name: str, value: bool | int) -> z3.BoolRef:
    """`name == value` in this world, when the model has that symbol and the value fits it."""
    symbol = getattr(w, name, None)
    if not isinstance(symbol, z3.ExprRef):
        raise ValueError(f"`{name}` is not a symbol of the model")
    if z3.is_bool(symbol) != isinstance(value, bool):
        raise ValueError(f"`{name}` does not take the value {value!r}")
    return symbol == value


def _sat(premises: Facts, extra: Iterable[z3.BoolRef]) -> bool:
    """Whether the premises and `extra` can hold together. No answer is an error, not a "no"."""
    solver = z3.Solver()
    solver.set("random_seed", 0)
    solver.add(*[expr for _label, expr in premises], *extra)
    answer = solver.check()
    if answer == z3.unknown:
        raise ValueError(f"cannot tell: the solver gave no answer ({solver.reason_unknown()})")
    return answer == z3.sat


def judge_stories(
    stories: Stories, links: Links, clauses: Clauses, w: Any, axioms: Facts
) -> tuple[list[str], list[Obligation]]:
    """Ask the formulas of each story's sentence whether they allow the situation."""
    errors: list[str] = []
    obligations: list[Obligation] = []
    seen: set[str] = set()
    for story in stories.stories:
        if story.id in seen:
            errors.append(f"{story.id} is used twice")
        seen.add(story.id)
        link = next(
            (x for x in links.links.get(story.law) or () if x.sentence == story.sentence), None
        )
        refs = [full_ref(story.law, ref) for ref in (link.clauses if link else ())]
        bound = [clauses[ref] for ref in refs if ref in clauses]
        try:
            if not bound:
                raise ValueError(f"no formula stands for sentence {story.sentence} of {story.law}")
            facts = [given(w, name, value) for name, value in story.given.items()]
            if not _sat(axioms, facts):
                raise ValueError("the model cannot express this story: it contradicts an axiom")
            got = "pass" if _sat(axioms, [*facts, *bound]) else "reject"
            if got != story.verdict:
                raise ValueError(
                    f'"{story.story}" must {story.verdict}; the formulas of {story.law} {got} it'
                )
        except ValueError as exc:
            errors.append(f"{story.id}: {exc}")
            state, detail = "violated", str(exc)
        else:
            state = "proved" if story.judged_on else "assumed"
            detail = story.story
            judged_as = (sorted(story.judged_clauses), story.judged_missing)
            if story.judged_on and judged_as != (sorted(refs), link.missing):
                state, detail = "assumed", "the link changed since the owner judged this story"
        obligations.append(
            Obligation(f"story:{story.id}", "story", state, story.law, detail=detail)
        )
    return errors, obligations


def sentence_obligations(
    sentences: dict[str, dict[str, str]],
    links: Links,
    judged: list[Obligation],
    stories: Stories,
    clause_states: dict[str, str],
) -> list[Obligation]:
    """A sentence holds no better than its formulas. It reads proved only when the owner judged
    every story of it and nothing of it is left without a formula."""
    agreed = {o.id.removeprefix("story:") for o in judged if o.state == "proved"}
    of_sentence: dict[tuple[str, str], set[str]] = {}
    for story in stories.stories:
        of_sentence.setdefault((story.law, story.sentence), set()).add(story.id)
    confirmed = {key for key, ids in of_sentence.items() if ids <= agreed}
    out: list[Obligation] = []
    for law_id, texts in sentences.items():
        for link in links.links.get(law_id) or ():
            if link.sentence not in texts:
                continue
            if not link.clauses:
                state, detail = "not_built", link.note
            else:
                read = (law_id, link.sentence) in confirmed and not link.missing
                state = worst(
                    ["proved" if read else "assumed"]
                    + [
                        clause_states.get(full_ref(law_id, ref), "cannot_tell")
                        for ref in link.clauses
                    ]
                )
                detail = link.missing or texts[link.sentence][:120]
            out.append(
                Obligation(
                    f"sentence:{law_id}/{link.sentence}",
                    "sentence",
                    state,
                    law_id,
                    detail=detail,
                    parts=tuple(f"clause:{full_ref(law_id, ref)}" for ref in link.clauses),
                )
            )
    return out
