"""Sentence links and the stories that test them."""

from __future__ import annotations

from datetime import date

import pytest
import z3
from pydantic import ValidationError

from formal.engine import load_laws
from formal.engine.laws import load_ratchet
from formal.engine.ledger import Obligation, compare
from formal.engine.paths import FACTS_PATH, load_facts
from formal.engine.priors import load_priors
from formal.engine.requirements import (
    Link,
    Links,
    Stories,
    Story,
    Unstated,
    active_sentences,
    check_links,
    judge_stories,
    load_links,
    load_stories,
    sentence_digest,
    sentence_obligations,
)
from formal.engine.verify import verify_repo

SENTENCE = "At most zero ports are open."
DIGEST = sentence_digest(SENTENCE)
SENTENCES = {"R-010": {DIGEST: SENTENCE}}
CLAUSE = "R-010/closed"


class _World:
    ports = z3.Int("ports")
    open_flag = z3.Bool("open_flag")


def _links(*clauses: str, note: str = "", unstated: tuple[str, ...] = ()) -> Links:
    return Links(
        schema_version=1,
        links={"R-010": [Link(sentence=DIGEST, clauses=list(clauses), note=note)]},
        unstated=[Unstated(clause=c, note="n") for c in unstated],
    )


def _stories(given: dict[str, bool | int], verdict: str, judged: date | None = None) -> Stories:
    story = Story(
        id="S-010-1",
        law="R-010",
        sentence=DIGEST,
        story="s",
        given=given,
        verdict=verdict,
        judged_on=judged,
        judged_clauses=[CLAUSE] if judged else [],
    )
    return Stories(schema_version=1, stories=[story])


def _judge(stories: Stories, axioms: list = []) -> tuple[list[str], list[Obligation]]:
    clauses = {CLAUSE: _World.ports == 0}
    return judge_stories(stories, _links("closed"), clauses, _World, axioms)


def _sentences(
    links: Links, judged: list[Obligation], stories: Stories, clause_state: str = "proved"
) -> list[Obligation]:
    return sentence_obligations(SENTENCES, links, judged, stories, {CLAUSE: clause_state})


def test_a_complete_link_has_no_error() -> None:
    assert check_links(SENTENCES, {CLAUSE}, _links("closed")) == []


@pytest.mark.parametrize(
    ("links", "clauses", "expected"),
    [
        (Links(schema_version=1), {CLAUSE}, "has no link"),
        (_links(), {CLAUSE}, "gives no note"),
        (_links("closed", "gone"), {CLAUSE}, "is not a clause"),
        (_links("closed"), {CLAUSE, "R-010/extra"}, "stands for no sentence"),
        (_links("closed", unstated=(CLAUSE,)), {CLAUSE}, "also linked"),
        (_links("closed", unstated=("R-010/gone",)), {CLAUSE}, "unstated R-010/gone is not"),
    ],
)
def test_a_broken_link_is_an_error(links: Links, clauses: set[str], expected: str) -> None:
    assert any(expected in e for e in check_links(SENTENCES, clauses, links))


def test_a_reworded_sentence_loses_its_link() -> None:
    reworded = {"R-010": {sentence_digest("At most five."): "At most five."}}
    errors = "\n".join(check_links(reworded, {CLAUSE}, _links("closed")))
    assert "matches no sentence" in errors and "has no link" in errors


@pytest.mark.parametrize(
    ("given", "verdict", "state"),
    [({"ports": 0}, "pass", "assumed"), ({"ports": 1}, "reject", "assumed")],
)
def test_a_story_that_agrees_counts_as_assumed(
    given: dict[str, int], verdict: str, state: str
) -> None:
    errors, obligations = _judge(_stories(given, verdict))
    assert errors == [] and [o.state for o in obligations] == [state]


@pytest.mark.parametrize(
    ("given", "verdict", "expected"),
    [
        ({"ports": 1}, "pass", "reject it"),
        ({"ports": 0}, "reject", "pass it"),
        ({"nothing": 1}, "pass", "not a symbol"),
        ({"ports": True}, "pass", "does not take"),
        ({"open_flag": 1}, "pass", "does not take"),
    ],
)
def test_a_story_that_disagrees_or_says_nothing_is_an_error(
    given: dict[str, bool | int], verdict: str, expected: str
) -> None:
    errors, obligations = _judge(_stories(given, verdict))
    assert expected in errors[0] and obligations[0].state == "violated"


def test_a_story_against_an_axiom_is_an_error_not_a_reject() -> None:
    errors, _obligations = _judge(_stories({"ports": 1}, "reject"), [("a", _World.ports == 0)])
    assert "contradicts an axiom" in errors[0]


def test_a_judged_story_confirms_its_sentence_and_removing_it_is_a_fall() -> None:
    links = _links("closed")
    before = _stories({"ports": 1}, "reject", date(2026, 1, 1))
    after = _stories({"ports": 1}, "reject")
    states = []
    ledgers = []
    for stories in (before, after):
        _errors, judged = _judge(stories)
        rows = [*judged, *_sentences(links, judged, stories)]
        states.append([o.state for o in rows])
        ledgers.append(rows)
    assert states == [["proved", "proved"], ["assumed", "assumed"]]
    fell_back, _gained = compare(ledgers[0], ledgers[1])
    assert len(fell_back) == 2


def test_a_reworded_sentence_needs_no_waiver() -> None:
    old = Obligation("sentence:R-010/aaaa", "sentence", "proved", "R-010")
    assert compare([old], []) == ([], [])


@pytest.mark.parametrize("state", ["assumed", "not_built", "cannot_tell", "violated"])
def test_a_sentence_holds_no_better_than_its_formulas(state: str) -> None:
    stories = _stories({"ports": 1}, "reject", date(2026, 1, 1))
    _errors, judged = _judge(stories)
    assert [o.state for o in _sentences(_links("closed"), judged, stories, state)] == [state]


def test_a_sentence_that_the_formulas_miss_in_part_is_never_proved() -> None:
    stories = _stories({"ports": 1}, "reject", date(2026, 1, 1))
    _errors, judged = _judge(stories)
    links = _links("closed")
    links.links["R-010"][0].missing = "the other ports"
    rows = _sentences(links, judged, stories)
    assert [(o.state, o.detail) for o in rows] == [("assumed", "the other ports")]


def test_a_judged_story_reads_assumed_once_its_link_changes() -> None:
    stories = _stories({"ports": 1}, "reject", date(2026, 1, 1))
    clauses = {CLAUSE: _World.ports == 0, "R-010/other": _World.ports < 1}
    errors, judged = judge_stories(stories, _links("other"), clauses, _World, [])
    assert errors == [] and [o.state for o in judged] == ["assumed"]
    assert "link changed" in judged[0].detail


def test_a_judgement_names_the_formulas_it_was_given_for() -> None:
    unnamed = _stories({"ports": 1}, "reject").stories[0].model_dump()
    with pytest.raises(ValidationError, match="go together"):
        Story.model_validate(unnamed | {"judged_on": date(2026, 1, 1)})


def test_no_answer_from_the_solver_is_not_a_reject(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(z3.Solver, "check", lambda *_a: z3.unknown)
    errors, judged = _judge(_stories({"ports": 1}, "reject"))
    assert "cannot tell" in errors[0] and judged[0].state == "violated"


def test_the_files_of_this_repository_are_complete() -> None:
    sentences = active_sentences(load_laws())
    links, stories = load_links(), load_stories()
    linked = {(law, link.sentence) for law, rows in links.links.items() for link in rows}
    assert linked == {(law, d) for law, rows in sentences.items() for d in rows}
    assert {(s.law, s.sentence) for s in stories.stories} <= linked


def test_a_sentence_reads_the_states_of_its_formulas_in_a_full_run() -> None:
    """The group rule is tested above; this is the wiring: a full run must reach the formulas."""
    result = verify_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet(), priors=load_priors())
    states = {o.id: o.state for o in result.obligations}
    links = load_links()
    seen = 0
    for law_id, entries in links.links.items():
        for link in entries:
            refs = [ref if "/" in ref else f"{law_id}/{ref}" for ref in link.clauses]
            clauses = [states.get(f"clause:{ref}") for ref in refs]
            if clauses and all(state == "proved" for state in clauses):
                seen += 1
                assert states[f"sentence:{law_id}/{link.sentence}"] in {"assumed", "proved"}
    assert seen > 40, seen


def test_a_broken_story_leaves_only_with_its_file() -> None:
    broken = Obligation("story:S-010-1", "story", "violated", "R-010")
    assert compare([broken], []) == ([], [])
    unknown = Obligation("story:S-010-1", "story", "cannot_tell", "R-010")
    assert compare([broken], [unknown])[0]
