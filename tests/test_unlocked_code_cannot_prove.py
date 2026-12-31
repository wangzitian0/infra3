"""Ways in which a change to unlocked code could make more read proved than the code shows.

Each case was found by an independent review and reproduced against the engine. The threat is an
honest but careless change: code that runs in the checking process could also rewrite the checker,
which only review and the owner's lock stop.
"""

from __future__ import annotations

from datetime import date
from typing import Any

import pytest
import z3

from formal.engine import verify as verify_mod
from formal.engine.assumptions import (
    Assumption,
    Confirmation,
    check_confirmations,
    judge_assumptions,
)
from formal.engine.design import Acceptance, Design, Step, check_acceptance, check_proposal
from formal.engine.laws import load_laws, load_ratchet
from formal.engine.ledger import Obligation, compare
from formal.engine.paths import load_facts
from formal.engine.registry import ensure_formal_registered
from formal.engine.requirements import Link, Links, Stories, Story, sentence_obligations
from formal.engine.verify import open_clause_errors, verify_repo
from formal.model.ir import build_repo_ir


def _ledger() -> tuple[dict[str, Obligation], list[str]]:
    result = verify_repo(load_facts(), load_laws(), load_ratchet())
    return {o.id: o for o in result.obligations}, result.hard_errors


@pytest.fixture(scope="module")
def _baseline_ledger() -> dict[str, Obligation]:
    return _ledger()[0]


def _with_ir(monkeypatch: pytest.MonkeyPatch, change) -> None:
    def changed(*args: Any, **kwargs: Any) -> Any:
        ir = build_repo_ir(*args, **kwargs)
        change(ir)
        return ir

    monkeypatch.setattr(verify_mod, "build_repo_ir", changed)


@pytest.mark.proof
@pytest.mark.parametrize(
    "wrap", [z3.And, z3.Or], ids=["inside-and", "inside-or"]
)
def test_an_axiom_cannot_hide_the_assumption_it_borrows(
    monkeypatch: pytest.MonkeyPatch, _baseline_ledger: dict[str, Obligation], wrap
) -> None:
    clause = "clause:R-002/bot_rollback_le_derived"
    assert _baseline_ledger[clause].state == "cannot_tell"  # nothing decides it today
    original = verify_mod.build_axioms

    def borrowing(w: Any, *args: Any, **kwargs: Any) -> list[z3.BoolRef]:
        hidden = wrap(
            z3.Implies(
                w.bot_memory_external_preserved,
                w.bot_snapshot_rollback_sec <= w.derived_rollback_sla_sec,
            )
        )
        return [*original(w, *args, **kwargs), hidden]

    monkeypatch.setattr(verify_mod, "build_axioms", borrowing)
    after = _ledger()[0][clause]
    assert after.state == "assumed" and "bot_memory_external_preserved" in after.rests_on


@pytest.mark.proof
def test_code_cannot_settle_what_an_axiom_derives_from_assumptions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _with_ir(monkeypatch, lambda ir: ir.scalar_bindings.update(owner_can_self_merge=True))
    after = _ledger()[0]["clause:R-001/owner_can_self_merge"]
    assert after.state == "assumed" and after.rests_on == ("owner_in_bypass_actors",)


@pytest.mark.proof
def test_code_cannot_write_its_own_live_readings(
    monkeypatch: pytest.MonkeyPatch, _baseline_ledger: dict[str, Obligation]
) -> None:
    before = _baseline_ledger
    _with_ir(
        monkeypatch,
        lambda ir: ir.live_facts.update({symbol: "2026-12-29" for symbol in ir.assumed_facts}),
    )
    after = _ledger()[0]
    assert {i: o.state for i, o in after.items()} == {i: o.state for i, o in before.items()}


@pytest.mark.proof
def test_what_is_solved_is_what_is_pinned(monkeypatch: pytest.MonkeyPatch) -> None:
    ensure_formal_registered()
    spec = verify_mod.SPECS["R-021"]

    class Loosened:
        def clauses_fn(self, w: Any):
            for gate, tag, expr in spec.clauses_fn(w):
                if tag == "prod_rpo_within_diurnal" and w.prefix != "pin_":
                    expr = z3.Or(expr, z3.BoolVal(True))
                yield gate, tag, expr

    monkeypatch.setitem(verify_mod.SPECS, "R-021", Loosened())
    assert any(
        e.startswith("CLAUSE_PIN:") and "prod_rpo_within_diurnal" in e for e in _ledger()[1]
    )


# The ratchet, the stories and the small gates need no run of the whole verifier.

SENTENCE = "sentence:R-003/aaaaaaaaaaaaaaaa"


def _row(ident: str, state: str, *parts: str) -> Obligation:
    return Obligation(ident, ident.split(":")[0], state, parts=parts)


def test_a_sentence_may_not_lose_a_formula_in_silence() -> None:
    base = [_row(SENTENCE, "cannot_tell", "clause:R-003/a", "clause:R-003/b")]
    head = [_row(SENTENCE, "assumed", "clause:R-003/a")]
    fell, _ = compare(base, head)
    assert len(fell) == 1
    assert fell[0].startswith(f"{SENTENCE} [] no longer stands on clause:R-003/b")
    assert compare(base, head, {f"{SENTENCE}#clause:R-003/b": "gone"})[0] == []


def test_a_sentence_that_gains_an_open_formula_has_not_fallen_back() -> None:
    base = [
        _row(SENTENCE, "assumed", "clause:R-003/a"),
        _row("clause:R-003/a", "assumed"),
        _row("clause:R-003/b", "cannot_tell"),
    ]
    head = [_row(SENTENCE, "cannot_tell", "clause:R-003/a", "clause:R-003/b"), *base[1:]]
    assert compare(base, head)[0] == []
    worse = [_row("clause:R-003/a", "cannot_tell"), base[2]]
    assert any(line.startswith(SENTENCE) for line in compare(base, [head[0], *worse])[0])


def test_a_broken_obligation_is_not_fixed_by_assuming_it() -> None:
    base = [_row("clause:R-003/a", "violated")]
    head = [Obligation("clause:R-003/a", "clause", "assumed", rests_on=("something",))]
    assert any("was broken and now reads assumed" in line for line in compare(base, head)[0])


def _judged(story_id: str, verdict: str, judged: bool, missing: str = "") -> Story:
    extra: dict[str, Any] = {}
    if judged:
        extra = {
            "judged_on": date(2026, 1, 2),
            "judged_clauses": ["R-003/a"],
            "judged_missing": missing,
        }
    return Story(
        id=story_id,
        law="R-003",
        sentence="a" * 16,
        story="s",
        given={"x": True},
        verdict=verdict,
        **extra,
    )


def test_a_sentence_is_proved_only_when_every_story_of_it_is_judged() -> None:
    sentences = {"R-003": {"a" * 16: "text"}}
    links = Links(schema_version=1, links={"R-003": [Link(sentence="a" * 16, clauses=["a"])]})
    stories = Stories(
        schema_version=1,
        stories=[_judged("S-003-1", "pass", True), _judged("S-003-2", "reject", False)],
    )
    judged = [_row("story:S-003-1", "proved"), _row("story:S-003-2", "assumed")]
    states = {"R-003/a": "proved"}
    assert sentence_obligations(sentences, links, judged, stories, states)[0].state == "assumed"
    both = [judged[0], _row("story:S-003-2", "proved")]
    assert sentence_obligations(sentences, links, both, stories, states)[0].state == "proved"


@pytest.mark.parametrize(
    ("confirmed_by", "discharge", "complaint"),
    [
        ("owner", "drill", "an owner confirmation goes in"),
        ("wangzitian-ai", "decision", "is the owner's to confirm"),
        ("wangzitian-ai", "drill", ""),
    ],
)
def test_an_unlocked_file_cannot_speak_for_the_owner(
    confirmed_by: str, discharge: str, complaint: str
) -> None:
    registry = {"x": Assumption(discharge=discharge, how="h", issue=1, since=date(2026, 1, 1))}
    looked = Confirmation(confirmed_by=confirmed_by, confirmed_on=date(2026, 1, 2), evidence="e")
    seen = {"x": looked}
    errors = check_confirmations(seen, registry)
    assert (complaint in errors[0]) if complaint else errors == []


def test_a_proposal_cannot_pass_by_covering_less() -> None:
    committed = Design(schema_version=1, covers=["V-M3-03", "V-M3-05"], units={})
    shorter = Design(
        schema_version=1,
        covers=["V-M3-05"],
        units={},
        measured={"R-021/loss": "because"},
    )
    errors = check_proposal(shorter, committed)
    assert any("V-M3-03" in e for e in errors) and any("R-021/loss" in e for e in errors)
    assert check_proposal(committed, committed) == []


def test_a_sentence_split_across_steps_is_shown_where_it_completes() -> None:
    sentences = {"R-021/aaaa": ["R-021/early", "R-021/late"]}
    gates = {"R-021/early": "V-M3-01", "R-021/late": "V-M3-05"}
    ancestors = {"V-M3-05": {"V-M3-01"}}
    acceptance = Acceptance(
        schema_version=1,
        steps=[Step(step="V-M3-05", approved_on=None, shows=["R-021/aaaa"])],
    )
    errors, _ = check_acceptance(
        acceptance, ["V-M3-01", "V-M3-05"], sentences, gates, ancestors, {}
    )
    assert errors == []


@pytest.mark.proof
def test_an_axiom_cannot_close_an_open_question_by_resting_on_a_true_fact(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = verify_mod.build_axioms

    def borrowing(w: Any, *args: Any, **kwargs: Any) -> list[z3.BoolRef]:
        tied = z3.Implies(w.actions_sha_pinned, w.pre_merge_zero_write_creds)
        return [*original(w, *args, **kwargs), tied]

    monkeypatch.setattr(verify_mod, "build_axioms", borrowing)
    assert any(
        e.startswith("UNDECIDED: R-017/pre_merge_zero_write_creds now reads decided")
        for e in _ledger()[1]
    )


@pytest.mark.proof
def test_an_extractor_cannot_switch_the_guards_off_by_editing_the_facts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = verify_mod.build_axioms

    def borrowing(w: Any, *args: Any, **kwargs: Any) -> list[z3.BoolRef]:
        tied = z3.Implies(w.actions_sha_pinned, w.pre_merge_zero_write_creds)
        return [*original(w, *args, **kwargs), tied]

    def editing(facts: dict[str, Any], *args: Any, **kwargs: Any) -> Any:
        ir = build_repo_ir(facts, *args, **kwargs)
        for spec in facts["machines"].values():
            spec.setdefault("external", False)
        return ir

    monkeypatch.setattr(verify_mod, "build_axioms", borrowing)
    monkeypatch.setattr(verify_mod, "build_repo_ir", editing)
    assert any(
        e.startswith("UNDECIDED: R-017/pre_merge_zero_write_creds now reads decided")
        for e in _ledger()[1]
    )


@pytest.mark.proof
def test_an_axiom_builder_cannot_edit_the_laws_the_judge_reads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    laws = load_laws()
    before = repr(laws)
    original = verify_mod.build_axioms

    def editing(w: Any, facts: Any, priors: Any, seen: Any) -> list[z3.BoolRef]:
        seen[0]["clauses"].pop()
        return original(w, facts, priors, seen)

    monkeypatch.setattr(verify_mod, "build_axioms", editing)
    verify_repo(load_facts(), laws, load_ratchet())
    assert repr(laws) == before


def test_an_open_clause_has_to_be_listed_and_a_decided_one_taken_off() -> None:
    errors = open_clause_errors({"R-001/a", "R-001/b"}, {"R-001/b", "R-001/c"}, {"R-001/a"})
    assert [e.split(": ")[1].split(" ")[0] for e in errors] == ["R-001/c", "R-001/a"]


@pytest.mark.proof
def test_every_assumption_a_clause_needs_is_named(
    monkeypatch: pytest.MonkeyPatch, _baseline_ledger: dict[str, Obligation]
) -> None:
    """The text walk finds one assumption of the clause and stops short of a second one."""
    clause = "clause:R-005/host_rollback_timer_cap"
    assert _baseline_ledger[clause].rests_on == ("host_rollback_timer_minutes",)
    original = verify_mod.build_axioms

    def hidden(w: Any, *args: Any, **kwargs: Any) -> list[z3.BoolRef]:
        limit = "host_rollback_max_minutes"
        return [
            z3.And(z3.Implies(w.worm_lock_enabled, a)) if limit in str(a) else a
            for a in original(w, *args, **kwargs)
        ]

    monkeypatch.setattr(verify_mod, "build_axioms", hidden)
    rests_on = set(_ledger()[0][clause].rests_on)
    assert rests_on == {"host_rollback_timer_minutes", "worm_lock_enabled"}


def test_a_repository_assumption_needs_code_that_gives_it_a_value() -> None:
    registry = {"a": Assumption(discharge="repository", how="h", issue=1, since=date(2026, 1, 1))}
    errors, _, (row,) = judge_assumptions(set(), registry, {}, date(2026, 1, 2))
    assert row.state == "cannot_tell" and "no code gives it a value" in errors[0]


def test_a_step_may_show_a_sentence_that_gained_a_formula() -> None:
    gates = {"R-021/a": "V-M3-05", "R-021/b": "V-M3-05"}
    acceptance = Acceptance(
        schema_version=1,
        steps=[Step(step="V-M3-05", approved_on=None, shows=["R-021/aaaa"])],
    )

    def step(refs: list[str], sentence_state: str) -> list[Obligation]:
        states = {"sentence:R-021/aaaa": sentence_state}
        return check_acceptance(acceptance, ["V-M3-05"], {"R-021/aaaa": refs}, gates, {}, states)[1]

    old = _row("clause:R-021/a", "assumed")
    new = _row("clause:R-021/b", "cannot_tell")
    before = [old, *step(["R-021/a"], "assumed")]
    after = [old, new, *step(["R-021/a", "R-021/b"], "cannot_tell")]
    assert compare(before, after)[0] == []


def test_a_waiver_does_not_outlive_its_reason() -> None:
    rows = [_row("clause:R-003/a", "proved")]
    errors = compare(rows, rows, {"clause:R-003/a": "assumed"})[0]
    assert len(errors) == 1
    assert errors[0].startswith("waiver clause:R-003/a has outlived its reason")
    fallen = [_row("clause:R-003/a", "assumed")]
    assert compare(rows, fallen, {"clause:R-003/a": "assumed"})[0] == []
