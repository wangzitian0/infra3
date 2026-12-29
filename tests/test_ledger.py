"""The obligation ledger and the ratchet that is computed from it."""

from __future__ import annotations

import subprocess
from datetime import date
from pathlib import Path

import pytest

from formal.engine import main as formal_cli_main
from formal.engine.ledger import (
    Obligation,
    compare,
    dump,
    ledger_at,
    load,
    load_waivers,
    worst,
)
from formal.engine.paths import REPO_ROOT


def _o(state: str, oid: str = "clause:R-001/x", **over: object) -> Obligation:
    return Obligation(id=oid, kind="clause", state=state, gate="V-M1-01", **over)


@pytest.mark.parametrize(
    ("was", "now"),
    [
        ("proved", "assumed"),
        ("proved", "not_built"),
        ("proved", "cannot_tell"),
        ("assumed", "cannot_tell"),
        ("assumed", "not_built"),
        ("not_built", "violated"),
    ],
)
def test_a_state_may_not_move_down(was: str, now: str) -> None:
    fell_back, gained = compare([_o(was)], [_o(now)])
    assert len(fell_back) == 1 and fell_back[0].startswith("clause:R-001/x ")
    assert gained == []
    if now != "violated":
        assert compare([_o(was)], [_o(now)], {"clause:R-001/x": now}) == ([], [])


def test_a_waiver_excuses_only_the_state_it_names() -> None:
    waived = {"clause:R-001/x": "assumed"}
    assert compare([_o("proved")], [_o("assumed")], waived) == ([], [])
    assert compare([_o("proved")], [_o("cannot_tell")], waived)[0]
    assert compare([_o("proved")], [], waived)[0]
    assert compare([_o("proved")], [], {"clause:R-001/x": "gone"}) == ([], [])


def test_assuming_an_open_question_is_not_progress() -> None:
    held = _o("assumed", "clause:R-001/y", rests_on=("old",))
    before = [_o("cannot_tell"), held]
    after = [_o("assumed", rests_on=("new",)), held]
    fell_back, _gained = compare(before, after)
    assert fell_back == ["assumption:new is new: the change assumes what its base did not"]
    assert compare(before, after, {"assumption:new": "assumed"}) == ([], [])


@pytest.mark.parametrize(
    ("was", "now"),
    [
        ("assumed", "proved"),
        ("cannot_tell", "not_built"),
        ("not_built", "cannot_tell"),
    ],
)
def test_progress_needs_no_edit_anywhere(was: str, now: str) -> None:
    fell_back, gained = compare([_o(was)], [_o(now)])
    assert fell_back == []
    assert gained == (["clause:R-001/x"] if now == "proved" else [])


def test_an_obligation_may_not_disappear() -> None:
    fell_back, _gained = compare([_o("proved"), _o("cannot_tell", "clause:R-001/y")], [])
    assert len(fell_back) == 2 and all("is gone" in line for line in fell_back)
    assert compare([_o("violated")], [], {"clause:R-001/x": "gone"}) == ([], [])


def test_new_obligations_are_free() -> None:
    fell_back, gained = compare([], [_o("assumed"), _o("proved", "clause:R-001/y")])
    assert fell_back == [] and gained == ["clause:R-001/y"]


def test_worst_orders_a_group() -> None:
    assert worst(["proved", "assumed", "cannot_tell"]) == "cannot_tell"
    assert worst(["cannot_tell", "not_built"]) == "not_built"
    assert worst(["not_built", "violated"]) == "violated"
    assert worst(["proved"]) == "proved"


def test_dump_round_trips() -> None:
    rows = [_o("assumed", rests_on=("a", "b"), law="R-001", detail="why")]
    assert load(dump(rows)) == rows


def test_waivers_are_dated_entries(tmp_path: Path) -> None:
    path = tmp_path / "waivers.yaml"
    path.write_text(
        "schema_version: 1\nwaivers:\n"
        f"  - id: clause:R-001/x\n    to: gone\n    reason: owner dropped it\n"
        f"    decided_on: {date(2026, 1, 1)}\n",
        encoding="utf-8",
    )
    assert load_waivers(path) == {"clause:R-001/x": "gone"}
    assert load_waivers(tmp_path / "missing.yaml") == {}
    path.write_text("schema_version: 1\nwaivers:\n  - id: clause:R-001/x\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_waivers(path)


@pytest.mark.proof
def test_the_tree_has_not_fallen_back_from_its_own_head(capsys: pytest.CaptureFixture) -> None:
    assert formal_cli_main(["ratchet", "--base", "HEAD"]) == 0
    assert "fell_back=0" in capsys.readouterr().out


@pytest.mark.proof
def test_a_commit_older_than_the_ledger_has_none() -> None:
    first = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "rev-list", "--max-parents=0", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()[0]
    assert ledger_at(first) is None


_FAKE_ENGINE = """
import json, pathlib
counter = pathlib.Path(__file__).with_name("reads")
reads = int(counter.read_text()) if counter.exists() else 0
counter.write_text(str(reads + 1))
states = STATES
row = {"id": "clause:R-001/x", "kind": "clause", "state": states[reads % len(states)],
       "law": "", "gate": "", "rests_on": [], "detail": "", "sensor": SENSOR}
print(json.dumps({"schema_version": 1, "obligations": [row]}))
"""


class _Repo:
    """A throwaway repository whose engine prints what a test tells it to print."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._git("init", "-q")
        self.commit({"formal/__init__.py": "", "formal/engine/__init__.py": ""})

    def _git(self, *args: str) -> str:
        identity = ["-c", "user.name=t", "-c", "user.email=t@invalid"]
        return subprocess.run(
            ["git", "-C", str(self.root), *identity, *args],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    def commit(self, files: dict[str, str | None]) -> str:
        for rel, text in files.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            if text is None:
                path.unlink()
            else:
                path.write_text(text, encoding="utf-8")
        self._git("add", "-A")
        self._git("commit", "-q", "--allow-empty", "-m", "c")
        return self._git("rev-parse", "HEAD")


def _engine(*states: str, sensor: bool = False) -> str:
    return _FAKE_ENGINE.replace("STATES", str(list(states))).replace("SENSOR", str(sensor))


def test_only_a_commit_from_before_the_ledger_has_none(tmp_path: Path) -> None:
    repo = _Repo(tmp_path)
    before = repo.commit({"README": "x"})
    with_ledger = repo.commit(
        {"formal/engine/ledger.py": "", "formal/engine/__main__.py": _engine("proved")}
    )
    renamed = repo.commit({"formal/engine/ledger.py": None, "formal/engine/other.py": ""})
    broken = repo.commit({"formal/engine/__main__.py": "raise SystemExit(2)"})
    assert ledger_at(before, repo.root) is None
    assert [o.state for o in ledger_at(with_ledger, repo.root)] == ["proved"]
    assert [o.state for o in ledger_at(renamed, repo.root)] == ["proved"]
    with pytest.raises(RuntimeError, match="could not print its ledger"):
        ledger_at(broken, repo.root)


def test_a_sensor_error_that_does_not_repeat_is_no_reading(tmp_path: Path) -> None:
    repo = _Repo(tmp_path)
    steady = repo.commit(
        {
            "formal/engine/ledger.py": "",
            "formal/engine/__main__.py": _engine("violated", sensor=True),
        }
    )
    flaky = repo.commit({"formal/engine/__main__.py": _engine("violated", "proved", sensor=True)})
    assert [o.state for o in ledger_at(steady, repo.root)] == ["violated"]
    with pytest.raises(RuntimeError, match="two readings"):
        ledger_at(flaky, repo.root)


@pytest.mark.parametrize("now", ["not_built", "cannot_tell", None])
def test_a_broken_obligation_may_not_be_relabelled(now: str | None) -> None:
    head = [_o(now)] if now else []
    (line,), _gained = compare([_o("violated")], head)
    assert "was broken" in line
    assert compare([_o("violated")], [_o("proved")])[0] == []


def test_an_open_question_is_not_closed_by_borrowing_an_assumption() -> None:
    other = _o("assumed", "clause:R-002/y", rests_on=("wan_coupling",))
    base = [other, _o("cannot_tell")]
    head = [other, _o("assumed", rests_on=("wan_coupling",))]
    (line,), _gained = compare(base, head)
    assert "assumed for something else" in line
    # Code that did not exist may rest on what was already assumed once it is built.
    assert compare([other, _o("not_built")], head) == ([], [])


def test_a_broken_base_reading_must_repeat(tmp_path: Path) -> None:
    repo = _Repo(tmp_path)
    base = repo.commit(
        {
            "formal/engine/ledger.py": "",
            "formal/engine/__main__.py": _engine("violated", "proved"),
        }
    )
    with pytest.raises(RuntimeError, match="two readings"):
        ledger_at(base, repo.root)
