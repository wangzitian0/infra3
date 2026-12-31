"""The obligation ledger, and the ratchet computed from it.

An obligation is one thing that has to hold, and its state says how far the check got with it. The
ratchet compares the ledger of a base commit with the ledger of the tree. So nothing that was
proved can quietly stop being proved, nothing new is assumed without a waiver, and no hand-kept list
records the progress.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass
from datetime import date
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from formal.engine.paths import REPO_ROOT, WAIVERS_PATH, load_parts

State = Literal["proved", "assumed", "not_built", "cannot_tell", "violated"]

# A change may move an obligation up this order, never down it.
RANK: dict[str, int] = {
    "violated": 0,
    "cannot_tell": 1,
    "not_built": 1,
    "assumed": 2,
    "proved": 3,
}
WORDS: dict[str, str] = {
    "proved": "proved",
    "assumed": "assumed",
    "not_built": "not built",
    "cannot_tell": "cannot tell",
    "violated": "broken",
}
# A sentence goes away only with its law, and a story, a declared assumption or a step's
# acceptance only with its file: all owner-locked. Removing the link of a sentence that stays
# fails `check`.
OWNER_KINDS = {"sentence", "story", "assumption", "step"}
# An extractor or probe that could not measure starts its error with this.
CANNOT_TELL = "cannot tell"
_LEDGER_FILE = "formal/engine/ledger.py"


@dataclass(frozen=True)
class Obligation:
    id: str
    kind: str
    state: State
    law: str = ""
    gate: str = ""
    rests_on: tuple[str, ...] = ()  # assumed or live symbols: the ratchet reads them as such
    detail: str = ""
    sensor: bool = False  # the state comes from a sensor error, not from a formula
    parts: tuple[str, ...] = ()  # the obligations that a sentence or a step is made of


def worst(states: Iterable[str]) -> str:
    """The state of a group: its lowest member. `violated` ranks below the two unknown states."""
    order = ("violated", "not_built", "cannot_tell", "assumed", "proved")
    found = set(states)
    return next(s for s in order if s in found)


def dump(obligations: Iterable[Obligation]) -> str:
    rows = [asdict(o) for o in sorted(obligations, key=lambda o: o.id)]
    return json.dumps({"schema_version": 1, "obligations": rows}, indent=1, sort_keys=True)


def load(text: str) -> list[Obligation]:
    rows = json.loads(text)["obligations"]
    return [
        Obligation(
            **{**row, "rests_on": tuple(row["rests_on"]), "parts": tuple(row.get("parts") or ())}
        )
        for row in rows
    ]


class _Waiver(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(min_length=1)
    to: Literal["assumed", "not_built", "cannot_tell", "gone"]
    reason: str = Field(min_length=1)
    decided_on: date


class _Waivers(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal[1]
    waivers: list[_Waiver] = Field(default_factory=list)


def load_waivers(path: Path = WAIVERS_PATH) -> dict[str, str]:
    """{obligation id: the one lower state that the owner accepts for it}."""
    if not path.exists() or (path.is_dir() and not any(path.glob("*.yaml"))):
        return {}
    doc = _Waivers.model_validate(load_parts(path))
    ids = [w.id for w in doc.waivers]
    if twice := sorted({i for i in ids if ids.count(i) > 1}):
        raise ValueError(f"waived twice: {', '.join(twice)}")
    return {w.id: w.to for w in doc.waivers}


def _assumptions(rows: Iterable[Obligation]) -> set[str]:
    return {sym for o in rows if o.state == "assumed" for sym in o.rests_on}


def _only_gained(was: Obligation, now: Obligation, rows: Mapping[str, Obligation]) -> bool:
    """Whether a lower state can only come from parts that this change added: the group asks for
    more than before, and every part it had is as good as the group was."""
    if not was.parts or not set(was.parts) < set(now.parts):
        return False
    return all(p in rows and RANK[rows[p].state] >= RANK[was.state] for p in was.parts)


def _outlived(ident: str, to: str, rows: Mapping[str, Obligation]) -> bool:
    """Whether what a waiver excused is back. It would then excuse the next fall in silence."""
    owner, _, part = ident.partition("#")
    row = rows.get(owner)
    if row is None:
        return False
    if part:
        return part in row.parts
    return to == "gone" or RANK[row.state] > RANK[to]


def compare(
    base: list[Obligation], head: list[Obligation], waived: Mapping[str, str] | None = None
) -> tuple[list[str], list[str]]:
    """Return (regressions, newly proved ids) of `head` against `base`."""
    waived = waived or {}
    new = {o.id: o for o in head}
    old = {o.id: o for o in base}
    regressions: list[str] = []
    for was in sorted(base, key=lambda o: o.id):
        now = new.get(was.id)
        if was.state == "violated":
            # It may be fixed. It may not be relabelled as unbuilt, unknown or assumed.
            to = now.state if now else "gone"
            hidden = to in {"assumed", "not_built", "cannot_tell", "gone"}
            removed = to == "gone" and was.kind in OWNER_KINDS
            if hidden and not removed and waived.get(was.id) != to:
                word = WORDS.get(to, to)
                regressions.append(f"{was.id} [{was.gate}] was broken and now reads {word}")
            continue
        if now is None:
            if was.kind not in OWNER_KINDS and waived.get(was.id) != "gone":
                regressions.append(f"{was.id} [{was.gate}] was {WORDS[was.state]} and is gone")
        elif RANK[now.state] < RANK[was.state] and waived.get(was.id) != now.state:
            if not _only_gained(was, now, new):
                regressions.append(
                    f"{was.id} [{now.gate}] fell back from {WORDS[was.state]} to "
                    f"{WORDS[now.state]}: {now.detail}"
                )
        # Which formulas stand for a sentence is written in unlocked code. Taking one away
        # makes the sentence say less, whatever its state then reads.
        if now is not None and was.kind == "sentence":
            regressions.extend(
                f"{was.id} [{now.gate}] no longer stands on {part} (waiver id {was.id}#{part})"
                for part in sorted(set(was.parts) - set(now.parts))
                if waived.get(f"{was.id}#{part}") != "gone"
            )
    # An open question may not be closed by borrowing what was assumed for something else.
    known = _assumptions(base)
    regressions.extend(
        f"{o.id} [{o.gate}] was cannot tell and now rests on {', '.join(borrowed)}, "
        "which was assumed for something else"
        for o in sorted(head, key=lambda o: o.id)
        if o.state == "assumed"
        and o.id in old
        and old[o.id].state == "cannot_tell"
        and (borrowed := sorted(set(o.rests_on) & known))
        and waived.get(o.id) != "assumed"
    )
    # Without this, assuming an open question would count as progress. A symbol that this change
    # declares has the owner's approval, because the registry is owner-locked.
    declared = {o.id for o in head if o.kind == "assumption"} - set(old)
    regressions.extend(
        f"assumption:{sym} is new: the change assumes what its base did not"
        for sym in sorted(_assumptions(head) - _assumptions(base))
        if f"assumption:{sym}" not in declared and waived.get(f"assumption:{sym}") != "assumed"
    )
    regressions.extend(
        f"waiver {ident} has outlived its reason; remove it from waivers/, or change `to` "
        "to the state it reads now"
        for ident, to in sorted(waived.items())
        if _outlived(ident, to, new)
    )
    gained = sorted(
        o.id
        for o in head
        if o.state == "proved" and (o.id not in old or old[o.id].state != "proved")
    )
    return regressions, gained


def _git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True, capture_output=True, text=True
    ).stdout


def merge_base(root: Path = REPO_ROOT) -> str:
    """The commit where this branch left origin/main."""
    proc = subprocess.run(
        ["git", "-C", str(root), "merge-base", "HEAD", "origin/main"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"cannot tell what to compare with, pass --base: {proc.stderr.strip()}")
    return proc.stdout.strip()


def _descends_from_ledger(ref: str, root: Path) -> bool:
    """Whether `ref` comes after the commit that added the ledger. History answers, so a renamed
    file does not make a later commit look older than the ledger."""
    added = _git(
        root, "log", "--format=%H", "--diff-filter=A", "--reverse", "HEAD", "--", _LEDGER_FILE
    ).split()
    if not added:
        return False
    proc = subprocess.run(["git", "-C", str(root), "merge-base", "--is-ancestor", added[0], ref])
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"cannot tell whether {ref} is older than the ledger")
    return proc.returncode == 0


def _print_ledger(tree: Path, ref: str) -> list[Obligation]:
    proc = subprocess.run(
        [sys.executable, "-m", "formal.engine", "ledger"],
        cwd=tree,
        env={**os.environ, "PYTHONPATH": str(tree)},
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        tail = proc.stderr.strip().splitlines()[-3:]
        raise RuntimeError(f"the engine of {ref} could not print its ledger: {tail}")
    return load(proc.stdout)


def ledger_at(ref: str, root: Path = REPO_ROOT) -> list[Obligation] | None:
    """The ledger of commit `ref`, computed by the engine of that commit.

    None means that the commit is older than the ledger. A later commit that cannot print one
    raises: a measurement that was not taken is not a pass. So does a reading with sensor errors
    or broken obligations that a second reading does not repeat: a flaky probe would otherwise set
    a floor of "broken", under which anything passes.
    """
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp) / "base"
        _git(root, "worktree", "add", "--detach", "--quiet", str(tree), ref)
        try:
            if not (tree / _LEDGER_FILE).is_file() and not _descends_from_ledger(ref, root):
                return None
            rows = _print_ledger(tree, ref)
            if any(o.sensor or o.state == "violated" for o in rows):
                again = _print_ledger(tree, ref)
                if {(o.id, o.state) for o in rows} != {(o.id, o.state) for o in again}:
                    raise RuntimeError(f"cannot tell: two readings of {ref} differ")
            return rows
        finally:
            _git(root, "worktree", "remove", "--force", str(tree))
