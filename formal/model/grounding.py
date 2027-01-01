"""Say for each requirement which sources under it something outside the graph checks.

    python3 formal/model/grounding.py                # print the report
    python3 formal/model/grounding.py --base <ref>   # fail when a value lost its test since <ref>
    python3 formal/model/grounding.py --at-design    # what follows at the targets of the design

It prints and commits nothing: what checks a line of one requirement can be a test that another
change adds, so a committed page would go stale when two changes merge. CI adds the output to the
summary page of each run.

A source is a node that nothing derives: a design value, an assumption, a rule. This is the one
place where the formal side reads code: it finds the tests that compare the code with a design
value, and the readings of the world. It decides no verdict; those are on `docs/wiki/Proof.md`,
which only the engine writes. Agents may change this file without the owner.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
from collections.abc import Iterable
from dataclasses import replace
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))  # run as a file, this is how the engine is found

from formal.engine import graph  # noqa: E402

NOTHING = "**nothing yet**"


def _followed(tests: Iterable[tuple[str, str]]) -> dict[str, str]:
    found: dict[str, str] = {}
    for path, text in tests:
        for node in ast.walk(ast.parse(text)):
            match node:
                case ast.Call(func=ast.Name(id="design_value"), args=[ast.Constant(value=str(w))]):
                    found.setdefault(w, path)
    return found


def followed_values(root: Path) -> dict[str, str]:
    """Each design value that a test reads with `design_value("name")`, and that test file."""
    paths = sorted((root / "tests").glob("test_*.py"))
    return _followed((f"tests/{p.name}", p.read_text(encoding="utf-8")) for p in paths)


def lost_values(root: Path, base: str) -> list[str]:
    """Each value of the design that a test read at `base` and none reads now. A value that left
    the design with its test is not one. Comparing two commits keeps no list that two changes
    would both write."""

    def git(*args: str) -> str:
        return subprocess.check_output(["git", *args], cwd=root, text=True)

    names = git("ls-tree", "--name-only", base, "--", "tests/").splitlines()
    then = _followed(
        (n, git("show", f"{base}:{n}"))
        for n in names
        if n.startswith("tests/test_") and n.endswith(".py")
    )
    files = [root / "formal/model/design.yaml", *(root / "formal/model/values").glob("*.yaml")]
    kept = {w for f in files for unit in graph.read(f)["units"].values() for w in unit}
    return sorted((set(then) - set(followed_values(root))) & kept)


def targets(root: Path, nodes: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Each value that the design wants to change and what it wants, and each note that cannot be
    used. The values file holds what the code has today, and says the target beside it:
    `# design: ...`."""
    wanted: dict[str, Any] = {}
    wrong = []
    files = [root / "formal/model/design.yaml", *(root / "formal/model/values").glob("*.yaml")]
    for file in sorted(files):
        for number, line in enumerate(file.read_text("utf-8").splitlines(), 1):
            if not re.search(r"#\s*design\b", line, re.I):
                continue
            note = re.fullmatch(r"    (\w+): (\S+)  # design: (true|false|\d+(?:\.\d+)?)", line)
            word, now, to = note.groups() if note else ("", "", "")
            today, target = yaml.safe_load(now), yaml.safe_load(to)
            if word not in nodes or nodes[word].kind != "value":
                wrong.append(f"{file.name}:{number}: no value with a target that can be read")
            elif isinstance(today, bool) is not isinstance(target, bool) or today == target:
                wrong.append(f"{file.name}:{number}: {now} cannot become {to}")
            else:
                wanted[word] = target
    return wanted, wrong


def at_design(root: Path) -> tuple[str, list[str]]:
    """What would follow if the code did all that the design asks for, with the proposals approved,
    and what is wrong with that. It changes no file and no verdict: the board proves from today's
    values. `formal/model/at_design.yaml` says which values a drill or an observation gives, and
    which lines the design leaves open."""
    kinds, nodes = graph.load(root)
    wanted, wrong = targets(root, nodes)
    known = graph.read(root / "formal/model/at_design.yaml")
    drills, observed = set(known["drills"]), set(known["observed"])
    wrong += [f"{w} is marked and has no target" for w in sorted((drills | observed) - {*wanted})]
    if wrong:
        return "", wrong

    def reached(without: set[str]) -> dict[str, Any]:
        now = dict(nodes)
        for word, to in wanted.items():
            if word not in without:
                text = (
                    (word if to else f"not {word}") if isinstance(to, bool) else f"{word} == {to}"
                )
                now[word] = replace(now[word], formula=text, expr=graph.formula(text, {}))
        return now

    full = reached(set())
    then = graph.derive(kinds, full, proposals=True)
    today = graph.derive(kinds, nodes, proposals=False)
    given = {i: n.expr for i, n in full.items() if n.kind in ("value", "assumption", "rule")}
    if fight := graph.fighting(given):
        return "", [f"the sources fight: {', '.join(fight)}"]
    missed = [i for i, n in full.items() if i not in given and n.expr is not None]
    missed = [i for i in missed if then[i][0] != "derived"]
    cores = {i: graph.fighting({**given, i: full[i].expr}) for i in missed}
    untrue = {i: [j for j in core if j != i] for i, core in cores.items() if core}
    for name, found in (("untrue", {*untrue}), ("open", {*missed} - {*untrue})):
        listed = set(known[name])
        wrong += [
            f"{i} is {name} at the design: {untrue.get(i, '')}" for i in sorted(found - listed)
        ]
        wrong += [f"{i} is listed as {name} and is not" for i in sorted(listed - found)]
    used = {w for state, _, uses in then.values() if state == "derived" for w in uses}
    idle, listed = {*wanted} - used, set(known["unused"] or [])
    wrong += [
        f"{w} is a target that nothing uses, or used to be one" for w in sorted(idle ^ listed)
    ]
    wrong += [f"{i} is derived today only" for i in missed if today.get(i, " ")[0] == "derived"]

    claims = [i for i, n in nodes.items() if n.kind == "claim" and n.approved]
    states = {
        "today": today,
        "once everything is built, with no drill passed and no outcome observed": graph.derive(
            kinds, reached(drills | observed), proposals=True
        ),
        "once every drill has passed too": graph.derive(kinds, reached(observed), proposals=True),
        "once every outcome is observed as designed too": then,
    }
    lines = ["## What follows at the design", "", f"Of {len(claims)} claims of the approved file:"]
    lines += [
        "",
        *(f"- {sum(s[i][0] == 'derived' for i in claims)} {n}" for n, s in states.items()),
    ]
    lines += ["", "### False at the design", ""]
    lines += [f"- `{i}`: {', '.join(c)}. {known['untrue'].get(i, '')}" for i, c in untrue.items()]
    lines += ["", "### Left open by the design", ""]
    lines += [f"- `{i}`: {then[i][1]}" for i in missed if i not in untrue]
    return graph.written(lines), wrong


def read_assumptions(root: Path) -> dict[str, str]:
    """Each fact of the world with a reading that is true and at most 30 days old."""
    facts = json.loads((root / "formal/pinned/live_facts.json").read_text("utf-8"))["facts"]
    days = {word: date.fromisoformat(f["observed_on"]) for word, f in facts.items()}
    newest = max(days.values(), default=date.min)
    return {
        word: f"read true on {days[word]}"
        for word, f in facts.items()
        if f["value"] is True and newest - days[word] <= timedelta(days=30)
    }


def judged(proof: dict[str, Any], root: Path) -> tuple[Any, ...]:
    """Each node, what checks each source, and how to find the sources under a line that nothing
    checks."""
    kinds, rows = proof["kinds"], proof["nodes"]
    checked = {**followed_values(root), **read_assumptions(root)}
    by_id = {row["id"]: row for row in rows}

    def source(row: dict[str, Any]) -> bool:
        return not kinds[row["kind"]]["from"]

    def grounding(row: dict[str, Any]) -> str:
        if row["id"] in checked:
            return checked[row["id"]]
        owner_said = row["kind"] == "rule" and row["state"] != "proposed"
        return "the owner's approval" if owner_said else NOTHING

    def verdict(row: dict[str, Any]) -> dict[str, Any]:
        """What stands today if the line is derived; otherwise what approving the proposals
        would give."""
        return row if row["state"] == "derived" else row.get("if_approved") or row

    def unread(row: dict[str, Any]) -> list[str]:
        """The sources under a line that nothing checks, through every line it stands on.
        A rule is not one: the owner's approval is what grounds it."""
        found: set[str] = set()
        for j in verdict(row).get("uses") or []:
            if source(by_id[j]):
                if by_id[j]["kind"] != "rule" and grounding(by_id[j]) == NOTHING:
                    found.add(j)
            else:
                found |= set(unread(by_id[j]))
        return sorted(found)

    used = {j for row in rows for j in (row.get("if_approved") or row).get("uses", [])}
    holding = [r for r in rows if r["kind"] == "claim" and verdict(r)["state"] == "derived"]
    return by_id, used, holding, source, grounding, unread


def page(top: dict[str, Any], proof: dict[str, Any], root: Path) -> str:
    """The sources under the lines of one requirement."""
    by_id, used, holding, source, grounding, unread = judged(proof, root)
    name = top["id"]
    mine = [row for row in proof["nodes"] if row.get("home") == name and row["id"] != name]
    reached: set[str] = set()
    todo = [row["id"] for row in mine if row["kind"] != "value"]
    while todo:
        row = by_id[todo.pop()]
        more = set((row.get("if_approved") or row).get("uses", [])) - reached
        reached |= more
        todo += more
    under = [row for row in proof["nodes"] if row["id"] in reached and source(row)]
    spare = [row["id"] for row in mine if source(row) and row["id"] not in used]
    on_word = [
        (row["id"], unread(row)) for row in holding if row.get("home") == name and unread(row)
    ]
    lines = [f"## {name} · {top['says']}", ""]
    if under:
        lines += graph.table(
            ["Source", "Kind", "Says", "Checked by"],
            [[f"`{r['id']}`", r["kind"], r["says"], grounding(r)] for r in under],
        )
    else:
        lines += ["No line of it stands on a source yet.", ""]
    if spare:
        lines += ["### Sources of its own that nothing stands on yet", ""]
        lines += [f"- `{j}`" for j in spare] + [""]
    if on_word:
        lines += [
            "### Claims that follow from a source that nothing checks",
            "",
            "They are derived, or would be when approved, only if the source is true. The board "
            "calls them derived all the same.",
            "",
        ]
        lines += graph.table(
            ["Claim", "Sources under it that nothing checks"],
            [[f"`{i}`", ", ".join(f"`{j}`" for j in found)] for i, found in on_word],
        )
    return graph.written(lines)


def pages(proof: dict[str, Any], root: Path) -> dict[str, str]:
    """A section for each requirement."""
    tops = [row for row in proof["nodes"] if row.get("home") == row["id"]]
    return {top["id"]: page(top, proof, root) for top in tops}


def summary(proof: dict[str, Any], root: Path) -> str:
    by_id, used, holding, source, grounding, unread = judged(proof, root)
    sources = [row for row in proof["nodes"] if source(row)]
    in_use = [row for row in sources if row["id"] in used]
    lines = [
        "## What checks the sources",
        "",
        f"Sources in use that something outside the graph checks: "
        f"{sum(grounding(row) != NOTHING for row in in_use)} of {len(in_use)}.",
        "",
        f"Sources that nothing stands on yet: {len(sources) - len(in_use)}.",
        "",
        f"Claims that are derived, or would be when approved: {len(holding)}. Those that follow "
        f"only if a source that nothing checks is true: {sum(bool(unread(r)) for r in holding)}.",
    ]
    return graph.written(lines)


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    args = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    args.add_argument("--base", help="Compare with this commit instead of printing the report.")
    args.add_argument("--at-design", action="store_true", help="Prove from the design's targets.")
    chosen = args.parse_args(argv)
    if chosen.at_design:
        text, wrong = at_design(root)
        print(text, *(f"ERROR: {line}" for line in wrong), sep="\n")
        return 1 if wrong else 0
    if base := chosen.base:
        lost = lost_values(root, base)
        for name in lost:
            print(f"ERROR: no test reads the design value {name} any more; a test did at {base}")
        return 1 if lost else 0
    proof = graph.judge(root)
    print("\n".join([summary(proof, root), *pages(proof, root).values()]), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
