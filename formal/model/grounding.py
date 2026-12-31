"""Say for each requirement which sources under it something outside the graph checks.

    python3 formal/model/grounding.py --write      # write docs/wiki/Grounding.md and its pages
    python3 formal/model/grounding.py --check      # fail when one of them is stale
    python3 formal/model/grounding.py --summary    # print the totals, which no committed page holds

A source is a node that nothing derives: a design value, an assumption, a rule. This is the one
place where the formal side reads code: it finds the tests that compare the code with a design
value, and the readings of the world. It decides no verdict; those are on `docs/wiki/Proof.md`,
which only the engine writes. Agents may change this file without the owner.
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from datetime import date, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))  # run as a file, this is how the engine is found

from formal.engine import graph  # noqa: E402

PAGE = "docs/wiki/Grounding.md"
PAGES = "docs/wiki/grounding"
NOTHING = "**nothing yet**"


def followed_values(root: Path) -> dict[str, str]:
    """Each design value that a test reads with `design_value("name")`, and that test file."""
    found: dict[str, str] = {}
    for path in sorted((root / "tests").glob("test_*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            match node:
                case ast.Call(func=ast.Name(id="design_value"), args=[ast.Constant(value=str(w))]):
                    found.setdefault(w, f"tests/{path.name}")
    return found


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
    lines = [
        f"# {name} · {top['says']}",
        "",
        "Written by `python3 formal/model/grounding.py --write`. Do not edit. "
        f"[Grounding](../Grounding.md) · [Proof](../proof/{name}.md)",
        "",
    ]
    if under:
        lines += graph.table(
            ["Source", "Kind", "Says", "Checked by"],
            [[f"`{r['id']}`", r["kind"], r["says"], grounding(r)] for r in under],
        )
    else:
        lines += ["No line of it stands on a source yet.", ""]
    if spare:
        lines += ["## Sources of its own that nothing stands on yet", ""]
        lines += [f"- `{j}`" for j in spare] + [""]
    if on_word:
        lines += [
            "## Claims that follow from a source that nothing checks",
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
    """An index and a page for each requirement; no page holds a total."""
    tops = [row for row in proof["nodes"] if row.get("home") == row["id"]]
    lines = [
        "# What checks the sources",
        "",
        "Written by `python3 formal/model/grounding.py --write`. Do not edit. These pages read "
        "code: they show that a test or a reading names a source, not that the check is a good "
        "one. The verdicts are on the [proof board](Proof.md). The totals are in the summary of "
        "the [latest run on main](../../../../actions/workflows/ci.yml?query=branch%3Amain).",
        "",
    ]
    for top in tops:
        lines += [f"- [{top['id']}](grounding/{top['id']}.md) {top['says']}", ""]
    out = {PAGE: graph.written(lines)}
    return out | {f"{PAGES}/{t['id']}.md": page(t, proof, root) for t in tops}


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
    args.add_argument("--write", action="store_true")
    args.add_argument("--check", action="store_true")
    args.add_argument("--summary", action="store_true")
    options = args.parse_args(argv)
    proof = graph.judge(root)
    if options.summary:
        print(summary(proof, root), end="")
        return 0
    made = pages(proof, root)
    extra = sorted(
        name
        for path in (root / PAGES).glob("*.md")
        if (name := path.relative_to(root).as_posix()) not in made
    )
    if options.write:
        for name, content in made.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(content, encoding="utf-8")
        for name in extra:
            (root / name).unlink()
        return 0
    if options.check:
        stale = [
            name
            for name, content in made.items()
            if not (root / name).is_file() or (root / name).read_text(encoding="utf-8") != content
        ]
        for name in [*stale, *extra]:
            print(f"ERROR: {name} is stale: run python3 formal/model/grounding.py --write")
        return 1 if stale or extra else 0
    print("".join(made.values()), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
