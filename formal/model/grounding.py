"""Count which sources of the proof graph something outside the graph checks.

    python3 formal/model/grounding.py --write    # write docs/wiki/Grounding.md
    python3 formal/model/grounding.py --check    # fail when that file is stale

A source is a node that nothing derives: a design value, an assumption, a rule. This is the one
place where the formal side reads code: it finds the tests that compare the code with a design
value, and the readings of the world. It decides no verdict; those are on `docs/wiki/Proof.md`,
which only the engine writes. Agents may change this file without the owner.
"""

from __future__ import annotations

import argparse
import ast
import json
from datetime import date, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
PAGE = "docs/wiki/Grounding.md"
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


def render(proof: dict[str, Any], root: Path) -> str:
    kinds, rows = proof["kinds"], proof["nodes"]
    checked = {**followed_values(root), **read_assumptions(root)}
    used = {j for row in rows for j in (row.get("if_approved") or row).get("uses", [])}
    sources = [row for row in rows if not kinds[row["kind"]]["from"]]
    in_use = [row for row in sources if row["id"] in used]

    def grounding(row: dict[str, Any]) -> str:
        if row["id"] in checked:
            return checked[row["id"]]
        owner_said = row["kind"] == "rule" and row["state"] != "proposed"
        return "the owner's approval" if owner_said else NOTHING

    by_id = {row["id"]: row for row in rows}

    def verdict(row: dict[str, Any]) -> dict[str, Any]:
        """What stands today if the line is derived; otherwise what approving the proposals
        would give."""
        return row if row["state"] == "derived" else row.get("if_approved") or row

    def unread(row: dict[str, Any]) -> list[str]:
        """The sources under a line that nothing checks, through every line it stands on.
        A rule is not one: the owner's approval is what grounds it."""
        found: set[str] = set()
        for j in verdict(row).get("uses") or []:
            if kinds[by_id[j]["kind"]]["from"]:
                found |= set(unread(by_id[j]))
            elif by_id[j]["kind"] != "rule" and grounding(by_id[j]) == NOTHING:
                found.add(j)
        return sorted(found)

    intro = (
        "Written by `python3 formal/model/grounding.py --write`. Do not edit. This page reads "
        "code: it shows that a test or a reading names a source, not that the check is a good "
        "one. The verdicts are on the [proof board](Proof.md)."
    )
    count = sum(grounding(row) != NOTHING for row in in_use)
    holding = [
        row
        for row in rows
        if row["kind"] == "claim" and verdict(row)["state"] == "derived"
    ]
    on_word = [(row["id"], unread(row)) for row in holding if unread(row)]
    lines = [
        "# What checks the sources",
        "",
        intro,
        "",
        f"Sources in use that something outside the graph checks: {count} of {len(in_use)}.",
        "",
        "| Source | Kind | Says | Checked by |",
        "|---|---|---|---|",
        *(
            f"| `{row['id']}` | {row['kind']} | {row['says']} | {grounding(row)} |"
            for row in in_use
        ),
        "",
        f"Sources that nothing stands on yet: {len(sources) - len(in_use)}.",
        "",
        "## Claims that follow from a source that nothing checks",
        "",
        f"Claims that are derived, or would be when approved: {len(holding)}. Those that follow "
        f"only if a source that nothing checks is true: {len(on_word)}. The board calls them "
        "derived all the same.",
        "",
        "| Claim | Sources under it that nothing checks |",
        "|---|---|",
        *(f"| `{i}` | {', '.join(f'`{j}`' for j in found)} |" for i, found in on_word),
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    args = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    args.add_argument("--write", action="store_true")
    args.add_argument("--check", action="store_true")
    options = args.parse_args(argv)
    proof = json.loads((root / "formal/model/proof.json").read_text(encoding="utf-8"))
    page, target = render(proof, root), root / PAGE
    if options.write:
        target.write_text(page, encoding="utf-8")
    elif options.check:
        if not target.is_file() or target.read_text(encoding="utf-8") != page:
            print(f"ERROR: {PAGE} is stale: run python3 formal/model/grounding.py --write")
            return 1
    else:
        print(page)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
