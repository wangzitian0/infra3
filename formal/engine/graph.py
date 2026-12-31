"""Derive each node of the proof graph from the nodes its kind may stand on.

    python -I formal/engine/graph.py              # print the tallies
    python -I formal/engine/graph.py --write      # write the board and its pages
    python -I formal/engine/graph.py --check      # fail on a conflict, a new gap, a stale page
    python -I formal/engine/graph.py --summary    # print the totals, which no committed page holds

The board (`docs/wiki/Proof.md` and `docs/wiki/proof/`) is what the owner reads, so only this file
writes it.

The kinds of node, and what each kind may stand on, are data: `formal/intent/kinds.yaml`. So are
the nodes. Only `load` knows the files of this repository. This file imports nothing from the
repository, and `-I` keeps the repository off the import path, so code that needs no approval
cannot change a verdict.
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import keyword
import math
import operator
from dataclasses import dataclass, field
from fractions import Fraction
from pathlib import Path
from typing import Any

import yaml
from yamllint import config, linter

# z3 looks for its native library in the current directory first, so it loads from this locked
# directory and never from wherever the checker was started.
with contextlib.chdir(Path(__file__).resolve().parent):
    import z3

ROOT = Path(__file__).resolve().parents[2]
# One file in each folder for each requirement, so that two changes write two files.
APPROVED = "formal/intent/blueprint"
PROPOSED = "formal/model/proposed"
VALUES = "formal/model/values"
BOARD = "docs/wiki/Proof.md"
PAGES = "docs/wiki/proof"
GOAL = "<goal>"
ARITHMETIC = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
}
COMPARE = {
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.Eq: operator.eq,
}


@dataclass
class Node:
    id: str
    kind: str
    says: str
    formula: str | None = None  # None: a source says its own name; any other node sums its parts
    part_of: str | None = None
    at: str | None = None  # the delivery step it is due at
    since: frozenset[str] | None = None  # the delivery steps at which it exists; None: always
    approved: bool = True  # False: a proposal, which no verdict may stand on
    not_yet: str | None = None  # the approved reason why it does not hold yet
    whole: bool = True  # its parts are all of it; for a requirement, only the owner says so
    whole_proposed: bool = True  # the same, as the proposals have it
    notes: list[str] = field(default_factory=list)  # what is known not to be stated yet
    home: str | None = None  # the requirement whose file states it, and whose page shows it
    expr: Any = None
    names: dict[str, str] = field(default_factory=dict)


Verdict = tuple[str, str, list[str]]  # state, why, the nodes it uses


def formula(text: str, kinds: dict[str, str]) -> z3.BoolRef:
    """One readable statement: comparisons, + - * /, and, or, not, implies(a, b)."""

    def name(word: str, kind: str) -> Any:
        if kinds.setdefault(word, kind) != kind:
            raise ValueError(f"{word} is used both as a number and as yes or no")
        return z3.Real(word) if kind == "number" else z3.Bool(word)

    def number(node: ast.expr) -> Any:
        match node:
            case ast.Constant(value=value) if type(value) in (int, float):
                return z3.RealVal(str(Fraction(str(value))))
            case ast.UnaryOp(op=ast.USub(), operand=inner):
                return -number(inner)
            case ast.Name(id=word):
                return name(word, "number")
            case ast.BinOp(left=a, op=op, right=b) if type(op) in ARITHMETIC:
                return ARITHMETIC[type(op)](number(a), number(b))
        raise ValueError(f"not a number in {text!r}: {ast.unparse(node)}")

    def statement(node: ast.expr) -> Any:
        match node:
            case ast.Name(id=word):
                return name(word, "yes or no")
            case ast.UnaryOp(op=ast.Not(), operand=inner):
                return z3.Not(statement(inner))
            case ast.BoolOp(op=op, values=parts):
                join = z3.And if isinstance(op, ast.And) else z3.Or
                return join(*[statement(p) for p in parts])
            case ast.Call(func=ast.Name(id="implies"), args=[a, b], keywords=[]):
                return z3.Implies(statement(a), statement(b))
            case ast.Compare(left=first, ops=ops, comparators=rest):
                if all(type(o) in COMPARE for o in ops):
                    sides = [number(x) for x in (first, *rest)]
                    pairs = zip(ops, sides[:-1], sides[1:], strict=True)
                    return z3.And(*[COMPARE[type(o)](a, b) for o, a, b in pairs])
        raise ValueError(f"not a statement in {text!r}: {ast.unparse(node)}")

    return statement(ast.parse(text, mode="eval").body)


def read(path: Path) -> Any:
    """Load YAML, refusing a repeated key: the later one would win without a trace."""
    text = path.read_text(encoding="utf-8")
    rules = config.YamlLintConfig("rules: {key-duplicates: enable}")
    for problem in linter.run(text, rules):
        raise ValueError(f"{path.name}:{problem.line}: {problem.desc}")
    return yaml.safe_load(text)


def fighting(premises: dict[str, Any]) -> list[str] | None:
    """A smallest set of labels that cannot all be true, or None when they all can."""
    solver = z3.Solver()
    solver.set("core.minimize", True)
    for label, expr in premises.items():
        solver.assert_and_track(expr, "#" + label)  # "#": never the name of a formula's variable
    answer = solver.check()
    if answer == z3.unknown:
        raise ValueError(f"the solver gave no answer: {solver.reason_unknown()}")
    return sorted(str(x)[1:] for x in solver.unsat_core()) if answer == z3.unsat else None


def example(premises: list[Any], node: Node) -> str:
    """One situation that the premises allow and the node forbids, at its far end."""
    facts = [*premises, z3.Not(node.expr)]
    said: list[str] = []
    for word, kind in node.names.items():
        symbol = z3.Real(word) if kind == "number" else z3.Bool(word)
        model = None
        for pick in ("maximize", "minimize") if kind == "number" else ():
            search = z3.Optimize()
            search.add(*facts)
            handle = getattr(search, pick)(symbol)
            search.check()
            end = str(search.upper(handle) if pick == "maximize" else search.lower(handle))
            if "oo" not in end and "epsilon" not in end:
                model = search.model()
                break
        if model is None:
            plain = z3.Solver()
            plain.add(*facts)
            plain.check()
            model = plain.model()
        value = model.eval(symbol, model_completion=True)
        facts.append(symbol == value)
        said.append(f"{word} = {value}".replace("True", "yes").replace("False", "no"))
    return ", ".join(said)


def order(kinds: dict[str, Any]) -> list[str]:
    """The kinds, each after every kind it may stand on."""
    done: list[str] = []
    while len(done) < len(kinds):
        ready = [k for k in kinds if k not in done and set(kinds[k]["from"]) <= set(done)]
        if not ready:
            raise ValueError("the kinds stand on each other in a circle, or on an unknown kind")
        done += ready
    return done


def derive(kinds: dict[str, Any], nodes: dict[str, Node], proposals: bool) -> dict[str, Verdict]:
    """A verdict for every node that counts; a proposal counts only when `proposals` is set."""
    live = {i: n for i, n in nodes.items() if n.approved or proposals}
    out: dict[str, Verdict] = {}
    for kind in order(kinds):
        below = [j for j, m in live.items() if m.kind in kinds[kind]["from"]]
        for i, node in live.items():
            if node.kind != kind:
                continue
            if not kinds[kind]["from"]:
                out[i] = ("given", "", [])
            elif node.expr is None:
                whole = node.whole_proposed if proposals else node.whole
                out[i] = _sum(whole, [j for j in below if live[j].part_of == i], out)
            else:
                out[i] = _follow(node, {j: live[j] for j in below if live[j].expr is not None}, out)
    return out


def _sum(whole: bool, parts: list[str], out: dict[str, Verdict]) -> Verdict:
    done = [j for j in parts if out[j][0] == "derived"]
    if parts and len(done) == len(parts) and whole:
        return "derived", "", parts
    why = f"{len(done)} of {len(parts)} parts derived" if parts else "no part yet"
    return "open", why + ("" if whole else "; not approved as stated in full"), parts


def _linked(node: Node, premises: dict[str, Any], below: dict[str, Node]) -> dict[str, Any]:
    """The premises that share a name with the node, directly or through one another. The others
    cannot take part in a proof about it, and reading them would let a line added for another
    requirement change the words of this verdict."""
    words, got = set(node.names), set()
    while more := [j for j in premises if j not in got and words & set(below[j].names)]:
        got.update(more)
        words |= {w for j in more for w in below[j].names}
    return {j: expr for j, expr in premises.items() if j in got}


def _follow(node: Node, below: dict[str, Node], out: dict[str, Verdict]) -> Verdict:
    def exists(m: Node) -> bool:
        return m.since is None or node.at is None or node.at in m.since

    usable = {j: m.expr for j, m in below.items() if exists(m)}
    if core := fighting(usable):
        return "conflict", "these cannot all be true: " + ", ".join(core), core
    usable = _linked(node, usable, below)
    against = {GOAL: z3.Not(node.expr)}
    needed = fighting({**usable, **against})
    if needed is None:
        silent = sorted(set(node.names) - {w for j in usable for w in below[j].names})
        if silent:
            why = "nothing it stands on speaks of " + ", ".join(silent)
        else:
            why = "what it stands on allows " + example(list(usable.values()), node)
        later = _linked(node, {j: m.expr for j, m in below.items()}, below)
        if len(later) > len(usable) and fighting({**later, **against}) is not None:
            why += f"; a module delivered after {node.at} would close it"
        return "gap", why, sorted(usable)
    sound = {j: e for j, e in usable.items() if out[j][0] in {"given", "derived"}}
    core = fighting({**sound, **against})
    if core is None:
        uses = [j for j in needed if j != GOAL]
        broken = ", ".join(f"{j} ({out[j][0]})" for j in uses if j not in sound)
        return "blocked", "follows, but stands on " + broken, uses
    return "derived", "", [j for j in core if j != GOAL]


def parts(folder: Path) -> list[tuple[str, Any]]:
    """The files of one folder, each named for the requirement whose part it holds. Anything else
    but a README is an error: a line in it would look stated and count nowhere."""
    found = [p.name for p in folder.glob("*") if not p.name.startswith(".")]
    if stray := sorted(n for n in found if not n.endswith(".yaml") and n != "README.md"):
        raise ValueError(f"{folder.name}/ holds what nothing reads: {', '.join(stray)}")
    return [(path.stem, read(path) or {}) for path in sorted(folder.glob("*.yaml"))]


def load(root: Path) -> tuple[dict[str, Any], dict[str, Node]]:
    """The kinds and every node, from the files of this repository."""
    kinds = read(root / "formal/intent/kinds.yaml")["kinds"]
    gates = {g["id"]: g for g in read(root / "formal/intent/milestones.yaml")["gates"]}
    laws = read(root / "formal/intent/confirmed.yaml")["laws"]
    design = read(root / "formal/model/design.yaml")["units"]
    approved, proposed, newer = (parts(root / name) for name in (APPROVED, PROPOSED, VALUES))
    if not approved:
        raise ValueError(f"{APPROVED} holds no file")
    confirmed = {law["id"] for law in laws if law.get("status") == "Confirmed"}
    for stem, part in (*approved, *proposed, *newer):
        if stem not in confirmed:
            raise ValueError(f"{stem}.yaml is not named for a confirmed requirement")
        said = {*(part.get("complete") or []), *(part.get("unstated") or {})}
        if others := sorted(said - {stem}):
            raise ValueError(f"{stem}.yaml speaks of {', '.join(others)}")
    complete, complete_proposed = (
        {law for _, part in source for law in part.get("complete") or []}
        for source in (approved, proposed)
    )
    nodes: dict[str, Node] = {}

    def add(node: Node) -> None:
        if node.id in nodes:
            raise ValueError(f"{node.id} is stated twice")
        if node.kind not in kinds:
            raise ValueError(f"{node.id} has the unknown kind {node.kind}")
        nodes[node.id] = node

    def before(step: str) -> set[str]:
        seen: set[str] = set()
        todo = [step]
        while todo:
            gate = todo.pop()
            if gate not in seen:
                seen.add(gate)
                todo += gates[gate].get("exec_after") or []
        return seen

    delivered = {
        step: {m for g in before(step) for m in gates[g].get("delivers_modules") or []}
        for step in gates
    }
    for step, gate in gates.items():
        add(Node(step, "milestone", gate["title"], at=step))
    for law in laws:
        if law.get("status") == "Confirmed":
            due = law["ratchet_at"]
            node = Node(law["id"], "requirement", law["title"], part_of=due, at=gates[due]["id"])
            node.whole = law["id"] in complete
            node.whole_proposed = node.whole or law["id"] in complete_proposed
            node.home = node.id
            add(node)
    units = [(None, unit) for unit in design.values()]
    units += [(stem, unit) for stem, part in newer for unit in (part.get("units") or {}).values()]
    for home, unit in units:
        for word, value in unit.items():
            # The pair becomes formula text, so it may be nothing but a plain name and a constant.
            plain = isinstance(word, str) and word.isascii() and word.isidentifier()
            if not plain or keyword.iskeyword(word):
                raise ValueError(f"the design value {word!r} needs a plain name")
            if isinstance(value, bool):
                text = word if value else f"not {word}"
                add(Node(word, "value", f"{word} is {value}", text, home=home))
            elif isinstance(value, int | float) and math.isfinite(value):
                add(Node(word, "value", f"{word} is {value}", f"{word} == {value!r}", home=home))
            else:
                raise ValueError(f"the design value {word} is neither a number nor yes or no")
    sources = [(stem, part, True) for stem, part in approved]
    sources += [(stem, part, False) for stem, part in proposed]
    for stem, source, is_approved in sources:
        for i, item in (source.get("nodes") or {}).items():
            kind = kinds.get(item["kind"]) or {}
            if kind.get("by", "owner") != "owner":
                raise ValueError(f"{i}: a {item['kind']} is chosen in the design, not stated here")
            parent = nodes.get(item.get("of") or "")
            if item.get("of") and parent is None:
                raise ValueError(f"{i} is part of {item['of']}, which does not exist")
            if item.get("of") not in (None, stem):
                raise ValueError(f"{i} is part of {item['of']}, and is stated in {stem}.yaml")
            module = item.get("module")
            since = frozenset(s for s in gates if module in delivered[s]) if module else None
            if module and not since:
                raise ValueError(f"{i}: no step delivers {module}")
            text = item.get("formula") or (i if not kind.get("from") else None)
            add(
                Node(
                    i, item["kind"], item["says"], text, item.get("of"),
                    parent.at if parent else None, since, is_approved, item.get("not_yet"),
                    home=stem,
                )
            )  # fmt: skip
        for i, notes in (source.get("unstated") or {}).items():
            nodes[i].notes += notes
    names: dict[str, str] = {}
    for node in nodes.values():
        if node.formula is not None:
            node.expr = formula(node.formula, node.names)
            for word, sort in node.names.items():
                if names.setdefault(word, sort) != sort:
                    raise ValueError(f"{word} is used both as a number and as yes or no")
    return kinds, nodes


def judge(root: Path) -> dict[str, Any]:
    """Every node with its verdict, and what the proposals would change."""
    kinds, nodes = load(root)
    now, then = derive(kinds, nodes, proposals=False), derive(kinds, nodes, proposals=True)
    used = {j for _, _, uses in now.values() for j in uses}
    stood_on = {k for spec in kinds.values() for k in spec["from"]}
    rows = []
    for i, node in nodes.items():
        verdict = now.get(i, ("proposed", "", []))
        keys = ("state", "why", "uses")
        row = {
            "id": i, "kind": node.kind, "says": node.says, "formula": node.formula,
            "of": node.part_of, "at": node.at, "not_yet": node.not_yet, "notes": node.notes,
            "home": node.home,
            **dict(zip(keys, verdict, strict=True)),
            "unused": i in now and node.kind in stood_on and i not in used,
            "if_approved": dict(zip(keys, then[i], strict=True)) if then[i] != verdict else None,
        }  # fmt: skip
        rows.append(
            {key: value for key, value in row.items() if value not in (None, "", [], False)}
        )
    # What the owner approved has to be able to be true together, whatever stands on it.
    said = {
        i: n.expr for i, n in nodes.items() if n.expr is not None and kinds[n.kind]["by"] == "owner"
    }
    return {
        "kinds": kinds,
        "conflict": fighting({i: e for i, e in said.items() if nodes[i].approved}) or [],
        "conflict_if_approved": fighting(said) or [],
        "nodes": rows,
    }


def tallies(result: dict[str, Any]) -> list[tuple[str, int, int]]:
    """For each kind, from the sinks down: how many of its nodes hold, of how many."""
    out = []
    for kind in reversed(order(result["kinds"])):
        mine = [
            r["state"] for r in result["nodes"] if r["kind"] == kind and r["state"] != "proposed"
        ]
        out.append((kind, sum(state in {"derived", "given"} for state in mine), len(mine)))
    return out


def table(head: list[str], body: list[list[str]]) -> list[str]:
    def text(value: Any) -> str:
        return str(value).replace("|", "\\|").replace("\n", " ")

    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    return [*lines, *("| " + " | ".join(map(text, cells)) + " |" for cells in body), ""]


def verdict(found: dict[str, Any]) -> str:
    if found["state"] == "given":
        return "a premise"
    return " ".join(x for x in (f"**{found['state']}**", found.get("why", "")) if x)


def written(lines: list[str]) -> str:
    return "\n".join(lines).rstrip("\n") + "\n"


def page(top: dict[str, Any], mine: list[dict[str, Any]], homes: dict[str, str]) -> str:
    """The lines of one requirement, each with its verdict."""

    def now(row: dict[str, Any]) -> str:
        known = f" Known: {row['not_yet']}" if "not_yet" in row else ""
        return verdict(row) + known + (" Nothing stands on it yet." if row.get("unused") else "")

    def line(row: dict[str, Any], last: str) -> list[str]:
        return [f"`{row['id']}`", row["kind"], row["says"], f"`{row.get('formula', '')}`", last]

    name = top["id"]
    head = ["Line", "Kind", "Says", "Formula"]
    lines = [
        f"# {name} · {top['says']}",
        "",
        "Written by `python -I formal/engine/graph.py --write`. Do not edit. "
        f"[Board](../Proof.md) · [Grounding](../grounding/{name}.md) · "
        f"[Older model](../requirements/{name}.md)",
        "",
        f"Due at `{top['at']}`. Now: {verdict(top)}",
        "",
    ]
    if later := top.get("if_approved"):
        lines += [f"If the proposals pass: {verdict(later)}", ""]
    if waiting := [row for row in mine if row["state"] == "proposed"]:
        lines += ["## Waiting for the owner", ""]
        lines += table(
            [*head, "If approved"],
            [line(row, verdict(row.get("if_approved") or row)) for row in waiting],
        )
    if approved := [row for row in mine if row["state"] != "proposed"]:
        lines += ["## Approved lines", ""]
        lines += table([*head, "Now"], [line(row, now(row)) for row in approved])
    uses = {j for row in mine for j in (row.get("if_approved") or row).get("uses", [])}
    uses |= {j for row in mine for j in row.get("uses", [])}
    if others := sorted((homes[j], j) for j in uses if homes.get(j, name) != name):
        lines += ["## Lines of other requirements that these stand on", ""]
        lines += [f"- `{j}` of [{other}]({other}.md)" for other, j in others] + [""]
    if top.get("notes"):
        lines += ["## Not stated", "", *(f"- {note}" for note in top["notes"])]
    return written(lines)


def pages(result: dict[str, Any]) -> dict[str, str]:
    """What the owner reads: an index, and a page for each requirement. A page holds what its own
    requirement states, and no page holds a total: so changes to two requirements never write the
    same line."""
    kinds, rows = result["kinds"], result["nodes"]
    stated = [row for row in rows if kinds[row["kind"]]["by"] == "owner" and "formula" in row]
    homes = {row["id"]: row["home"] for row in stated}
    tops = [row for row in rows if row.get("home") == row["id"]]
    mine = {top["id"]: [row for row in stated if row["home"] == top["id"]] for top in tops}
    out = {f"{PAGES}/{t['id']}.md": page(t, mine[t["id"]], homes) for t in tops}
    lines = [
        "# Proof board",
        "",
        "Written by `python -I formal/engine/graph.py --write`. Do not edit. Each requirement has "
        "its own page, with its lines and their verdicts. What the states mean: "
        "`formal/intent/GOAL.md`. What checks the sources: [Grounding](Grounding.md). The totals "
        "are in the summary of the "
        "[latest run on main](../../../../actions/workflows/ci.yml?query=branch%3Amain).",
        "",
    ]
    if result["conflict"]:
        fight = ", ".join(result["conflict"])
        lines += [f"**Approved lines that cannot all be true: {fight}.**", ""]
    elif result["conflict_if_approved"]:
        fight = ", ".join(result["conflict_if_approved"])
        lines += [f"Approving every proposal would make these fight: {fight}.", ""]
    lines += ["## Requirements, by the step they are due at", ""]
    for step in [row for row in rows if any(t["at"] == row["id"] for t in tops)]:
        lines += [f"### `{step['id']}` {step['says']}", ""]
        for top in (t for t in tops if t["at"] == step["id"]):
            name = top["id"]
            waiting = sum(row["state"] == "proposed" for row in mine[name])
            said = [f"[{name}](proof/{name}.md) {top['says']}", verdict(top)]
            if later := top.get("if_approved"):
                said.append(f"if the proposals pass: {verdict(later)}")
            if waiting:
                said.append(f"lines waiting for the owner: {waiting}")
            # The blank line lets git merge changes to neighbouring entries.
            lines += ["- " + " · ".join(said), ""]
    lines += ["## Kinds of node", ""]
    lines += table(
        ["Kind", "Stands on", "Decided by", "Grounded by"],
        [
            [
                kind, ", ".join(spec["from"]) or "nothing: a source", spec["by"],
                spec.get("ground", "the nodes it stands on"),
            ]
            for kind, spec in kinds.items()
        ],
    )  # fmt: skip
    return {BOARD: written(lines), **out}


def summary(result: dict[str, Any]) -> str:
    """The totals, for the summary of a CI run. No committed page holds them: every change would
    write the same line."""
    rows = result["nodes"]
    lines = ["## Proof graph", ""]
    lines += table(["Kind", "Hold", "Of"], [[k, good, of] for k, good, of in tallies(result)])
    waiting = sum(row["state"] == "proposed" for row in rows)
    lines += [f"Lines waiting for the owner: {waiting}.", ""]
    steps = [row for row in rows if row["kind"] == "milestone"]
    lines += table(
        ["Step", "Says", "Now"], [[f"`{s['id']}`", s["says"], verdict(s)] for s in steps]
    )
    return written(lines)


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    args = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    args.add_argument("--write", action="store_true")
    args.add_argument("--check", action="store_true")
    args.add_argument("--summary", action="store_true")
    options = args.parse_args(argv)
    try:
        result = judge(root)
    except (ValueError, KeyError, SyntaxError, TypeError) as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}")
        return 1
    if options.summary:
        print(summary(result), end="")
        return 0
    rows = result["nodes"]
    failures = [
        f"{row['id']}: {row['state']}: {row['why']}"
        for row in rows
        if row["state"] == "conflict" or (row["state"] == "gap" and "not_yet" not in row)
    ]
    if result["conflict"]:
        failures.append("these cannot all be true: " + ", ".join(result["conflict"]))
    # Left in place, the exemption would let a later change break the line without failing.
    failures += [
        f"{row['id']}: holds now: remove its not_yet"
        for row in rows
        if row["state"] == "derived" and "not_yet" in row
    ]
    made = pages(result)
    extra = sorted(
        name
        for path in (root / PAGES).glob("*.md")
        if (name := path.relative_to(root).as_posix()) not in made
    )
    for name, content in made.items():
        target = root / name
        if options.write:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        elif options.check and (not target.is_file() or target.read_text("utf-8") != content):
            failures.append(f"{name} is stale: run with --write")
    if options.write:
        for name in extra:
            (root / name).unlink()
    elif options.check:
        failures += [f"{name} is stale: no requirement has it" for name in extra]
    wrote = options.write  # writing succeeds whatever the verdicts are; `--check` is the gate
    for kind, good, of in tallies(result):
        print(f"{kind}: {good} of {of} hold")
    print(f"proposals waiting for the owner: {sum(row['state'] == 'proposed' for row in rows)}")
    for line in failures:
        print(f"{'FAILS THE CHECK' if wrote else 'ERROR'}: {line}")
    return 1 if failures and not wrote else 0


if __name__ == "__main__":
    raise SystemExit(main())
