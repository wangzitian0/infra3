"""A module design, checked against the requirements without anyone reading it.

`formal/model/design.yaml` states the values each module decides. From the axioms and those values
alone, every formula of the covered milestone steps has to follow: so a design is judged before its
code exists. Where code exists, each value must also equal what the code shows.
`formal/intent/acceptance.yaml` lists the requirement sentences that each step has to show.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any, Literal

import yaml
import z3
from pydantic import BaseModel, ConfigDict, Field

from formal.engine.ledger import Obligation, State, worst
from formal.engine.paths import ACCEPTANCE_PATH, DESIGN_PATH
from formal.engine.requirements import given

Values = dict[str, bool | int]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Design(_Strict):
    schema_version: Literal[1]
    covers: list[str] = Field(min_length=1)  # the milestone steps this design has to deliver
    units: dict[str, Values]  # module unit -> the values it decides
    # Formulas about a measure of the code, which no design can settle beforehand, and why.
    measured: dict[str, str] = Field(default_factory=dict)


class Step(_Strict):
    step: str
    approved_on: date | None = Field(default=None, strict=False)
    shows: list[str] = Field(min_length=1)  # requirement sentences, as R-000/<digest>


class Acceptance(_Strict):
    schema_version: Literal[1]
    steps: list[Step] = Field(default_factory=list)


@dataclass(frozen=True)
class Verdict:
    """How far the design alone carries one formula."""

    ref: str
    gate: str
    state: State
    uses: tuple[str, ...] = ()
    detail: str = ""


@dataclass
class DesignReport:
    errors: list[str] = field(default_factory=list)  # the design does not meet the requirements
    code_gaps: list[str] = field(default_factory=list)  # the code does not match the design
    verdicts: list[Verdict] = field(default_factory=list)
    obligations: list[Obligation] = field(default_factory=list)
    covers: list[str] = field(default_factory=list)
    measured: dict[str, str] = field(default_factory=dict)


def _load[T: BaseModel](model: type[T], path: Path) -> T:
    return model.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))


def load_design(path: Path = DESIGN_PATH) -> Design:
    return _load(Design, path)


def load_acceptance(path: Path = ACCEPTANCE_PATH) -> Acceptance:
    return _load(Acceptance, path)


def decisions(design: Design) -> dict[str, tuple[str, bool | int]]:
    """{value name: (the unit that decides it, the value)}."""
    return {name: (uid, v) for uid, values in design.units.items() for name, v in values.items()}


def check_shape(
    design: Design,
    w: Any,
    modules_doc: dict[str, Any],
    steps: Iterable[str],
    formulas: Mapping[str, tuple[str, z3.BoolRef]],
) -> list[str]:
    errors: list[str] = []
    units = {str(u["id"]) for u in modules_doc.get("units") or ()}
    owner_of: dict[str, str] = {}
    for uid, values in design.units.items():
        if uid not in units:
            errors.append(f"{uid} is not a module unit")
        for name, value in values.items():
            if name in owner_of:
                errors.append(f"{name} is decided by {owner_of[name]} and by {uid}")
            owner_of[name] = uid
            try:
                given(w, name, value)
            except ValueError as exc:
                errors.append(f"{uid}: {exc}")
    errors.extend(f"{g} is not a milestone step" for g in design.covers if g not in set(steps))
    errors.extend(
        f"measured {ref} is not a formula of a covered step"
        for ref in design.measured
        if formulas.get(ref, ("",))[0] not in design.covers
    )
    return errors


def _solve(
    premises: list[z3.BoolRef], values: Mapping[str, z3.BoolRef], *extra: z3.BoolRef
) -> tuple[z3.CheckSatResult, z3.Solver]:
    solver = z3.Solver()
    solver.set("random_seed", 0)
    solver.set("core.minimize", True)
    solver.add(*premises, *extra)
    for name, expr in values.items():
        solver.assert_and_track(expr, f"value:{name}")
    return solver.check(), solver


def _core(solver: z3.Solver) -> tuple[str, ...]:
    return tuple(sorted(str(c).removeprefix("value:") for c in solver.unsat_core()))


def _symbols(expr: z3.ExprRef) -> dict[str, z3.ExprRef]:
    if z3.is_const(expr) and expr.decl().kind() == z3.Z3_OP_UNINTERPRETED:
        return {str(expr): expr}
    found: dict[str, z3.ExprRef] = {}
    for child in expr.children():
        found.update(_symbols(child))
    return found


def _ways_out(
    w: Any,
    premises: list[z3.BoolRef],
    values: Mapping[str, z3.BoolRef],
    stated: Mapping[str, tuple[str, bool | int]],
    required: list[z3.BoolRef],
    core: tuple[str, ...],
) -> list[str]:
    """For each value in the conflict, the nearest other value of it alone under which every
    covered formula can hold."""
    out: list[str] = []
    for name in core:
        if name not in stated:
            continue
        symbol, value = getattr(w, name), stated[name][1]
        optimum = z3.Optimize()
        optimum.add(*premises, *required, *[e for n, e in values.items() if n != name])
        if z3.is_int(symbol):
            optimum.minimize(z3.If(symbol >= value, symbol - value, value - symbol))
        if optimum.check() == z3.sat:
            other = optimum.model().eval(symbol, model_completion=True)
            out.append(f"{name}={str(other).lower() if z3.is_bool(other) else other}")
    return out


def judge_formulas(
    w: Any,
    axioms: list[z3.BoolRef],
    design: Design,
    formulas: Mapping[str, tuple[str, z3.BoolRef]],
    assumed: Values,
    wording: Mapping[str, str],
) -> tuple[list[str], list[Verdict]]:
    """Ask, for every covered formula, whether it follows from the axioms and the design alone.
    `wording` is the requirement sentence behind a formula, for the message."""
    stated = decisions(design)
    values = {name: given(w, name, value) for name, (_uid, value) in stated.items()}
    for name, value in assumed.items():
        if name not in values and hasattr(w, name):
            values[name] = given(w, name, value)

    def show(names: Iterable[str]) -> str:
        return ", ".join(
            f"{n}={str(stated[n][1]).lower()} ({stated[n][0]})"
            if n in stated
            else f"{n}={str(assumed[n]).lower()} (assumed)"
            for n in names
        )

    answer, solver = _solve(axioms, values)
    if answer != z3.sat:
        # A contradiction entails everything, so no formula may be read from it.
        return [f"the design contradicts itself: {show(_core(solver))}"], []

    errors: list[str] = []
    verdicts: list[Verdict] = []
    covered = {
        ref: (gate, formula)
        for ref, (gate, formula) in formulas.items()
        if gate in design.covers and ref not in design.measured
    }
    required = [formula for _gate, formula in covered.values()]
    for ref, (gate, formula) in covered.items():
        against, solver = _solve(axioms, values, z3.Not(formula))
        if against == z3.unsat:
            verdicts.append(Verdict(ref, gate, "proved", _core(solver)))
            continue
        model = solver.model() if against == z3.sat else None
        with_it, joint = _solve(axioms, values, formula)
        if with_it == z3.unsat:
            core = _core(joint)
            ways = _ways_out(w, axioms, values, stated, required, core)
            detail = f"cannot hold with {show(core)}"
            if ways:
                detail += f"; every covered formula holds with {' or '.join(ways)}"
            else:
                detail += "; no single value fixes it"
            verdicts.append(Verdict(ref, gate, "violated", core, detail))
        elif against == z3.sat and model is not None:
            allows = ", ".join(
                f"{name.removeprefix('ir_')}={model.eval(symbol, model_completion=True)}"
                for name, symbol in sorted(_symbols(formula).items())
            )
            detail = f"the design does not promise it: it also allows {allows.lower()}"
            verdicts.append(Verdict(ref, gate, "not_built", (), detail))
        else:
            detail = f"cannot tell: the solver gave no answer ({solver.reason_unknown()})"
            verdicts.append(Verdict(ref, gate, "cannot_tell", (), detail))
        said = f' ("{wording[ref][:110]}...")' if ref in wording else ""
        errors.append(f"{gate} {ref}{said}: {verdicts[-1].detail}")
    return errors, verdicts


def compare_with_code(
    design: Design, code: Values, assumed: Values
) -> tuple[list[str], dict[str, tuple[State, str]]]:
    """Say for each decided value whether the code shows it."""
    gaps: list[str] = []
    states: dict[str, tuple[State, str]] = {}
    for name, (uid, value) in decisions(design).items():
        if name not in code:
            states[name] = ("not_built", f"no code shows {name} yet")
        elif code[name] != value:
            text = (
                f"the code reads {name}={str(code[name]).lower()}, "
                f"the design says {str(value).lower()} ({uid})"
            )
            states[name] = ("violated", text)
            gaps.append(text)
        else:
            states[name] = ("assumed" if name in assumed else "proved", "")
    return gaps, states


def check_ownership(
    design: Design, verdicts: Iterable[Verdict], enforced_by: Mapping[str, list[str]]
) -> list[str]:
    """A law names the modules that enforce it, so one of them has to decide something it uses."""
    stated = decisions(design)
    errors: list[str] = []
    for verdict in verdicts:
        units = sorted({stated[n][0] for n in verdict.uses if n in stated})
        law = verdict.ref.split("/")[0]
        named = enforced_by.get(law) or []
        if units and not {u.split(".")[0] for u in units} & set(named):
            errors.append(
                f"{verdict.ref} rests on values that only {', '.join(units)} decides, "
                f"and {law} is enforced by {', '.join(named)}"
            )
    return errors


def check_acceptance(
    acceptance: Acceptance,
    covers: Iterable[str],
    sentences: Mapping[str, list[str]],
    gate_of: Mapping[str, str],
    ancestors: Mapping[str, set[str]],
    states: Mapping[str, State],
) -> tuple[list[str], list[Obligation]]:
    """`sentences` maps each linked sentence to its formulas. A step's list holds every sentence
    that it delivers a formula of, and nothing that a later step delivers. A step none of whose
    formulas any sentence states has no list."""
    errors: list[str] = []
    obligations: list[Obligation] = []
    entries = {entry.step: entry for entry in acceptance.steps}
    if len(entries) != len(acceptance.steps):
        errors.append("a step is listed twice")
    covers = list(covers)
    # A sentence whose formulas are split across steps is shown where the last one arrives.
    wanted: dict[str, set[str]] = {s: set() for s in {*covers, *entries}}
    for sentence, refs in sentences.items():
        gates = {gate_of.get(ref, "") for ref in refs}
        if not gates <= set(covers):
            continue
        shown_at = [s for s in covers if gates <= ancestors.get(s, set()) | {s}]
        if not shown_at:
            errors.append(f"no step can show {sentence}: its formulas arrive on separate branches")
        for s in shown_at:
            wanted[s] |= {ref for ref in refs if gate_of[ref] == s}
    errors.extend(
        f"{s} has no acceptance entry" for s in covers if s not in entries and wanted[s]
    )
    errors.extend(f"{s} is not covered by the design" for s in entries if s not in covers)
    for step, entry in entries.items():
        before = ancestors.get(step, set()) | {step}
        found: list[State] = [] if entry.approved_on else ["assumed"]
        # Formulas, not sentences: a sentence keeps its id when it gains a formula.
        parts = tuple(
            f"{kind}:{ref}"
            for sentence in entry.shows
            for ref in sentences.get(sentence, ())
            for kind in ("clause", "design")
            if kind == "clause" or f"design:{ref}" in states
        )
        for sentence in entry.shows:
            refs = sentences.get(sentence)
            if not refs:
                errors.append(f"{step} shows {sentence}, which no formula stands for")
                found.append("not_built")
                continue
            found.append(states.get(f"sentence:{sentence}", "cannot_tell"))
            for ref in refs:
                gate = gate_of.get(ref, "")
                if gate not in before:
                    errors.append(
                        f"{step} shows {sentence}, whose formula {ref} is delivered at {gate}, "
                        f"and {gate} does not come before {step}"
                    )
                    found.append("not_built")
                elif f"design:{ref}" in states:
                    found.append(states[f"design:{ref}"])
        shown = {ref for sentence in entry.shows for ref in sentences.get(sentence, ())}
        errors.extend(
            f"{step} delivers {ref} and shows no sentence of it"
            for ref in sorted(wanted[step] - shown)
        )
        obligations.append(
            Obligation(
                f"step:{step}",
                "step",
                worst(found or ["assumed"]),
                gate=step,
                detail="" if entry.approved_on else "the owner has not approved this list",
                parts=parts,
            )
        )
    return errors, obligations


def check_proposal(proposal: Design, committed: Design) -> list[str]:
    """A proposed design may not look better by asking less of itself than the committed one."""
    errors = [
        f"the proposal no longer covers {step}"
        for step in committed.covers
        if step not in proposal.covers
    ]
    errors.extend(
        f"the proposal leaves {ref} to be measured from code, which the committed design decides"
        for ref in sorted(set(proposal.measured) - set(committed.measured))
    )
    return errors


def judge_design(
    *,
    design_path: Path,
    w: Any,
    axioms: list[z3.BoolRef],
    formulas: Mapping[str, tuple[str, z3.BoolRef]],
    code: Values,
    bound: Values,
    assumed: set[str],
    modules_doc: dict[str, Any],
    steps: Iterable[str],
    wording: Mapping[str, str],
    enforced_by: Mapping[str, list[str]],
) -> tuple[DesignReport, Design | None]:
    """Run the design's own checks: its shape, what follows from it, and what the code shows."""
    report = DesignReport()
    try:
        design = load_design(design_path)
    except (OSError, ValueError) as exc:
        report.errors.append(f"{design_path.name}: {exc}")
        return report, None
    report.covers, report.measured = design.covers, design.measured
    report.errors.extend(check_shape(design, w, modules_doc, steps, formulas))
    if report.errors:
        return report, design
    errors, report.verdicts = judge_formulas(w, axioms, design, formulas, bound, wording)
    report.errors.extend(errors)
    report.errors.extend(check_ownership(design, report.verdicts, enforced_by))
    report.code_gaps, shown = compare_with_code(design, code, assumed)
    for verdict in report.verdicts:
        found = [verdict.state]
        notes = [verdict.detail] if verdict.detail else []
        for name in verdict.uses:
            state, note = shown.get(name, ("assumed", ""))  # not decided: an assumed fact
            found.append(state)
            notes.extend([note] if note else [])
        report.obligations.append(
            Obligation(
                f"design:{verdict.ref}",
                "design",
                worst(found),
                verdict.ref.split("/")[0],
                verdict.gate,
                tuple(n for n in verdict.uses if n in assumed),
                "; ".join(notes),
            )
        )
    return report, design
