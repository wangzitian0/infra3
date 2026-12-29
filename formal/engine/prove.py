"""Automated Z3 proof engine with deterministic drop-law counterexample certificates."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import z3

from formal.engine.laws import validate_laws
from formal.engine.paths import load_facts
from formal.engine.priors import load_priors
from formal.engine.registry import (
    PREDICATES,
    THEOREMS,
    PredicateFn,
    build_axioms,
    collect_symbol_names,
    ensure_formal_registered,
)
from formal.model.world import GRAPH_EDGE_FIELDS, World, build_world, eval_true_graph_edges


@dataclass
class ProofResult:
    consistent: bool
    unsat_core: list[str] = field(default_factory=list)
    proposal_checks: dict[str, dict[str, Any]] = field(default_factory=dict)
    redundancy: dict[str, dict[str, Any]] = field(default_factory=dict)
    theorem_proofs: dict[str, dict[str, Any]] = field(default_factory=dict)
    advisory_notices: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _model_witness(model: z3.ModelRef, keys: list[tuple[str, z3.ExprRef]]) -> dict[str, str]:
    return {name: str(model.evaluate(expr, model_completion=True)) for name, expr in keys}


def _extract_witness_for_exprs(
    w: World, model: z3.ModelRef, exprs: list[z3.ExprRef]
) -> dict[str, str]:
    raw_names = collect_symbol_names(exprs)
    syms = sorted(n.removeprefix(w.prefix) for n in raw_names)
    keys = [
        (name, getattr(w, name))
        for name in syms
        if hasattr(w, name) and isinstance(getattr(w, name), (z3.BoolRef, z3.ArithRef))
    ]
    out = _model_witness(model, keys)
    if any(getattr(w, rel).name() in raw_names for rel in GRAPH_EDGE_FIELDS):
        out.update(eval_true_graph_edges(w, model))
    return out


def prove_non_vacuous(
    premise: list[tuple[str, z3.BoolRef]],
    neg_survival: tuple[str, z3.BoolRef],
    *,
    required_laws: set[str] | None = None,
    advisory: bool = False,
    world: World | None = None,
) -> dict[str, Any]:
    """Prove Premise SAT, Premise & ~Survival UNSAT, and capture drop-law counterexamples."""
    eff_ctx = world.node_sort.ctx if world is not None else neg_survival[1].ctx
    sp = z3.Solver(ctx=eff_ctx)
    sp.set("random_seed", 0)
    for label, expr in premise:
        sp.assert_and_track(expr, label)
    if sp.check() != z3.sat:
        return {
            "proven": False,
            "vacuous": True,
            "dead_weight_laws": [],
            "advisory": advisory,
            "solver_result": "vacuous_premise_unsat",
            "unsat_core": sorted(str(c) for c in sp.unsat_core()),
            "counterexample": {},
            "drop_witnesses": {},
        }

    s = z3.Solver(ctx=eff_ctx)
    s.set("random_seed", 0)
    for label, expr in premise:
        s.assert_and_track(expr, label)
    s.assert_and_track(neg_survival[1], neg_survival[0])
    chk = s.check()
    if chk != z3.unsat:
        return {
            "proven": False,
            "vacuous": False,
            "dead_weight_laws": [],
            "advisory": advisory,
            "solver_result": str(chk),
            "unsat_core": [],
            "counterexample": {str(d): str(s.model()[d]) for d in s.model().decls()},
            "drop_witnesses": {},
        }

    core = sorted(str(c) for c in s.unsat_core())
    dead_weight: list[str] = []
    drop_witnesses: dict[str, dict[str, str]] = {}
    premise_map = dict(premise)
    for lid in sorted(required_laws or ()):
        s_drop = z3.Solver(ctx=eff_ctx)
        s_drop.set("random_seed", 0)
        for label, expr in premise:
            if label == lid:
                continue
            s_drop.add(expr)
        s_drop.add(neg_survival[1])
        if s_drop.check() != z3.sat:
            dead_weight.append(lid)
        elif world is not None:
            relevant = [neg_survival[1]]
            if lid in premise_map:
                relevant.append(premise_map[lid])
            drop_witnesses[lid] = _extract_witness_for_exprs(world, s_drop.model(), relevant)

    return {
        "proven": not dead_weight,
        "vacuous": False,
        "dead_weight_laws": dead_weight,
        "advisory": advisory,
        "solver_result": "dead_weight_law" if dead_weight else "unsat",
        "unsat_core": core,
        "counterexample": {},
        "drop_witnesses": drop_witnesses,
    }


def law_assertions(
    w: World,
    confirmed: list[dict[str, Any]],
    ids: set[str] | None = None,
) -> list[tuple[str, z3.BoolRef]]:
    return [
        (law["id"], PREDICATES[law["predicate"]](w))
        for law in confirmed
        if ids is None or law["id"] in ids
    ]


def prove_theorems(
    laws: list[dict[str, Any]],
    facts: dict[str, Any] | None = None,
    priors: dict[str, Any] | None = None,
    *,
    ctx: z3.Context | None = None,
) -> dict[str, dict[str, Any]]:
    """Run all registered universal causal fault-survival theorems."""
    ensure_formal_registered()
    ref_facts = facts if facts is not None else load_facts()
    ref_priors = priors if priors is not None else load_priors()
    eff_ctx = ctx if ctx is not None else z3.Context()
    out: dict[str, dict[str, Any]] = {}
    for builder in THEOREMS:
        out.update(builder(laws, ref_facts, ref_priors, eff_ctx))
    return out


def prove_laws(
    laws: list[dict[str, Any]],
    proposal_predicates: dict[str, PredicateFn] | None = None,
    facts: dict[str, Any] | None = None,
    priors: dict[str, Any] | None = None,
    *,
    ctx: z3.Context | None = None,
) -> ProofResult:
    """Prove consistency, per-law non-redundancy, and causal survival theorems."""
    ensure_formal_registered()
    ref_facts = facts if facts is not None else load_facts()
    ref_priors = priors if priors is not None else load_priors()
    all_preds = dict(PREDICATES)
    if proposal_predicates:
        all_preds.update(proposal_predicates)

    graph_errors = validate_laws(
        laws,
        extra_predicates=proposal_predicates,
        facts=ref_facts,
        priors=ref_priors,
    )
    if graph_errors:
        return ProofResult(consistent=False, errors=graph_errors)

    eff_ctx = ctx if ctx is not None else z3.Context()
    w = build_world(facts=ref_facts, ctx=eff_ctx)
    axioms = build_axioms(w, facts=ref_facts, priors=ref_priors, laws=laws)
    confirmed = [law for law in laws if law["status"] == "Confirmed"]
    proposals = [law for law in laws if law["status"] == "Proposal"]
    dep_pending = [law for law in laws if law["status"] == "Deprecated-Pending"]

    solver = z3.Solver(ctx=eff_ctx)
    solver.set("random_seed", 0)
    for idx, ax in enumerate(axioms):
        solver.assert_and_track(ax, f"axiom_{idx}")
    for law in confirmed:
        solver.assert_and_track(all_preds[law["predicate"]](w), law["id"])

    if solver.check() != z3.sat:
        core = sorted(str(c) for c in solver.unsat_core())
        return ProofResult(
            consistent=False,
            unsat_core=core,
            errors=[f"Confirmed laws are contradictory (unsat_core={core})"],
        )

    result = ProofResult(consistent=True)
    for law in confirmed:
        lid = law["id"]
        pred_expr = all_preds[law["predicate"]](w)
        sub = z3.Solver(ctx=eff_ctx)
        sub.set("random_seed", 0)
        for ax in axioms:
            sub.add(ax)
        for other in confirmed:
            if other["id"] != lid:
                sub.add(all_preds[other["predicate"]](w))
        sub.add(z3.Not(pred_expr))
        if sub.check() == z3.sat:
            result.redundancy[lid] = {
                "non_redundant": True,
                "omission_witness": _extract_witness_for_exprs(w, sub.model(), [pred_expr]),
            }
        else:
            result.redundancy[lid] = {"non_redundant": False, "omission_witness": {}}
            result.errors.append(f"{lid}: redundant law already implied by other Confirmed laws")

    result.theorem_proofs = prove_theorems(
        laws, facts=ref_facts, priors=ref_priors, ctx=eff_ctx
    )
    for tid, info in result.theorem_proofs.items():
        if not info["proven"]:
            detail = (
                f"dead_weight_laws={info['dead_weight_laws']}"
                if info.get("dead_weight_laws")
                else f"vacuous={info['vacuous']} counterexample={info['counterexample']}"
            )
            if info["advisory"]:
                result.advisory_notices.append(f"Advisory theorem {tid} failed: {detail}")
            else:
                result.errors.append(f"Theorem {tid} NOT proven ({detail})")

    for law in dep_pending:
        result.advisory_notices.append(
            f"Deprecated-Pending law {law['id']} awaits retirement verification "
            + f"(superseded_by={law.get('superseded_by')})"
        )

    for prop in proposals:
        pid = prop["id"]
        pred_name = prop.get("predicate")
        if pred_name is None:
            result.proposal_checks[pid] = {
                "mode": "text_only",
                "consistent": None,
                "non_redundant": None,
                "advisory_conflicts": [],
            }
            result.advisory_notices.append(f"Proposal {pid}: text-only draft (no Z3 predicate yet)")
            continue

        ps = z3.Solver(ctx=eff_ctx)
        ps.set("random_seed", 0)
        for idx, ax in enumerate(axioms):
            ps.assert_and_track(ax, f"axiom_{idx}")
        for law in confirmed:
            ps.assert_and_track(all_preds[law["predicate"]](w), law["id"])
        ps.assert_and_track(all_preds[pred_name](w), pid)
        if ps.check() != z3.sat:
            core = sorted(str(c) for c in ps.unsat_core())
            result.proposal_checks[pid] = {
                "mode": "advisory",
                "consistent": False,
                "non_redundant": None,
                "advisory_conflicts": core,
            }
            result.advisory_notices.append(
                f"Proposal {pid} conflicts with Confirmed laws {core} "
                + "(advisory only; deprecate conflicting laws before ratifying)"
            )
            continue

        red = z3.Solver(ctx=eff_ctx)
        red.set("random_seed", 0)
        for ax in axioms:
            red.add(ax)
        for law in confirmed:
            red.add(all_preds[law["predicate"]](w))
        red.add(z3.Not(all_preds[pred_name](w)))
        non_redundant = red.check() == z3.sat
        result.proposal_checks[pid] = {
            "mode": "advisory",
            "consistent": True,
            "non_redundant": non_redundant,
            "advisory_conflicts": [],
        }
        if not non_redundant:
            result.advisory_notices.append(
                f"Proposal {pid} is already implied by Confirmed laws (advisory redundancy notice)"
            )

    return result
