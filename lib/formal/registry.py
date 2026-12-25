"""Single registration hub for Stage 2 axioms, unified Z3 law specs, and survival theorems."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

import z3

from lib.formal.priors import load_priors
from lib.formal.world import World
from lib.ssot import load_facts

AxiomFn = Callable[[World, dict[str, Any], dict[str, Any], list[dict[str, Any]]], list[z3.BoolRef]]
PredicateFn = Callable[[World], z3.BoolRef]
SpecClauseFn = Callable[[World], list[tuple[str, str, z3.BoolRef]]]
TheoremFn = Callable[
    [list[dict[str, Any]], dict[str, Any], dict[str, Any], z3.Context | None],
    dict[str, dict[str, Any]],
]


@dataclass(frozen=True)
class SpecEntry:
    """Single source of truth binding one law ID to its gate-tagged Z3 clauses."""

    law_id: str
    predicate_name: str
    clauses_fn: SpecClauseFn


AXIOMS: list[AxiomFn] = []
PREDICATES: dict[str, PredicateFn] = {}
SPECS: dict[str, SpecEntry] = {}
THEOREMS: list[TheoremFn] = []


def register_axioms(fn: AxiomFn) -> AxiomFn:
    AXIOMS.append(fn)
    return fn


def register_spec(law_id: str, predicate_name: str) -> Callable[[SpecClauseFn], SpecClauseFn]:
    """Register one Z3 clause spec used identically by abstract prove and concrete IR verify."""

    def decorator(fn: SpecClauseFn) -> SpecClauseFn:
        if law_id in SPECS:
            raise ValueError(f"duplicate Z3 spec for law {law_id!r}")
        if predicate_name in PREDICATES:
            raise ValueError(f"duplicate Z3 predicate {predicate_name!r}")
        SPECS[law_id] = SpecEntry(law_id=law_id, predicate_name=predicate_name, clauses_fn=fn)
        PREDICATES[predicate_name] = lambda w, _fn=fn: z3.And(*[expr for _, _, expr in _fn(w)])
        return fn

    return decorator


def register_theorems(fn: TheoremFn) -> TheoremFn:
    THEOREMS.append(fn)
    return fn


def build_axioms(
    w: World,
    facts: dict[str, Any] | None = None,
    priors: dict[str, Any] | None = None,
    laws: list[dict[str, Any]] | None = None,
) -> list[z3.BoolRef]:
    """Assemble physical, vendor-quota, graph, and causal axioms from registered builders."""
    ref_facts = facts if facts is not None else load_facts()
    ref_priors = priors if priors is not None else load_priors()
    ref_laws = laws if laws is not None else []
    axioms: list[z3.BoolRef] = []
    for builder in AXIOMS:
        axioms.extend(builder(w, ref_facts, ref_priors, ref_laws))
    return axioms
