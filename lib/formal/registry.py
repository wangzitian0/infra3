"""Minimal 4-table registration hub for axioms, predicates, theorems, and repo checks."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

import z3

from lib.formal.priors import load_priors
from lib.formal.world import World
from lib.ssot import load_facts

AxiomFn = Callable[[World, dict[str, Any], dict[str, Any], list[dict[str, Any]]], list[z3.BoolRef]]
PredicateFn = Callable[[World], z3.BoolRef]
TheoremFn = Callable[
    [list[dict[str, Any]], dict[str, Any], dict[str, Any]],
    dict[str, dict[str, Any]],
]
CheckFn = Callable[[Any], list[Any]]

AXIOMS: list[AxiomFn] = []
PREDICATES: dict[str, PredicateFn] = {}
THEOREMS: list[TheoremFn] = []
CHECKS: dict[str, CheckFn] = {}


def register_axioms(fn: AxiomFn) -> AxiomFn:
    AXIOMS.append(fn)
    return fn


def register_predicate(name: str) -> Callable[[PredicateFn], PredicateFn]:
    def decorator(fn: PredicateFn) -> PredicateFn:
        if name in PREDICATES:
            raise ValueError(f"duplicate Z3 predicate {name!r}")
        PREDICATES[name] = fn
        return fn

    return decorator


def register_theorems(fn: TheoremFn) -> TheoremFn:
    THEOREMS.append(fn)
    return fn


def register_check(law_id: str) -> Callable[[CheckFn], CheckFn]:
    def decorator(fn: CheckFn) -> CheckFn:
        if law_id in CHECKS:
            raise ValueError(f"duplicate repo check {law_id!r}")
        CHECKS[law_id] = fn
        return fn

    return decorator


def build_axioms(
    w: World,
    facts: dict[str, Any] | None = None,
    priors: dict[str, Any] | None = None,
    laws: list[dict[str, Any]] | None = None,
) -> list[z3.BoolRef]:
    """Assemble physical, vendor-quota, and causal axioms from all registered domain builders."""
    ref_facts = facts if facts is not None else load_facts()
    ref_priors = priors if priors is not None else load_priors()
    ref_laws = laws if laws is not None else []
    axioms: list[z3.BoolRef] = []
    for builder in AXIOMS:
        axioms.extend(builder(w, ref_facts, ref_priors, ref_laws))
    return axioms


def parse_codeowners_owners(path: Path) -> dict[str, tuple[str, ...]]:
    """Parse CODEOWNERS into a mapping of path -> tuple of owner handles."""
    if not path.is_file():
        return {}
    mapping: dict[str, tuple[str, ...]] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        mapping[parts[0]] = tuple(parts[1:])
    return mapping


def find_duplicate_codeowners_paths(path: Path) -> list[str]:
    """Return sorted duplicate path entries in CODEOWNERS so overrides fail closed."""
    if not path.is_file():
        return []
    seen: set[str] = set()
    dups: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key = line.split()[0]
        if key in seen:
            dups.add(key)
        seen.add(key)
    return sorted(dups)
