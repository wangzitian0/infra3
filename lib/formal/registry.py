"""Minimal 5-table registration hub for axioms, predicates, theorems, checks, and clauses."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

import z3

from lib.formal.world import ClauseSpec, World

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
CLAUSES: dict[str, tuple[ClauseSpec, ...]] = {}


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


def register_clauses(law_id: str, specs: tuple[ClauseSpec, ...]) -> None:
    if law_id in CLAUSES:
        raise ValueError(f"duplicate clause specs for {law_id!r}")
    CLAUSES[law_id] = specs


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
