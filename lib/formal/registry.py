"""Registration tables and shared helpers for clauses, Gate A predicates, and Gate B checks."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from lib.formal.world import ClauseSpec, GateBCheckFn, GateBFinding, GateBResult, PredicateFn

CLAUSE_SPECS: dict[str, tuple[ClauseSpec, ...]] = {}
PREDICATES: dict[str, PredicateFn] = {}
GATE_B_CHECKS: dict[str, GateBCheckFn] = {}


def register_clauses(law_id: str, specs: tuple[ClauseSpec, ...]) -> None:
    if law_id in CLAUSE_SPECS:
        raise ValueError(f"duplicate clause specs for {law_id!r}")
    CLAUSE_SPECS[law_id] = specs


def register_predicate(name: str) -> Callable[[PredicateFn], PredicateFn]:
    def decorator(fn: PredicateFn) -> PredicateFn:
        if name in PREDICATES:
            raise ValueError(f"duplicate Gate A predicate {name!r}")
        PREDICATES[name] = fn
        return fn

    return decorator


def register_gate_b(law_id: str) -> Callable[[GateBCheckFn], GateBCheckFn]:
    def decorator(fn: GateBCheckFn) -> GateBCheckFn:
        if law_id in GATE_B_CHECKS:
            raise ValueError(f"duplicate Gate B check {law_id!r}")
        GATE_B_CHECKS[law_id] = fn
        return fn

    return decorator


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


def parse_codeowners_paths(path: Path) -> set[str]:
    return set(parse_codeowners_owners(path))


def record_gate_finding(
    result: GateBResult,
    ratcheted: set[str],
    default_gate: str,
    law_id: str,
    finding: GateBFinding,
) -> None:
    gate = finding.gate or default_gate
    label = f"{law_id} [{gate}]: {finding.detail}"
    if finding.status == "PASS":
        result.passed_checks.append(label)
    elif finding.status == "FAIL":
        # Real violations block CI immediately regardless of ratchet milestone status.
        result.hard_errors.append(label)
    elif gate in ratcheted:
        result.hard_errors.append(f"{label} (ratcheted gate requires artifact)")
    else:
        result.pending_findings.append(label)
