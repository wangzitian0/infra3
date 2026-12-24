"""Registration tables and shared helpers for Gate A predicates and Gate B repo checks."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from lib.formal.world import GateBCheckFn, GateBResult, PredicateFn

PREDICATES: dict[str, PredicateFn] = {}
GATE_B_CHECKS: dict[str, GateBCheckFn] = {}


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


def parse_codeowners_paths(path: Path) -> set[str]:
    if not path.is_file():
        return set()
    entries: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        entries.add(line.split()[0])
    return entries


def record_gate_finding(
    result: GateBResult,
    ratcheted: set[str],
    gate: str,
    law_id: str,
    ok: bool,
    detail: str,
) -> None:
    label = f"{law_id} [{gate}]: {detail}"
    if ok:
        result.passed_checks.append(label)
    elif gate in ratcheted:
        result.hard_errors.append(label)
    else:
        result.pending_findings.append(label)
