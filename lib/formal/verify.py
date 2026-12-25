"""Non-Z3 repository conformance verifier (tri-state PASS/PENDING/FAIL with ratchet escalation)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from lib.formal.priors import load_priors
from lib.formal.registry import (
    CHECKS,
    find_duplicate_codeowners_paths,
    parse_codeowners_owners,
)
from lib.formal.world import CODEOWNERS_PATH
from lib.ssot import PRODUCTION_PATH, REPO_ROOT

VerifyStatus = Literal["PASS", "PENDING", "FAIL"]
SCAN_TEXT_SUFFIXES = frozenset({".yml", ".yaml", ".tf", ".py", ".sh"})


def iter_repo_text_files(
    root: Path,
    subdirs: tuple[str, ...],
    *,
    suffixes: frozenset[str] | None = None,
    extra_files: tuple[str, ...] = (),
) -> list[tuple[str, str]]:
    """Return sorted (rel_posix, utf8_text) pairs under subdirs/extra_files, skipping binaries."""
    paths: list[Path] = []
    for sub in subdirs:
        base = root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            if suffixes is not None and p.suffix.lower() not in suffixes:
                continue
            paths.append(p)
    for rel_extra in extra_files:
        p = root / rel_extra
        if p.is_file():
            paths.append(p)
    out: list[tuple[str, str]] = []
    for p in paths:
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        out.append((p.relative_to(root).as_posix(), text))
    return out


@dataclass(frozen=True)
class Finding:
    """Tri-state conformance finding: FAIL always blocks; PENDING blocks once gate is ratcheted."""

    status: VerifyStatus
    detail: str
    gate: str | None = None


@dataclass
class VerifyResult:
    hard_errors: list[str] = field(default_factory=list)
    pending_findings: list[str] = field(default_factory=list)
    passed_checks: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class VerifyContext:
    facts: dict[str, Any]
    priors: dict[str, Any]
    laws_by_id: dict[str, dict[str, Any]]
    ratcheted: set[str]
    codeowners_paths: set[str]
    codeowners_owners: dict[str, tuple[str, ...]]
    codeowners_duplicates: list[str]
    production_path: Path
    root: Path


def record_finding(
    result: VerifyResult,
    ratcheted: set[str],
    default_gate: str,
    law_id: str,
    finding: Finding,
) -> None:
    gate = finding.gate or default_gate
    label = f"{law_id} [{gate}]: {finding.detail}"
    if finding.status == "PASS":
        result.passed_checks.append(label)
    elif finding.status == "FAIL":
        result.hard_errors.append(label)
    elif gate in ratcheted:
        result.hard_errors.append(f"{label} (ratcheted gate requires artifact)")
    else:
        result.pending_findings.append(label)


def verify_repo(
    facts: dict[str, Any],
    laws: list[dict[str, Any]],
    ratchet: dict[str, Any],
    codeowners_path: Path = CODEOWNERS_PATH,
    production_path: Path = PRODUCTION_PATH,
    root: Path = REPO_ROOT,
    priors: dict[str, Any] | None = None,
) -> VerifyResult:
    """Run all registered pure-Python/AST repo conformance checks in canonical law order."""
    ref_priors = priors if priors is not None else load_priors()
    ratcheted = set(ratchet.get("ratcheted_gates") or ())
    by_id = {law["id"]: law for law in laws}
    co_owners = parse_codeowners_owners(codeowners_path)
    co_dups = find_duplicate_codeowners_paths(codeowners_path)
    ctx = VerifyContext(
        facts=facts,
        priors=ref_priors,
        laws_by_id=by_id,
        ratcheted=ratcheted,
        codeowners_paths=set(co_owners),
        codeowners_owners=co_owners,
        codeowners_duplicates=co_dups,
        production_path=production_path,
        root=root,
    )
    result = VerifyResult()

    for law in laws:
        lid = law["id"]
        if lid not in CHECKS:
            continue
        default_gate = str(law.get("ratchet_at") or "")
        for finding in CHECKS[lid](ctx):
            record_finding(result, ratcheted, default_gate, lid, finding)

    for law in laws:
        if law.get("status") != "Confirmed":
            continue
        lid = law["id"]
        gate = str(law.get("ratchet_at") or "")
        if gate in ratcheted and lid not in CHECKS:
            result.hard_errors.append(
                f"{lid} [{gate}]: ratcheted Confirmed law missing repo check"
            )

    return result
