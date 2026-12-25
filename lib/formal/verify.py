"""Stage 2b unified Z3 instance conformance verifier (binds RepoIR onto single Z3 specs)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import z3

from lib.formal.ir import EDGE_KINDS, RepoIR, build_repo_ir
from lib.formal.priors import load_priors
from lib.formal.registry import SPECS, build_axioms
from lib.formal.world import CODEOWNERS_PATH, World, build_world
from lib.ssot import PRODUCTION_PATH, REPO_ROOT

VerifyStatus = Literal["PASS", "PENDING", "FAIL"]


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


def _bind_ir_assertions(w: World, ir: RepoIR) -> list[tuple[str, z3.BoolRef]]:
    """Bind scalar RepoIR values and finite graph edges onto the shared Z3 World."""
    tracked: list[tuple[str, z3.BoolRef]] = []
    for sym, val in sorted(ir.scalar_bindings.items()):
        if not hasattr(w, sym):
            continue
        expr = getattr(w, sym)
        if isinstance(val, bool) and isinstance(expr, z3.BoolRef):
            tracked.append((f"ir({sym}={val})", expr == z3.BoolVal(val)))
        elif isinstance(val, int) and isinstance(expr, z3.ArithRef):
            tracked.append((f"ir({sym}={val})", expr == z3.IntVal(val)))
    for kind in EDGE_KINDS:
        edge_fn = getattr(w, kind)
        true_edges = ir.flow_edges_by_kind.get(kind) or {}
        for u_name in w.machine_names:
            for v_name in w.machine_names:
                if u_name == v_name:
                    continue
                u, v = w.nodes[u_name], w.nodes[v_name]
                if (u_name, v_name) in true_edges:
                    lbl = f"{kind}[{u_name}->{v_name}]:{true_edges[(u_name, v_name)]}"
                    tracked.append((lbl, edge_fn(u, v)))
                else:
                    tracked.append((f"no_{kind}({u_name}->{v_name})", z3.Not(edge_fn(u, v))))
    return tracked


def _build_gate_summary(
    law_id: str, gate: str, ir: RepoIR, violated: list[str], flows: list[str]
) -> str:
    ctx_msg = ir.fail_context.get((law_id, gate))
    parts: list[str] = []
    if ctx_msg:
        parts.append(ctx_msg)
    if violated:
        parts.append(f"z3_violated={violated}")
    if flows:
        parts.append(f"core_flows={flows}")
    return "; ".join(parts) if parts else f"{law_id} [{gate}] UNSAT"


def verify_repo(
    facts: dict[str, Any],
    laws: list[dict[str, Any]],
    ratchet: dict[str, Any],
    codeowners_path: Path = CODEOWNERS_PATH,
    production_path: Path = PRODUCTION_PATH,
    root: Path = REPO_ROOT,
    priors: dict[str, Any] | None = None,
    *,
    tofu_plan_json: dict[str, Any] | None = None,
) -> VerifyResult:
    """Bind Stage 1 RepoIR onto the single Stage 2b Z3 specs and solve every law gate."""
    ref_priors = priors if priors is not None else load_priors()
    ratcheted = set(ratchet.get("ratcheted_gates") or ())
    ir = build_repo_ir(
        facts,
        ref_priors,
        laws,
        codeowners_path=codeowners_path,
        production_path=production_path,
        root=root,
        tofu_plan_json=tofu_plan_json,
    )
    w = build_world("ir_", facts=facts)
    axioms = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w, facts, ref_priors, laws))]
    ir_tracked = _bind_ir_assertions(w, ir)

    result = VerifyResult()
    for law in laws:
        if law.get("status") not in {"Confirmed", "Deprecated-Pending"}:
            continue
        lid = str(law["id"])
        default_gate = str(law.get("ratchet_at") or "")
        spec = SPECS.get(lid)
        if spec is None:
            if default_gate in ratcheted:
                result.hard_errors.append(
                    f"{lid} [{default_gate}]: ratcheted Confirmed law missing Z3 spec"
                )
            continue

        by_gate: dict[str, list[tuple[str, z3.BoolRef]]] = {}
        for gate, tag, expr in spec.clauses_fn(w):
            by_gate.setdefault(gate, []).append((tag, expr))

        for gate, clauses in by_gate.items():
            ext_errs = ir.extraction_errors.get((lid, gate))
            if ext_errs:
                record_finding(
                    result,
                    ratcheted,
                    default_gate,
                    lid,
                    Finding("FAIL", "; ".join(ext_errs), gate=gate),
                )
                continue

            # Solve Axioms + IR bindings + gate clauses (tracked for precise core diagnostics).
            solver = z3.Solver()
            solver.set("random_seed", 0)
            for lbl, expr in axioms:
                solver.assert_and_track(expr, lbl)
            for lbl, expr in ir_tracked:
                solver.assert_and_track(expr, lbl)
            for tag, expr in clauses:
                solver.assert_and_track(expr, f"clause:{tag}")

            is_pending = (lid, gate) in ir.pending_gates
            chk = solver.check()
            if chk == z3.sat:
                if is_pending:
                    record_finding(
                        result,
                        ratcheted,
                        default_gate,
                        lid,
                        Finding("PENDING", ir.pending_gates[(lid, gate)], gate=gate),
                    )
                else:
                    msg = ir.pass_summaries.get(
                        (lid, gate),
                        f"Z3 SAT ({len(clauses)} clause(s) verified against RepoIR)",
                    )
                    record_finding(
                        result, ratcheted, default_gate, lid, Finding("PASS", msg, gate=gate)
                    )
                continue

            # UNSAT: pinpoint exact violated clauses and offending flow edges.
            violated: list[str] = []
            flow_hits: set[str] = set()
            for tag, expr in clauses:
                cs = z3.Solver()
                cs.set("random_seed", 0)
                for lbl, aexpr in axioms:
                    cs.assert_and_track(aexpr, lbl)
                for lbl, iexpr in ir_tracked:
                    cs.assert_and_track(iexpr, lbl)
                cs.assert_and_track(expr, f"clause:{tag}")
                if cs.check() != z3.sat:
                    violated.append(tag)
                    for core_lbl in (str(c) for c in cs.unsat_core()):
                        if ":flow(" in core_lbl:
                            flow_hits.add(core_lbl)
            if not violated:
                violated = [
                    str(c).removeprefix("clause:")
                    for c in solver.unsat_core()
                    if str(c).startswith("clause:")
                ]
            detail = _build_gate_summary(lid, gate, ir, violated, sorted(flow_hits))
            record_finding(result, ratcheted, default_gate, lid, Finding("FAIL", detail, gate=gate))

    return result
