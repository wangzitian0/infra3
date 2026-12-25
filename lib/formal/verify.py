"""Stage 2b unified Z3 instance conformance verifier (binds RepoIR onto single Z3 specs)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Literal

import z3

from lib.formal.ir import EDGE_KINDS, RepoIR, build_repo_ir
from lib.formal.ir_inventory import detect_untracked_ir_literals
from lib.formal.laws import collect_symbol_names
from lib.formal.live import LIVE_FACTS_REL, apply_live_facts
from lib.formal.priors import load_priors
from lib.formal.registry import SPECS, build_axioms
from lib.formal.world import CODEOWNERS_PATH, World, build_world
from lib.ssot import PRODUCTION_PATH, REPO_ROOT, machines_by_tier

VerifyStatus = Literal["PASS", "ASSUMED", "PENDING", "FAIL"]


@dataclass(frozen=True)
class Finding:
    """Four-state conformance finding: FAIL blocks; ASSUMED never masquerades as PASS."""

    status: VerifyStatus
    detail: str
    gate: str | None = None
    rests_on: tuple[str, ...] = ()


@dataclass
class VerifyResult:
    hard_errors: list[str] = field(default_factory=list)
    pending_findings: list[str] = field(default_factory=list)
    assumed_checks: list[str] = field(default_factory=list)
    passed_checks: list[str] = field(default_factory=list)
    assumed_facts: dict[str, str] = field(default_factory=dict)
    max_assumed_facts: int = 0
    live_facts: dict[str, str] = field(default_factory=dict)
    board: list[tuple[str, str, str, tuple[str, ...]]] = field(default_factory=list)


def record_finding(
    result: VerifyResult,
    ratcheted: set[str],
    default_gate: str,
    law_id: str,
    finding: Finding,
) -> None:
    gate = finding.gate or default_gate
    label = f"{law_id} [{gate}]: {finding.detail}"
    result.board.append((law_id, gate, finding.status, finding.rests_on))
    if finding.status == "PASS":
        result.passed_checks.append(label)
    elif finding.status == "ASSUMED":
        result.assumed_checks.append(label)
    elif finding.status == "FAIL":
        result.hard_errors.append(label)
    elif gate in ratcheted:
        result.hard_errors.append(f"{label} (ratcheted gate requires artifact)")
    else:
        result.pending_findings.append(label)


def _strip_prefix(sym: str, prefix: str) -> str:
    return sym[len(prefix) :] if prefix and sym.startswith(prefix) else sym


def _build_intermediate_axiom_deps(
    w: World, axioms: list[tuple[str, z3.BoolRef]], bound_scalars: set[str]
) -> dict[str, set[str]]:
    """Directed map from unbound derived World symbols to the symbols in their defining RHS."""
    deps: dict[str, set[str]] = {}
    for _lbl, ax in axioms:
        kind = ax.decl().kind()
        if kind == z3.Z3_OP_EQ and ax.num_args() == 2:
            lhs_syms = {_strip_prefix(s, w.prefix) for s in collect_symbol_names([ax.arg(0)])}
            rhs_syms = {_strip_prefix(s, w.prefix) for s in collect_symbol_names([ax.arg(1)])}
            if len(lhs_syms) == 1:
                (mid,) = tuple(lhs_syms)
                if hasattr(w, mid) and mid not in bound_scalars and not mid.startswith("fault_"):
                    deps.setdefault(mid, set()).update(rhs_syms - {mid})
        elif kind == z3.Z3_OP_IMPLIES and ax.num_args() == 2:
            prem_syms = {_strip_prefix(s, w.prefix) for s in collect_symbol_names([ax.arg(0)])}
            conc_syms = {_strip_prefix(s, w.prefix) for s in collect_symbol_names([ax.arg(1)])}
            for mid in conc_syms:
                if hasattr(w, mid) and mid not in bound_scalars and not mid.startswith("fault_"):
                    deps.setdefault(mid, set()).update(prem_syms - {mid})
    return deps


def _gate_assumed_symbols(
    w: World,
    clauses: list[tuple[str, z3.BoolRef]],
    assumed_facts: dict[str, str],
    bound_scalars: set[str],
    inter_deps: dict[str, set[str]],
) -> list[str]:
    """Return sorted assumed symbols directly or transitively backing a gate's clauses."""
    seed = {
        _strip_prefix(s, w.prefix)
        for s in collect_symbol_names([expr for _tag, expr in clauses])
    }
    seen = set(seed)
    queue = [s for s in seed if s not in bound_scalars and s in inter_deps]
    while queue:
        cur = queue.pop()
        for nxt in inter_deps.get(cur, ()):
            if nxt in seen:
                continue
            seen.add(nxt)
            if nxt not in bound_scalars and nxt in inter_deps:
                queue.append(nxt)
    return sorted(s for s in seen if s in assumed_facts)


def bind_ir_assertions(w: World, ir: RepoIR) -> list[tuple[str, z3.BoolRef]]:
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
    net_gws = set(machines_by_tier(ir.facts, "net_gateway"))
    lan = w.nodes["home_lan"]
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
        # Only the gateway has a leg on the home LAN; the axioms state that SSH edge.
        for name in w.machine_names:
            node = w.nodes[name]
            tracked.append((f"no_{kind}(home_lan->{name})", z3.Not(edge_fn(lan, node))))
            if kind != "ssh_edge" or name not in net_gws:
                tracked.append((f"no_{kind}({name}->home_lan)", z3.Not(edge_fn(node, lan))))
    return tracked


def _canonical(expr: z3.ExprRef) -> str:
    if z3.is_int_value(expr):
        return str(expr.as_long())
    decl = expr.decl() if z3.is_app(expr) else None
    if decl is None or decl.params() or not (z3.is_bool(expr) or z3.is_int(expr)):
        raise ValueError(f"clause form cannot be pinned: {expr}")
    args = " ".join(_canonical(c) for c in expr.children())
    return f"({decl.name()} {args})" if args else decl.name()


def clause_pins() -> dict[str, dict[str, str]]:
    """Return a digest of the gate and expression of every registered clause."""
    w = build_world("pin_")
    pins: dict[str, dict[str, str]] = {}
    for lid in sorted(SPECS):
        tags = pins.setdefault(lid, {})
        for gate, tag, expr in SPECS[lid].clauses_fn(w):
            if tag in tags:
                raise ValueError(f"{lid}: duplicate clause tag {tag}")
            text = f"{gate} {_canonical(expr)}"
            tags[tag] = hashlib.sha256(text.encode()).hexdigest()[:16]
    return pins


def clause_pin_errors(pinned: dict[str, dict[str, str]], undecided: list[str]) -> list[str]:
    """Compare the clauses in code with the owner-locked pins in laws/ratchet.yaml."""
    have = {f"{lid}:{t}": d for lid, tags in clause_pins().items() for t, d in tags.items()}
    want = {f"{lid}:{t}": d for lid, tags in pinned.items() for t, d in tags.items()}
    return [
        f"CLAUSE_PIN: {c} differs from laws/ratchet.yaml (code {have.get(c)}, pin {want.get(c)})"
        for c in sorted(have.keys() | want.keys())
        if have.get(c) != want.get(c)
    ] + [f"CLAUSE_PIN: undecided {c} is not a clause" for c in undecided if c not in have]


def premise_solver(premises: list[tuple[str, z3.BoolRef]]) -> z3.Solver:
    solver = z3.Solver()
    solver.set("random_seed", 0)
    solver.add(*[expr for _lbl, expr in premises])
    return solver


def undecided_clauses(solver: z3.Solver, clauses: list[tuple[str, z3.BoolRef]]) -> list[str]:
    """Return the clauses that the solver's premises allow but do not prove."""
    out: list[str] = []
    for tag, expr in clauses:
        solver.push()
        solver.add(z3.Not(expr))
        if solver.check() != z3.unsat:
            out.append(tag)
        solver.pop()
    return out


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
    as_of: date | None = None,
) -> VerifyResult:
    """Bind Stage 1 RepoIR onto the single Stage 2b Z3 specs and solve every law gate."""
    ref_priors = priors if priors is not None else load_priors()
    ratcheted = set(ratchet.get("ratcheted_gates") or ())
    max_assumed = int(ratchet.get("max_assumed_facts", 0))
    ir = build_repo_ir(
        facts,
        ref_priors,
        laws,
        codeowners_path=codeowners_path,
        production_path=production_path,
        root=root,
        tofu_plan_json=tofu_plan_json,
    )
    live_errs = apply_live_facts(ir, root / LIVE_FACTS_REL, as_of or datetime.now(UTC).date())
    open_assumptions = {k: v for k, v in ir.assumed_facts.items() if k not in ir.live_facts}
    allowed_undecided = set(ratchet.get("undecided_clauses") or ())
    w = build_world("ir_", facts=facts)
    axioms = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w, facts, ref_priors, laws))]
    ir_tracked = bind_ir_assertions(w, ir)
    bound_scalars = set(ir.scalar_bindings)
    inter_deps = _build_intermediate_axiom_deps(w, axioms, bound_scalars)

    premises = premise_solver(axioms + ir_tracked)

    result = VerifyResult(
        assumed_facts=dict(sorted(ir.assumed_facts.items())),
        max_assumed_facts=max_assumed,
        live_facts=dict(sorted(ir.live_facts.items())),
    )
    result.hard_errors.extend(f"LIVE_FACTS: {err}" for err in live_errs)
    result.hard_errors.extend(
        clause_pin_errors(ratchet.get("pinned_clauses") or {}, sorted(allowed_undecided))
    )
    for raw_lit_err in detect_untracked_ir_literals():
        result.hard_errors.append(f"ASSUMED_BYPASS: {raw_lit_err}")
    if len(ir.assumed_facts) > max_assumed:
        result.hard_errors.append(
            f"ASSUMED_RATCHET: {len(ir.assumed_facts)} assumed literal(s) exceed "
            f"ratchet ceiling {max_assumed}"
        )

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
                    undecided = [
                        f"{lid}:{tag}" for tag in undecided_clauses(premises, clauses)
                    ]
                    known = {
                        c for c in allowed_undecided if c in {f"{lid}:{t}" for t, _ in clauses}
                    }
                    if set(undecided) != known:
                        record_finding(
                            result,
                            ratcheted,
                            default_gate,
                            lid,
                            Finding(
                                "FAIL",
                                f"facts do not decide {sorted(set(undecided) - known)}; "
                                + f"remove from undecided_clauses {sorted(known - set(undecided))}",
                                gate=gate,
                            ),
                        )
                        continue
                    assumed_syms = _gate_assumed_symbols(
                        w, clauses, open_assumptions, bound_scalars, inter_deps
                    )
                    if assumed_syms or undecided:
                        reasons = ", ".join(
                            [f"{sym}: {open_assumptions[sym]}" for sym in assumed_syms]
                            + [f"{c}: undecided" for c in undecided]
                        )
                        record_finding(
                            result,
                            ratcheted,
                            default_gate,
                            lid,
                            Finding(
                                "ASSUMED",
                                f"{len(assumed_syms)} assumed literal(s), "
                                + f"{len(undecided)} undecided clause(s) [{reasons}]",
                                gate=gate,
                                rests_on=(*assumed_syms, *undecided),
                            ),
                        )
                    else:
                        live_syms = _gate_assumed_symbols(
                            w, clauses, ir.live_facts, bound_scalars, inter_deps
                        )
                        msg = ir.pass_summaries.get(
                            (lid, gate),
                            f"{len(clauses)} clause(s) proved from the facts",
                        )
                        record_finding(
                            result,
                            ratcheted,
                            default_gate,
                            lid,
                            Finding("PASS", msg, gate=gate, rests_on=tuple(live_syms)),
                        )
                continue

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
