"""Stage 2b unified Z3 instance conformance verifier (binds RepoIR onto single Z3 specs)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Literal

import z3

from formal.engine.laws import load_laws, spec_gates_by_law
from formal.engine.live import apply_live_facts
from formal.engine.milestones import (
    load_milestones,
    validate_milestone_orthogonality,
    validate_milestones_doc,
)
from formal.engine.modules import (
    load_modules,
    validate_module_law_orthogonality,
    validate_modules_doc,
)
from formal.engine.paths import (
    CODEOWNERS_PATH,
    FACTS_PATH,
    LIVE_FACTS_REL,
    PRODUCTION_PATH,
    REPO_ROOT,
    load_facts,
)
from formal.engine.priors import load_priors
from formal.engine.registry import (
    EDGE_KINDS,
    ENV_EDGE_KINDS,
    ENV_VAR_KINDS,
    SPECS,
    UNIT_EDGE_KINDS,
    RepoIR,
    build_axioms,
    collect_symbol_names,
    detect_untracked_ir_literals,
    ensure_formal_registered,
)
from formal.model.env_world import norm_universe
from formal.model.ir import build_repo_ir
from formal.model.plan_verify import extract_stack_plan_ir
from formal.model.world import World, build_world

VerifyStatus = Literal["PASS", "ASSUMED", "PENDING", "FAIL"]
PlanVerifyStatus = Literal["PASS", "FAIL", "NOT_COVERED"]

COVERED_PLAN_STACKS: dict[str, tuple[tuple[str, str], ...]] = {
    "stacks/00-foundation": (
        ("R-005", "V-M2-02"),
        ("R-008", "V-M2-05"),
        ("R-019", "V-M2-10"),
        ("R-021", "V-M2-02"),
        ("R-026", "V-M2-02"),
    ),
    "stacks/10-base": (
        ("R-005", "V-M2-02"),
        ("R-008", "V-M2-05"),
        ("R-016", "V-M2-07"),
        ("R-021", "V-M2-02"),
        ("R-022", "V-M2-09"),
    ),
    "stacks/10-base/nodes": (
        ("R-016", "V-M2-07"),
    ),
    "stacks/15-secrets/prod": (
        ("R-011", "V-M2-01"),
        ("R-021", "V-M2-02"),
    ),
    "stacks/20-platform": (
        ("R-016", "V-M2-07"),
    ),
    "stacks/30-apps/production": (
        ("R-011", "V-M2-01"),
        ("R-016", "V-M2-07"),
    ),
    "stacks/30-apps/staging": (
        ("R-011", "V-M2-01"),
        ("R-016", "V-M2-07"),
    ),
}


@dataclass
class StackPlanVerifyResult:
    stack: str
    status: PlanVerifyStatus
    applicable_gates: tuple[tuple[str, str], ...] = ()
    passed_gates: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def normalize_stack_rel(stack: str) -> str:
    cleaned = stack.strip().strip("/").replace("\\", "/")
    if cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if not cleaned.startswith("stacks/"):
        cleaned = f"stacks/{cleaned}"
    return cleaned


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


def _bind_env_edges(w: World, ir: RepoIR) -> list[tuple[str, z3.BoolRef]]:
    """Assert each extracted env edge by name and negate every other (boundary, variable) pair."""
    if (tuple(w.env.boundaries), tuple(w.env.vars)) != norm_universe(
        (ir.env_boundaries, ir.env_vars)
    ):
        raise ValueError("World env sorts do not match the RepoIR env universe")
    tracked: list[tuple[str, z3.BoolRef]] = []
    absent: list[z3.BoolRef] = []
    for kind in (*ENV_EDGE_KINDS, *ENV_VAR_KINDS):
        fn, true = w.env.rel[kind], ir.env_edges_by_kind.get(kind) or {}
        if kind in ENV_EDGE_KINDS:
            cells = [
                ((b, v), (w.env.boundaries[b], w.env.vars[v]))
                for b in w.env.boundaries
                for v in w.env.vars
            ]
        else:
            cells = [((v,), (w.env.vars[v],)) for v in w.env.vars]
        for key, args in cells:
            if key in true:
                tracked.append((f"{kind}[{'|'.join(key)}]:{true[key]}", fn(*args)))
            else:
                absent.append(z3.Not(fn(*args)))
    tracked.append(("no_env_edges", z3.And(*absent)))
    return tracked


def bind_ir_assertions(w: World, ir: RepoIR) -> list[tuple[str, z3.BoolRef]]:
    """Bind scalar RepoIR values and finite graph edges onto the shared Z3 World."""
    return _bind_core(w, ir) + (_bind_env_edges(w, ir) if ir.env_extracted else [])


def _bind_core(w: World, ir: RepoIR) -> list[tuple[str, z3.BoolRef]]:
    """Every bound fact except the env graph."""
    tracked: list[tuple[str, z3.BoolRef]] = []
    for sym, val in sorted(ir.scalar_bindings.items()):
        if not hasattr(w, sym):
            continue
        expr = getattr(w, sym)
        if isinstance(val, bool) and isinstance(expr, z3.BoolRef):
            tracked.append((f"ir({sym}={val})", expr == z3.BoolVal(val)))
        elif isinstance(val, int) and isinstance(expr, z3.ArithRef):
            tracked.append((f"ir({sym}={val})", expr == z3.IntVal(val)))
    net_gws = {
        name
        for name, spec in (ir.facts.get("machines") or {}).items()
        if isinstance(spec, dict) and spec.get("tier") == "net_gateway"
    }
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
    if "module_partition_clean" in ir.scalar_bindings:
        neg_unit_terms: list[z3.BoolRef] = []
        for ukind in UNIT_EDGE_KINDS:
            u_edge_fn = getattr(w, ukind)
            u_true = ir.unit_edges_by_kind.get(ukind) or {}
            for src in w.unit_names:
                for dst in w.unit_names:
                    su, dv = w.units[src], w.units[dst]
                    if (src, dst) in u_true:
                        ulbl = f"{ukind}[{src}->{dst}]:{u_true[(src, dst)]}"
                        tracked.append((ulbl, u_edge_fn(su, dv)))
                    else:
                        neg_unit_terms.append(z3.Not(u_edge_fn(su, dv)))
        if neg_unit_terms:
            tracked.append(("no_unit_edges", z3.And(*neg_unit_terms)))
    return tracked


def _reads(expr: z3.ExprRef, names: set[str]) -> bool:
    """Whether `expr` applies one of the functions called `names`."""
    todo, seen = [expr], set()
    while todo:
        e = todo.pop()
        if e.get_id() in seen:
            continue
        seen.add(e.get_id())
        if z3.is_quantifier(e):
            todo.append(e.body())
        elif z3.is_app(e):
            if e.decl().name() in names:
                return True
            todo.extend(e.children())
    return False


Facts = list[tuple[str, z3.BoolRef]]


def _split_env_facts(w: World, ir: RepoIR, axioms: Facts) -> tuple[Facts, Facts, set[str]]:
    """Return (facts for every gate, facts only for gates that read the env graph, its relations).

    The env graph is thousands of ground atoms about relations that only the env clauses read.
    Every other gate has the same answer without them, so they stay out of its solver. An axiom
    that reads one of those relations puts the graph back into every gate.
    """
    core = _bind_core(w, ir)
    env = _bind_env_edges(w, ir) if ir.env_extracted else []
    names = {fn.name() for fn in w.env.rel.values()}
    if any(_reads(axiom, names) for _lbl, axiom in axioms):
        return core + env, [], names
    return core, env, names


def _canonical(expr: z3.ExprRef) -> str:
    if z3.is_quantifier(expr):
        binders = ",".join(expr.var_name(i) for i in range(expr.num_vars()))
        kind = "forall" if expr.is_forall() else "exists"
        return f"({kind} [{binders}] {_canonical(expr.body())})"
    if z3.is_var(expr):
        return f"#{z3.get_var_index(expr)}"
    if z3.is_int_value(expr):
        return str(expr.as_long())
    decl = expr.decl() if z3.is_app(expr) else None
    if decl is None:
        raise ValueError(f"clause form cannot be pinned: {expr}")
    params = decl.params()
    if params and decl.kind() == z3.Z3_OP_DT_CONSTRUCTOR and not expr.children():
        return decl.name()
    if not (z3.is_bool(expr) or z3.is_int(expr)):
        raise ValueError(f"clause form cannot be pinned: {expr}")
    if params:
        if decl.name() == "transitive-closure" and len(params) == 1:
            args = " ".join(_canonical(c) for c in expr.children())
            return f"(tc:{params[0].name()} {args})"
        raise ValueError(f"clause form cannot be pinned: {expr}")
    args = " ".join(_canonical(c) for c in expr.children())
    return f"({decl.name()} {args})" if args else decl.name()


def clause_pins() -> dict[str, dict[str, str]]:
    """Return a digest of the gate and expression of every registered clause."""
    ensure_formal_registered()
    # The repository's env universe: a clause that depends on it must change its pin.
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
    """Compare the clauses in code with the owner-locked pins in formal/pinned/ratchet.yaml."""
    have = {f"{lid}:{t}": d for lid, tags in clause_pins().items() for t, d in tags.items()}
    want = {f"{lid}:{t}": d for lid, tags in pinned.items() for t, d in tags.items()}
    return [
        f"CLAUSE_PIN: {c} differs from formal/pinned/ratchet.yaml "
        f"(code {have.get(c)}, pin {want.get(c)})"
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
    as_of: date | None = None,
) -> VerifyResult:
    """Bind Stage 1 RepoIR onto the single Stage 2b Z3 specs and solve every law gate."""
    ensure_formal_registered()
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
    )
    live_errs = apply_live_facts(ir, root / LIVE_FACTS_REL, as_of or datetime.now(UTC).date())
    open_assumptions = {k: v for k, v in ir.assumed_facts.items() if k not in ir.live_facts}
    allowed_undecided = set(ratchet.get("undecided_clauses") or ())
    w = build_world("ir_", facts=facts, env_universe=(ir.env_boundaries, ir.env_vars))
    axioms = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w, facts, ref_priors, laws))]
    core_facts, env_facts, env_names = _split_env_facts(w, ir, axioms)
    bound_scalars = set(ir.scalar_bindings)
    inter_deps = _build_intermediate_axiom_deps(w, axioms, bound_scalars)

    core_premises = premise_solver(axioms + core_facts)
    env_premises = premise_solver(axioms + core_facts + env_facts)

    result = VerifyResult(
        assumed_facts=dict(sorted(ir.assumed_facts.items())),
        max_assumed_facts=max_assumed,
        live_facts=dict(sorted(ir.live_facts.items())),
    )
    result.hard_errors.extend(f"LIVE_FACTS: {err}" for err in live_errs)
    mods_doc = load_modules()
    mod_errs = validate_modules_doc(mods_doc)
    result.hard_errors.extend(f"MODULES: {err}" for err in mod_errs)
    if not mod_errs:
        result.hard_errors.extend(
            f"MODULES: {err}" for err in validate_module_law_orthogonality(laws, set(SPECS))
        )
    milestones_doc = load_milestones()
    ms_errs = validate_milestones_doc(milestones_doc)
    result.hard_errors.extend(f"MILESTONES: {err}" for err in ms_errs)
    if not ms_errs:
        orth_ms_errs = validate_milestone_orthogonality(
            milestones_doc, laws, spec_gates_by_law(facts), ratchet=ratchet
        )
        result.hard_errors.extend(f"MILESTONES: {err}" for err in orth_ms_errs)
    result.hard_errors.extend(
        clause_pin_errors(ratchet.get("pinned_clauses") or {}, sorted(allowed_undecided))
    )
    for raw_lit_err in detect_untracked_ir_literals():
        result.hard_errors.append(f"ASSUMED_BYPASS: {raw_lit_err}")
    max_allow = int(ratchet.get("max_env_allow", 0))
    if len(ir.env_edges_by_kind["env_allow"]) > max_allow:
        result.hard_errors.append(
            f"ENV_ALLOW_RATCHET: {len(ir.env_edges_by_kind['env_allow'])} "
            f"formal/pinned/env_contract.yaml allow entries exceed ratchet ceiling {max_allow}"
        )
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
            result.hard_errors.append(f"{lid} [{default_gate}]: active law missing Z3 spec")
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

            is_pending = (lid, gate) in ir.pending_gates
            reads_env = any(_reads(expr, env_names) for _tag, expr in clauses)
            premises = env_premises if reads_env else core_premises
            ir_tracked = core_facts + env_facts if reads_env else core_facts
            premises.push()
            premises.add(*[expr for _tag, expr in clauses])
            chk = premises.check()
            premises.pop()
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
                        if ":flow(" in core_lbl or core_lbl.startswith(
                            ("unit_run_dep[", "unit_converge_dep[", "unit_can_damage[", "env_")
                        ):
                            flow_hits.add(core_lbl)
            if not violated:
                solver = z3.Solver()
                solver.set("random_seed", 0)
                for lbl, expr in axioms:
                    solver.assert_and_track(expr, lbl)
                for lbl, expr in ir_tracked:
                    solver.assert_and_track(expr, lbl)
                for tag, expr in clauses:
                    solver.assert_and_track(expr, f"clause:{tag}")
                solver.check()
                violated = [
                    str(c).removeprefix("clause:")
                    for c in solver.unsat_core()
                    if str(c).startswith("clause:")
                ]
            detail = _build_gate_summary(lid, gate, ir, violated, sorted(flow_hits))
            record_finding(result, ratcheted, default_gate, lid, Finding("FAIL", detail, gate=gate))

    # Rows are named, not counted: an expired environment-key reading also reads not built, and
    # a count would turn the check red with time.
    allowed_pending = set(ratchet.get("allowed_pending_rows") or ())
    result.hard_errors.extend(
        f"PENDING_RATCHET: {law_id} [{gate}] reads not built, but allowed_pending_rows does not "
        "name it"
        for law_id, gate, status, _rests in result.board
        if status == "PENDING" and f"{law_id}:{gate}" not in allowed_pending
    )

    return result


def verify_stack_plan(
    stack: str,
    plan_json: dict[str, Any],
    *,
    facts: dict[str, Any] | None = None,
    laws: list[dict[str, Any]] | None = None,
    priors: dict[str, Any] | None = None,
) -> StackPlanVerifyResult:
    """Verify a single stack's `tofu show -json` plan against its applicable Z3 law specs."""
    ensure_formal_registered()
    norm_stack = normalize_stack_rel(stack)
    gates = COVERED_PLAN_STACKS.get(norm_stack)
    if gates is None:
        return StackPlanVerifyResult(
            stack=norm_stack,
            status="NOT_COVERED",
            errors=[f"{norm_stack}: not covered by a formal plan extractor"],
        )
    if not isinstance(plan_json, dict):
        return StackPlanVerifyResult(
            stack=norm_stack,
            status="FAIL",
            applicable_gates=gates,
            errors=[f"{norm_stack}: plan JSON root must be a JSON object"],
        )

    ref_facts = facts if facts is not None else load_facts(FACTS_PATH)
    ref_laws = laws if laws is not None else load_laws()
    ref_priors = priors if priors is not None else load_priors()
    ir = RepoIR(facts=ref_facts, priors=ref_priors)
    extract_stack_plan_ir(ir, norm_stack, plan_json, ref_facts)

    w = build_world("plan_", facts=ref_facts)
    axioms = [
        (f"ax_{i}", a) for i, a in enumerate(build_axioms(w, ref_facts, ref_priors, ref_laws))
    ]
    core_facts, env_facts, env_names = _split_env_facts(w, ir, axioms)
    core_premises = premise_solver(axioms + core_facts)
    env_premises = premise_solver(axioms + core_facts + env_facts)

    res = StackPlanVerifyResult(stack=norm_stack, status="PASS", applicable_gates=gates)
    for lid, gate in gates:
        spec = SPECS.get(lid)
        if spec is None:
            res.errors.append(f"{lid} [{gate}]: missing Z3 spec")
            continue
        clauses = [(tag, expr) for g, tag, expr in spec.clauses_fn(w) if g == gate]
        reads_env = any(_reads(expr, env_names) for _tag, expr in clauses)
        premises = env_premises if reads_env else core_premises
        ir_tracked = core_facts + env_facts if reads_env else core_facts
        solver = z3.Solver()
        solver.set("random_seed", 0)
        for lbl, expr in axioms:
            solver.assert_and_track(expr, lbl)
        for lbl, expr in ir_tracked:
            solver.assert_and_track(expr, lbl)
        for tag, expr in clauses:
            solver.assert_and_track(expr, f"clause:{tag}")
        if solver.check() == z3.sat:
            undecided = undecided_clauses(premises, clauses)
            if undecided:
                res.errors.append(f"{lid} [{gate}]: the plan does not decide {undecided}")
            else:
                res.passed_gates.append(
                    f"{lid} [{gate}]: {len(clauses)} clause(s) proved from the plan and inventory"
                )
        else:
            unit_hits = sorted(
                str(c)
                for c in solver.unsat_core()
                if str(c).startswith(
                    ("unit_run_dep[", "unit_converge_dep[", "unit_can_damage[")
                )
            )
            ctx_msg = ir.fail_context.get((lid, gate), "Z3 UNSAT on stack plan")
            if unit_hits:
                ctx_msg = f"{ctx_msg}; core_edges={unit_hits}"
            res.errors.append(f"{lid} [{gate}]: {ctx_msg}")

    if res.errors:
        res.status = "FAIL"
    return res
