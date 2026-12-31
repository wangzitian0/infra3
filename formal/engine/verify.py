"""Stage 2b unified Z3 instance conformance verifier (binds RepoIR onto single Z3 specs)."""

from __future__ import annotations

import copy
import hashlib
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Literal

import z3

from formal.engine.assumptions import (
    judge_assumptions,
    load_assumptions,
    load_confirmations,
)
from formal.engine.design import (
    Acceptance,
    DesignReport,
    check_acceptance,
    judge_design,
    load_acceptance,
)
from formal.engine.laws import load_laws, spec_gates_by_law
from formal.engine.ledger import CANNOT_TELL, Obligation, worst
from formal.engine.live import apply_live_facts
from formal.engine.milestones import (
    compute_gate_ancestors,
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
    DESIGN_PATH,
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
from formal.engine.requirements import (
    active_sentences,
    check_links,
    full_ref,
    judge_stories,
    load_links,
    load_stories,
    sentence_obligations,
)
from formal.model.env_world import norm_universe
from formal.model.ir import build_repo_ir
from formal.model.plan_verify import extract_stack_plan_ir
from formal.model.world import World, build_world

VerifyStatus = Literal["PASS", "ASSUMED", "PENDING", "UNKNOWN", "FAIL"]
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
        ("R-016", "V-M2-04"),
        ("R-016", "V-M2-07"),
        ("R-021", "V-M2-02"),
        ("R-022", "V-M2-09"),
    ),
    "stacks/10-base/nodes": (("R-016", "V-M2-04"), ("R-016", "V-M2-07")),
    "stacks/15-secrets/prod": (
        ("R-011", "V-M2-01"),
        ("R-021", "V-M2-02"),
    ),
    "stacks/20-platform": (("R-016", "V-M2-04"), ("R-016", "V-M2-07")),
    "stacks/30-apps/production": (
        ("R-011", "V-M2-01"),
        ("R-016", "V-M2-04"),
        ("R-016", "V-M2-07"),
    ),
    "stacks/30-apps/staging": (
        ("R-011", "V-M2-01"),
        ("R-016", "V-M2-04"),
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
    """The verdict of one (law, gate) row: FAIL blocks; ASSUMED and UNKNOWN never read PASS."""

    status: VerifyStatus
    detail: str
    gate: str | None = None
    rests_on: tuple[str, ...] = ()


@dataclass
class VerifyResult:
    hard_errors: list[str] = field(default_factory=list)
    pending_findings: list[str] = field(default_factory=list)
    unknown_checks: list[str] = field(default_factory=list)
    assumed_checks: list[str] = field(default_factory=list)
    passed_checks: list[str] = field(default_factory=list)
    assumed_facts: dict[str, str] = field(default_factory=dict)
    expired: dict[str, str] = field(default_factory=dict)  # assumptions nobody confirmed in time
    live_facts: dict[str, str] = field(default_factory=dict)
    board: list[tuple[str, str, str, tuple[str, ...]]] = field(default_factory=list)
    obligations: list[Obligation] = field(default_factory=list)
    design: DesignReport | None = None
    acceptance: Acceptance | None = None


def record_finding(result: VerifyResult, gate: str, law_id: str, finding: Finding) -> None:
    label = f"{law_id} [{gate}]: {finding.detail}"
    result.board.append((law_id, gate, finding.status, finding.rests_on))
    {
        "PASS": result.passed_checks,
        "ASSUMED": result.assumed_checks,
        "PENDING": result.pending_findings,
        "UNKNOWN": result.unknown_checks,
        "FAIL": result.hard_errors,
    }[finding.status].append(label)


_ROW_STATUS: dict[str, VerifyStatus] = {
    "violated": "FAIL",
    "not_built": "PENDING",
    "cannot_tell": "UNKNOWN",
    "assumed": "ASSUMED",
    "proved": "PASS",
}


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
        _strip_prefix(s, w.prefix) for s in collect_symbol_names([expr for _tag, expr in clauses])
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


def _linked_symbols(w: World, axioms: Facts, seeds: set[str]) -> set[str]:
    """The symbols that share an axiom with one of `seeds`, directly or through other symbols."""
    groups = [
        {_strip_prefix(s, w.prefix) for s in collect_symbol_names([expr])} for _lbl, expr in axioms
    ]
    linked = set(seeds)
    grown = True
    while grown:
        grown = False
        for group in groups:
            if group & linked and not group <= linked:
                linked |= group
                grown = True
    return linked


class _Switched:
    """The premises with every value that code bound behind a switch, to ask what a formula
    needs. A walk over the text of the axioms can be led past an assumption; the solver cannot."""

    def __init__(self, axioms: Facts, facts: Facts) -> None:
        self.solver = z3.Solver()
        self.solver.set("random_seed", 0)
        self.solver.set("core.minimize", True)
        self.switch: dict[str, z3.BoolRef] = {}
        self.value: dict[str, z3.BoolRef] = {}
        self.solver.add(*[expr for _lbl, expr in axioms])
        for label, expr in facts:
            if not label.startswith("ir("):  # an edge of the graph, not a value
                self.solver.add(expr)
                continue
            symbol = label[3:].split("=", 1)[0]
            self.switch[symbol] = z3.Bool(f"value:{symbol}")
            self.value[symbol] = expr
            self.solver.add(z3.Implies(self.switch[symbol], expr))

    def needs(
        self, expr: z3.BoolRef, those: set[str], without: frozenset[str] = frozenset()
    ) -> set[str]:
        """The symbols of `those` that `expr` does not follow without. Empty when it follows
        without any of them, and when it does not follow at all."""
        kept = {s: lit for s, lit in self.switch.items() if s not in without}
        self.solver.push()
        try:
            self.solver.add(z3.Not(expr))
            alone = self.solver.check(*[lit for s, lit in kept.items() if s not in those])
            if alone == z3.unsat:
                return set()
            full = self.solver.check(*kept.values())
            if full == z3.sat:
                return set()
            if full == z3.unsat:
                core = {str(c).removeprefix("value:") for c in self.solver.unsat_core()}
                if core & those:
                    return core & those
            return set(those)  # no answer: do not read it as independent
        finally:
            self.solver.pop()


class _Dependence:
    """Which assumed values a formula rests on."""

    def __init__(self, w: World, axioms: Facts, facts: Facts, assumed: set[str]) -> None:
        self.prefix = w.prefix
        self.values = _Switched(axioms, facts)
        self.assumed = assumed
        self.linked = _linked_symbols(w, axioms, assumed)
        shared = frozenset((self.linked & set(self.values.value)) - assumed)
        # A value of code that the assumptions alone already give is no evidence of its own.
        self.tainted = {
            symbol: found
            for symbol in sorted(shared)
            if (found := self.values.needs(self.values.value[symbol], assumed, shared))
        }

    def of(self, expr: z3.BoolRef) -> list[str]:
        read = {_strip_prefix(s, self.prefix) for s in collect_symbol_names([expr])}
        if not read & self.linked:
            return []
        found = self.values.needs(expr, self.assumed | set(self.tainted))
        rests = found & self.assumed
        for symbol in found & set(self.tainted):
            rests |= self.tainted[symbol]
        return sorted(rests)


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
    if "module_encapsulation_clean" in ir.scalar_bindings:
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


def _canonical(expr: z3.ExprRef, prefix: str = "pin_") -> str:
    """The text that a clause is pinned as. `prefix` is that of the world `expr` was built in."""

    def named(name: str) -> str:
        return "pin_" + name[len(prefix) :] if name.startswith(prefix) else name

    def walk(e: z3.ExprRef) -> str:
        if z3.is_quantifier(e):
            binders = ",".join(named(e.var_name(i)) for i in range(e.num_vars()))
            kind = "forall" if e.is_forall() else "exists"
            return f"({kind} [{binders}] {walk(e.body())})"
        if z3.is_var(e):
            return f"#{z3.get_var_index(e)}"
        if z3.is_int_value(e):
            return str(e.as_long())
        decl = e.decl() if z3.is_app(e) else None
        if decl is None:
            raise ValueError(f"clause form cannot be pinned: {e}")
        params = decl.params()
        if params and decl.kind() == z3.Z3_OP_DT_CONSTRUCTOR and not e.children():
            return named(decl.name())
        if not (z3.is_bool(e) or z3.is_int(e)):
            raise ValueError(f"clause form cannot be pinned: {e}")
        if params:
            if decl.name() == "transitive-closure" and len(params) == 1:
                args = " ".join(walk(c) for c in e.children())
                return f"(tc:{named(params[0].name())} {args})"
            raise ValueError(f"clause form cannot be pinned: {e}")
        args = " ".join(walk(c) for c in e.children())
        return f"({named(decl.name())} {args})" if args else named(decl.name())

    return walk(expr)


Compiled = dict[str, list[tuple[str, str, z3.BoolRef]]]  # law: (gate, tag, formula)


def _pin(gate: str, expr: z3.BoolRef, prefix: str = "pin_") -> str:
    return hashlib.sha256(f"{gate} {_canonical(expr, prefix)}".encode()).hexdigest()[:16]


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
            tags[tag] = _pin(gate, expr)
    return pins


def clause_pin_errors(pinned: dict[str, dict[str, str]]) -> list[str]:
    """Compare the clauses in code with the owner-locked pins in formal/pinned/ratchet.yaml."""
    have = {f"{lid}:{t}": d for lid, tags in clause_pins().items() for t, d in tags.items()}
    want = {f"{lid}:{t}": d for lid, tags in pinned.items() for t, d in tags.items()}
    return [
        f"CLAUSE_PIN: {c} differs from formal/pinned/ratchet.yaml "
        f"(code {have.get(c)}, pin {want.get(c)})"
        for c in sorted(have.keys() | want.keys())
        if have.get(c) != want.get(c)
    ]


def solved_pin_errors(
    compiled: Compiled, prefix: str, pinned: dict[str, dict[str, str]]
) -> list[str]:
    """The same comparison for the formulas that are about to be solved, so that a spec cannot
    hand the solver something other than what it pins."""
    solved = {
        f"{lid}:{tag}": _pin(gate, expr, prefix)
        for lid, rows in compiled.items()
        for gate, tag, expr in rows
    }
    return [
        f"CLAUSE_PIN: {lid}:{tag} as solved differs from formal/pinned/ratchet.yaml"
        for lid, tags in sorted(pinned.items())
        for tag, digest in sorted(tags.items())
        if solved.get(f"{lid}:{tag}") != digest
    ]


def open_clause_errors(listed: set[str], undecided: set[str], decided: set[str]) -> list[str]:
    """Compare the clauses that no fact decides with the owner-locked list of them."""
    errors = [
        f"UNDECIDED: {c}: no fact decides it; list it under undecided_clauses in ratchet.yaml"
        for c in sorted(undecided - listed)
    ]
    errors.extend(
        f"UNDECIDED: {c} now reads decided; take it off undecided_clauses in ratchet.yaml"
        for c in sorted(listed & decided)
    )
    return errors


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
    design_path: Path = DESIGN_PATH,
) -> VerifyResult:
    """Bind Stage 1 RepoIR onto the single Stage 2b Z3 specs and solve every clause."""
    ensure_formal_registered()
    ref_priors = priors if priors is not None else load_priors()
    # Decided before any unlocked code runs, and that code gets its own copies: an extractor or
    # an axiom that edited a shared object would switch a guard off or drop a sentence.
    on_repo = root == REPO_ROOT
    on_repo_facts = on_repo and facts == load_facts()
    ir = build_repo_ir(
        copy.deepcopy(facts),
        copy.deepcopy(ref_priors),
        copy.deepcopy(laws),
        codeowners_path=codeowners_path,
        production_path=production_path,
        root=root,
    )
    today = as_of or datetime.now(UTC).date()
    ir.live_facts.clear()  # only the locked file of readings may fill this
    live_errs = apply_live_facts(ir, root / LIVE_FACTS_REL, today)
    open_assumptions = {k: v for k, v in ir.assumed_facts.items() if k not in ir.live_facts}
    universe = (ir.env_boundaries, ir.env_vars)
    w = build_world("ir_", facts=copy.deepcopy(facts), env_universe=universe)
    built = build_axioms(w, copy.deepcopy(facts), copy.deepcopy(ref_priors), copy.deepcopy(laws))
    axioms = [(f"ax_{i}", a) for i, a in enumerate(built)]
    core_facts, env_facts, env_names = _split_env_facts(w, ir, axioms)
    bound_scalars = set(ir.scalar_bindings)
    inter_deps = _build_intermediate_axiom_deps(w, axioms, bound_scalars)

    core_premises = premise_solver(axioms + core_facts)
    env_premises = premise_solver(axioms + core_facts + env_facts)
    # Contradictory premises entail everything, so nothing may read proved from them.
    core_sound = core_premises.check() == z3.sat
    env_sound = env_premises.check() == z3.sat

    result = VerifyResult(
        assumed_facts=dict(sorted(ir.assumed_facts.items())),
        live_facts=dict(sorted(ir.live_facts.items())),
    )
    if not (core_sound and env_sound):
        result.hard_errors.append("PREMISES: the facts and the axioms contradict each other")
    if root == REPO_ROOT:  # A partial test tree assumes what it does not carry.
        assume_errs, result.expired, declared = judge_assumptions(
            set(open_assumptions),
            load_assumptions(),
            load_confirmations(),
            today,
            read=set(ir.live_facts),
            bound=set(ir.scalar_bindings),
        )
        result.hard_errors.extend(f"ASSUMPTIONS: {err}" for err in assume_errs)
        result.obligations.extend(declared)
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
            milestones_doc, laws, spec_gates_by_law(facts)
        )
        result.hard_errors.extend(f"MILESTONES: {err}" for err in orth_ms_errs)
    pinned = ratchet.get("pinned_clauses") or {}
    result.hard_errors.extend(clause_pin_errors(pinned))
    # One set of formulas, built once: what is pinned, solved, linked and designed against.
    compiled: Compiled = {lid: list(spec.clauses_fn(w)) for lid, spec in SPECS.items()}
    if on_repo_facts:  # other facts expand other formulas
        result.hard_errors.extend(solved_pin_errors(compiled, w.prefix, pinned))
    for raw_lit_err in detect_untracked_ir_literals():
        result.hard_errors.append(f"ASSUMED_BYPASS: {raw_lit_err}")
    max_allow = int(ratchet.get("max_env_allow", 0))
    if len(ir.env_edges_by_kind["env_allow"]) > max_allow:
        result.hard_errors.append(
            f"ENV_ALLOW_RATCHET: {len(ir.env_edges_by_kind['env_allow'])} "
            f"formal/pinned/env_contract.yaml allow entries exceed ratchet ceiling {max_allow}"
        )

    by_model = set(ratchet.get("true_by_model") or ())
    undecided: set[str] = set()
    decided: set[str] = set()
    model_alone = premise_solver(axioms)
    model_sound = model_alone.check() == z3.sat

    dependence: dict[bool, _Dependence] = {}

    def resting(expr: z3.BoolRef, reads_env: bool) -> list[str]:
        if reads_env not in dependence:
            facts_read = core_facts + env_facts if reads_env else core_facts
            dependence[reads_env] = _Dependence(w, axioms, facts_read, set(open_assumptions))
        return dependence[reads_env].of(expr)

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
        for gate, tag, expr in compiled[lid]:
            by_gate.setdefault(gate, []).append((tag, expr))

        for gate, clauses in by_gate.items():
            if model_sound:
                alone = {tag for tag, _e in clauses} - set(
                    undecided_clauses(model_alone, clauses)
                )
                result.hard_errors.extend(
                    f"PROVED_BY_MODEL: {lid}/{tag} holds by the axioms alone, so no code plays a "
                    "part; drop the axiom, or list it under true_by_model in ratchet.yaml"
                    for tag in sorted(alone)
                    if f"{lid}/{tag}" not in by_model
                )
            reads_env = any(_reads(expr, env_names) for _tag, expr in clauses)
            premises = env_premises if reads_env else core_premises
            sound = env_sound if reads_env else core_sound
            ir_tracked = core_facts + env_facts if reads_env else core_facts
            states: dict[str, tuple[str, tuple[str, ...], str]] = {}
            flow_hits: set[str] = set()
            row_detail = ""

            ext_errs = ir.extraction_errors.get((lid, gate))
            violated: list[str] = []
            if not ext_errs:
                premises.push()
                premises.add(*[expr for _tag, expr in clauses])
                consistent = premises.check() == z3.sat
                premises.pop()
                if not consistent:
                    violated, flow_hits = _violated_clauses(axioms, ir_tracked, clauses)
                    # A contradiction that no clause explains still proves none of them.
                    if not (sound and violated):
                        violated = [tag for tag, _expr in clauses]

            if ext_errs:
                row_detail = "; ".join(ext_errs)
                unmeasured = all(e.startswith(CANNOT_TELL) for e in ext_errs)
                for tag, _expr in clauses:
                    states[tag] = ("cannot_tell" if unmeasured else "violated", (), row_detail)
            elif not violated and (lid, gate) in ir.pending_gates:
                row_detail = ir.pending_gates[(lid, gate)]
                for tag, _expr in clauses:
                    states[tag] = ("not_built", (), row_detail)
            else:
                open_ones = set(undecided_clauses(premises, clauses))
                for tag, expr in clauses:
                    if tag in violated:
                        states[tag] = ("violated", (), "the facts contradict it")
                        continue
                    if tag in open_ones:
                        undecided.add(f"{lid}/{tag}")
                        states[tag] = ("cannot_tell", (), "no fact decides it")
                        continue
                    decided.add(f"{lid}/{tag}")
                    by_text = _gate_assumed_symbols(
                        w, [(tag, expr)], open_assumptions, bound_scalars, inter_deps
                    )
                    backing = sorted(set(by_text) | set(resting(expr, reads_env)))
                    if backing:
                        states[tag] = ("assumed", tuple(backing), "")
                    else:
                        live = _gate_assumed_symbols(
                            w, [(tag, expr)], ir.live_facts, bound_scalars, inter_deps
                        )
                        states[tag] = ("proved", tuple(live), "")

            result.obligations.extend(
                Obligation(
                    id=f"clause:{lid}/{tag}",
                    kind="clause",
                    state=state,
                    law=lid,
                    gate=gate,
                    rests_on=rests_on,
                    detail=detail,
                    sensor=bool(ext_errs),
                )
                for tag, (state, rests_on, detail) in states.items()
            )
            row = worst(state for state, _rests, _detail in states.values())
            # A sensor error fails the row, also when it could only say that it cannot tell.
            status: VerifyStatus = "FAIL" if ext_errs else _ROW_STATUS[row]
            # What the row rests on: its assumptions, else the live readings that proved it.
            kind = "assumed" if status == "ASSUMED" else "proved"
            rests = tuple(sorted({r for s, rs, _d in states.values() if s == kind for r in rs}))
            if status == "UNKNOWN":
                rests = tuple(
                    f"{lid}:{tag}" for tag, (s, _r, _d) in states.items() if s == "cannot_tell"
                )
            if status == "FAIL":
                text = row_detail or _build_gate_summary(lid, gate, ir, violated, sorted(flow_hits))
            elif status == "PENDING":
                text = row_detail
            elif status == "UNKNOWN":
                unknown = sorted(t for t, (s, _r, _d) in states.items() if s == "cannot_tell")
                text = f"{len(unknown)} clause(s) no fact decides {unknown}"
            elif status == "ASSUMED":
                reasons = ", ".join(f"{sym}: {open_assumptions[sym]}" for sym in rests)
                text = f"{len(rests)} assumed literal(s) [{reasons}]"
            else:
                text = ir.pass_summaries.get(
                    (lid, gate), f"{len(clauses)} clause(s) proved from the facts"
                )
            record_finding(result, gate, lid, Finding(status, text, gate=gate, rests_on=rests))

    if on_repo:  # as on main: the list holds whatever facts were passed
        listed = set(ratchet.get("undecided_clauses") or ())
        result.hard_errors.extend(open_clause_errors(listed, undecided, decided))
    _judge_requirements(result, laws, compiled, w, axioms)  # reads the formulas' states
    if root == REPO_ROOT:  # A partial test tree carries no design.
        _judge_design(
            result,
            laws,
            facts,
            w,
            [a for _n, a in axioms],
            ir,
            set(open_assumptions),
            compiled,
            design_path,
        )
    return result


def _judge_design(
    result: VerifyResult,
    laws: list[dict[str, Any]],
    facts: dict[str, Any],
    w: Any,
    axioms: list[z3.BoolRef],
    ir: RepoIR,
    still_assumed: set[str],
    compiled: Compiled,
    design_path: Path,
) -> None:
    """Check the module design against the requirements and the code, then the step lists."""
    sentences = active_sentences(laws)
    formulas = {
        f"{law_id}/{tag}": (gate, expr)
        for law_id in sentences
        if law_id in compiled
        for gate, tag, expr in compiled[law_id]
    }
    linked = {
        f"{law_id}/{link.sentence}": [full_ref(law_id, ref) for ref in link.clauses]
        for law_id, links in load_links().links.items()
        for link in links
        if link.clauses and link.sentence in sentences.get(law_id, {})
    }
    wording = {
        ref: sentences[sentence.split("/")[0]][sentence.split("/")[1]]
        for sentence, refs in linked.items()
        for ref in refs
    }
    milestones = load_milestones()
    report, design = judge_design(
        design_path=design_path,
        w=w,
        axioms=axioms,
        formulas=formulas,
        code=ir.scalar_bindings,
        bound={
            sym: ir.scalar_bindings[sym] for sym in ir.assumed_facts if sym in ir.scalar_bindings
        },
        assumed=still_assumed,
        modules_doc=load_modules(),
        steps=[str(g["id"]) for g in milestones.get("gates") or ()],
        wording=wording,
        enforced_by={str(law["id"]): list(law.get("enforced_by") or ()) for law in laws},
    )
    result.design = report
    result.hard_errors.extend(f"DESIGN: {err}" for err in [*report.errors, *report.code_gaps])
    result.obligations.extend(report.obligations)
    if design is None:
        return
    try:
        result.acceptance = load_acceptance()
    except (OSError, ValueError) as exc:
        result.hard_errors.append(f"ACCEPTANCE: {exc}")
        return
    errors, steps = check_acceptance(
        result.acceptance,
        design.covers,
        linked,
        {ref: gate for ref, (gate, _expr) in formulas.items()},
        compute_gate_ancestors(milestones),
        {o.id: o.state for o in result.obligations},
    )
    result.hard_errors.extend(f"ACCEPTANCE: {err}" for err in errors)
    result.obligations.extend(steps)


def _judge_requirements(
    result: VerifyResult, laws: list[dict[str, Any]], compiled: Compiled, w: Any, axioms: Facts
) -> None:
    """Check the sentence links and the stories, and add one obligation for each."""
    sentences = active_sentences(laws)
    clauses = {
        f"{law_id}/{tag}": expr
        for law_id in sentences
        if law_id in compiled
        for _gate, tag, expr in compiled[law_id]
    }
    links, stories = load_links(), load_stories()
    result.hard_errors.extend(
        f"REQUIREMENTS: {err}" for err in check_links(sentences, set(clauses), links)
    )
    errors, judged = judge_stories(stories, links, clauses, w, axioms)
    result.hard_errors.extend(f"REQUIREMENTS: {err}" for err in errors)
    result.obligations.extend(judged)
    states = {
        o.id.removeprefix("clause:"): o.state for o in result.obligations if o.kind == "clause"
    }
    result.obligations.extend(sentence_obligations(sentences, links, judged, stories, states))


def _violated_clauses(
    axioms: Facts, facts: Facts, clauses: list[tuple[str, z3.BoolRef]]
) -> tuple[list[str], set[str]]:
    """Name the clauses of an inconsistent row that the facts contradict, and the edges involved."""
    violated: list[str] = []
    flow_hits: set[str] = set()
    for tag, expr in clauses:
        cs = z3.Solver()
        cs.set("random_seed", 0)
        for lbl, aexpr in axioms:
            cs.assert_and_track(aexpr, lbl)
        for lbl, iexpr in facts:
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
        for lbl, expr in facts:
            solver.assert_and_track(expr, lbl)
        for tag, expr in clauses:
            solver.assert_and_track(expr, f"clause:{tag}")
        solver.check()
        violated = [
            str(c).removeprefix("clause:")
            for c in solver.unsat_core()
            if str(c).startswith("clause:")
        ]
    return violated, flow_hits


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
                if str(c).startswith(("unit_run_dep[", "unit_converge_dep[", "unit_can_damage["))
            )
            ctx_msg = ir.fail_context.get((lid, gate), "Z3 UNSAT on stack plan")
            if unit_hits:
                ctx_msg = f"{ctx_msg}; core_edges={unit_hits}"
            res.errors.append(f"{lid} [{gate}]: {ctx_msg}")

    if res.errors:
        res.status = "FAIL"
    return res
