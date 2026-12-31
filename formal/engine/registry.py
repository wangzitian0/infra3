"""Locked Stage 2 registration hub, RepoIR container, and untracked-literal detector."""

from __future__ import annotations

import ast
import hashlib
import importlib
import sys
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

import z3

from formal.engine.env_kinds import ENV_EDGE_KINDS, ENV_VAR_KINDS
from formal.engine.paths import REPO_ROOT, load_facts
from formal.engine.priors import load_priors

if TYPE_CHECKING:
    from formal.model.world import World

AxiomFn = Callable[[Any, dict[str, Any], dict[str, Any], list[dict[str, Any]]], list[z3.BoolRef]]
PredicateFn = Callable[[Any], z3.BoolRef]
SpecClauseFn = Callable[[Any], list[tuple[str, str, z3.BoolRef]]]
TheoremFn = Callable[
    [list[dict[str, Any]], dict[str, Any], dict[str, Any], z3.Context | None],
    dict[str, dict[str, Any]],
]

EDGE_KINDS = (
    "ssh_edge",
    "any_flow_edge",
    "prod_s3_edge",
    "bao_edge",
    "ctrl_edge",
    "non_telemetry_data_edge",
)
UNIT_EDGE_KINDS = (
    "unit_run_dep",
    "unit_converge_dep",
    "unit_can_damage",
)
_UNSET = object()


@dataclass(frozen=True)
class SpecEntry:
    """Single source of truth binding one law ID to its gate-tagged Z3 clauses."""

    law_id: str
    predicate_name: str
    clauses_fn: SpecClauseFn


@dataclass
class RepoIR:
    """Strongly-typed repository fact snapshot fed directly into Z3 World bindings."""

    facts: dict[str, Any]
    priors: dict[str, Any]
    scalar_bindings: dict[str, bool | int] = field(default_factory=dict)
    assumed_facts: dict[str, str] = field(default_factory=dict)
    proxy_facts: set[str] = field(default_factory=set)
    live_facts: dict[str, str] = field(default_factory=dict)
    flow_edges_by_kind: dict[str, dict[tuple[str, str], str]] = field(
        default_factory=lambda: {k: {} for k in EDGE_KINDS}
    )
    unit_edges_by_kind: dict[str, dict[tuple[str, str], str]] = field(
        default_factory=lambda: {k: {} for k in UNIT_EDGE_KINDS}
    )
    env_extracted: bool = False  # the env graph was extracted (an empty graph is still bound)
    env_boundaries: tuple[str, ...] = ()
    env_vars: tuple[str, ...] = ()
    env_edges_by_kind: dict[str, dict[tuple[str, ...], str]] = field(
        default_factory=lambda: {k: {} for k in (*ENV_EDGE_KINDS, *ENV_VAR_KINDS)}
    )
    pending_gates: dict[tuple[str, str], str] = field(default_factory=dict)
    extraction_errors: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    pass_summaries: dict[tuple[str, str], str] = field(default_factory=dict)
    fail_context: dict[tuple[str, str], str] = field(default_factory=dict)

    def assume(self, symbol: str, value: bool | int, reason: str) -> None:
        """Bind a placeholder literal explicitly as ASSUMED (never silently reported as PASS)."""
        if not reason.strip():
            raise ValueError(f"assumed literal {symbol!r} requires a non-empty reason")
        self.scalar_bindings[symbol] = value
        self.assumed_facts[symbol] = reason.strip()

    def proxy(self, symbol: str, value: bool | int, reason: str) -> None:
        """Bind a value computed from something weaker than the law asks for (also ASSUMED)."""
        self.assume(symbol, value, reason)
        self.proxy_facts.add(symbol)


def record_ir_error(ir: RepoIR, law_id: str, gate: str, msg: str) -> None:
    ir.extraction_errors.setdefault((law_id, gate), []).append(msg)


def _eval_const_expr(node: ast.AST) -> Any:
    """Return constant bool/int/str value if node is compile-time constant, else _UNSET."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.UnaryOp):
        sub = _eval_const_expr(node.operand)
        if sub is _UNSET:
            return _UNSET
        if isinstance(node.op, ast.Not):
            return not sub
        if isinstance(node.op, ast.USub) and isinstance(sub, (int, float)):
            return -sub
        if isinstance(node.op, ast.UAdd) and isinstance(sub, (int, float)):
            return +sub
    if isinstance(node, ast.BoolOp):
        vals = [_eval_const_expr(v) for v in node.values]
        if any(v is _UNSET for v in vals):
            return _UNSET
        return all(vals) if isinstance(node.op, ast.And) else any(vals)
    if isinstance(node, ast.IfExp):
        b1 = _eval_const_expr(node.body)
        b2 = _eval_const_expr(node.orelse)
        if b1 is not _UNSET and b2 is not _UNSET and b1 == b2 and type(b1) is type(b2):
            return b1
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in {"bool", "int"}
        and len(node.args) == 1
        and not node.keywords
    ):
        arg = _eval_const_expr(node.args[0])
        if arg is not _UNSET:
            return bool(arg) if node.func.id == "bool" else int(arg)
    return _UNSET


def _is_bindings_container(node: ast.AST) -> bool:
    return (isinstance(node, ast.Name) and node.id in {"b", "scalar_bindings"}) or (
        isinstance(node, ast.Attribute) and node.attr == "scalar_bindings"
    )


def detect_untracked_ir_literals(
    paths: tuple[Path, ...] | None = None,
) -> list[str]:
    """Fail closed if a constant literal binding in an extractor file bypasses RepoIR.assume()."""
    targets = paths
    shadows: list[str] = []
    if targets is None:
        # Extractors live in formal/model and, since #496 started to move them out, in lib.
        roots = (REPO_ROOT / "formal" / "model", REPO_ROOT / "lib")
        targets = tuple(path for root in roots for path in sorted(root.rglob("*.py")))
        shadows = _shadowed_modules(targets)
    if not targets:
        return ["literal-binding scan found no Python files to check"]
    key = tuple(
        (str(p.resolve()), hashlib.sha256(p.read_bytes()).hexdigest()) for p in targets
    )
    return shadows + list(_detect_untracked_ir_literals_cached(key))


def _shadowed_modules(modules: tuple[Path, ...]) -> list[str]:
    """A package or an extension module beside a module of its name is imported in its place."""
    return [
        f"{module.parent.name}/{module.name}: a package or extension module takes its place"
        for module in modules
        if module.name != "__init__.py"
        and (
            any(module.with_suffix("").glob("__init__.*"))
            or any(module.parent.glob(f"{module.stem}.*so"))
        )
    ]


@lru_cache(maxsize=16)
def _detect_untracked_ir_literals_cached(
    key: tuple[tuple[str, str], ...],
) -> tuple[str, ...]:
    targets = tuple(Path(path_str) for path_str, _digest in key)
    errs: list[str] = []
    for p in targets:
        assigns: dict[str, list[tuple[str, int, Any]]] = {}
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=p.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if _is_bindings_container(node.func.value) and node.func.attr in {
                    "update",
                    "setdefault",
                }:
                    errs.append(
                        f"{p.name}:{node.lineno}: forbidden {node.func.attr}() on scalar_bindings"
                    )
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Subscript):
                if _is_bindings_container(node.target.value):
                    errs.append(
                        f"{p.name}:{node.lineno}: forbidden annotated assignment on scalar_bindings"
                    )
            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Subscript) and _is_bindings_container(tgt.value):
                        if isinstance(tgt.slice, ast.Constant) and isinstance(
                            tgt.slice.value, str
                        ):
                            cval = _eval_const_expr(node.value)
                            assigns.setdefault(tgt.slice.value, []).append(
                                (p.name, node.lineno, cval)
                            )
                        else:
                            cval = _eval_const_expr(node.value)
                            if cval is not _UNSET:
                                errs.append(
                                    f"{p.name}:{node.lineno}: dynamic subscript key "
                                    "assigning constant literal on scalar_bindings"
                                )
            if isinstance(node, ast.FunctionDef) and node.name.startswith("extract_"):
                ret_keys: dict[str, list[tuple[int, Any]]] = {}
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Return) and isinstance(sub.value, ast.Dict):
                        for k_node, v_node in zip(sub.value.keys, sub.value.values, strict=True):
                            if (
                                isinstance(k_node, ast.Constant)
                                and isinstance(k_node.value, str)
                                and k_node.value != "present"
                            ):
                                ret_keys.setdefault(k_node.value, []).append(
                                    (sub.lineno, _eval_const_expr(v_node))
                                )
                for key_name, entries in sorted(ret_keys.items()):
                    if all(val is not _UNSET for _, val in entries):
                        distinct = {(type(val), val) for _, val in entries}
                        if len(distinct) == 1 and isinstance(entries[0][1], (bool, int)):
                            errs.append(
                                f"{p.name}:{entries[0][0]}: untracked constant key {key_name!r} "
                                f"in {node.name}(); use ir.assume()"
                            )
        for sym, locs in sorted(assigns.items()):
            if all(cval is not _UNSET for _, _, cval in locs):
                distinct = {(type(cval), cval) for _, _, cval in locs}
                if len(distinct) == 1:
                    fname, lineno, _ = locs[0]
                    errs.append(
                        f"{fname}:{lineno}: untracked literal binding b[{sym!r}]; "
                        "use ir.assume(symbol, value, reason)"
                    )
    return tuple(errs)


def collect_symbol_names(exprs: list[z3.ExprRef]) -> set[str]:
    """Collect all uninterpreted Z3 constant and graph relation names referenced by exprs."""
    names: set[str] = set()
    visited: set[int] = set()
    stack = list(exprs)
    while stack:
        cur = stack.pop()
        eid = cur.get_id()
        if eid in visited:
            continue
        visited.add(eid)
        if z3.is_quantifier(cur):
            stack.append(cur.body())
            continue
        if z3.is_var(cur):
            continue
        decl = cur.decl()
        if decl.kind() == z3.Z3_OP_UNINTERPRETED:
            names.add(decl.name())
        stack.extend(cur.children())
    return names


AXIOMS: list[AxiomFn] = []
PREDICATES: dict[str, PredicateFn] = {}
SPECS: dict[str, SpecEntry] = {}
THEOREMS: list[TheoremFn] = []


def ensure_formal_registered() -> None:
    """Register unlocked domain axioms, release-train specs, and law specs once."""
    for mod_name in ("formal.model.axioms", "formal.model.domains", "formal.model.specs"):
        if mod_name not in sys.modules:
            importlib.import_module(mod_name)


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
    ensure_formal_registered()
    ref_facts = facts if facts is not None else load_facts()
    ref_priors = priors if priors is not None else load_priors()
    ref_laws = laws if laws is not None else []
    axioms: list[z3.BoolRef] = []
    for builder in AXIOMS:
        axioms.extend(builder(w, ref_facts, ref_priors, ref_laws))
    return axioms
