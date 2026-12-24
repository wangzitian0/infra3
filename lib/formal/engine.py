"""Law loading, graph/clause/coupling checks, Gate A solver, and tri-state Gate B runner."""

from __future__ import annotations

import re
from collections import deque
from dataclasses import fields
from pathlib import Path
from typing import Any

import yaml
import z3

from lib.formal.faults import prove_fault_survival
from lib.formal.priors import known_prior_refs, load_priors, validate_priors
from lib.formal.registry import (
    CLAUSE_SPECS,
    GATE_B_CHECKS,
    PREDICATES,
    parse_codeowners_owners,
    record_gate_finding,
)
from lib.formal.world import (
    CODEOWNERS_PATH,
    CONFIRMED_PATH,
    PROPOSALS_PATH,
    RATCHET_PATH,
    VALID_STATUSES,
    GateAResult,
    GateBResult,
    PredicateFn,
    RepoCheckContext,
    SymbolicWorld,
    build_world,
    domain_axioms,
)
from lib.ssot import PRODUCTION_PATH, REPO_ROOT

_MOD_ID_RE = re.compile(r"^MOD-0[1-8]\Z")
_GATE_B_ORDER = (
    "R-001",
    "R-002",
    "R-003",
    "R-004",
    "R-010",
    "R-012",
    "R-017",
    "R-018",
    "R-005",
    "R-007",
    "R-011",
    "R-013",
    "R-014",
    "R-019",
    "R-021",
    "R-023",
    "R-024",
    "R-026",
)


def load_confirmed_laws(path: Path = CONFIRMED_PATH) -> list[dict[str, Any]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("laws"), list):
        raise ValueError(f"{path} must contain a top-level 'laws' list")
    return data["laws"]


def load_proposals(path: Path = PROPOSALS_PATH) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("proposals"), list):
        raise ValueError(f"{path} must contain a top-level 'proposals' list")
    return data["proposals"]


def load_laws(
    confirmed_path: Path = CONFIRMED_PATH,
    proposals_path: Path = PROPOSALS_PATH,
) -> list[dict[str, Any]]:
    return [*load_confirmed_laws(confirmed_path), *load_proposals(proposals_path)]


def load_ratchet(path: Path = RATCHET_PATH) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must be a YAML mapping")
    return {
        "ratcheted_gates": list(data.get("ratcheted_gates") or ()),
        "pending_gates": list(data.get("pending_gates") or ()),
    }


def _collect_symbol_names(exprs: list[z3.ExprRef]) -> set[str]:
    names: set[str] = set()
    visited: set[int] = set()
    stack = list(exprs)
    while stack:
        cur = stack.pop()
        eid = cur.get_id()
        if eid in visited:
            continue
        visited.add(eid)
        if z3.is_const(cur) and cur.decl().kind() == z3.Z3_OP_UNINTERPRETED:
            names.add(cur.decl().name())
        else:
            stack.extend(cur.children())
    return names


def validate_clause_coverage(
    laws: list[dict[str, Any]],
    clause_specs: dict[str, tuple[Any, ...]] | None = None,
) -> list[str]:
    """Verify Confirmed/Deprecated/Deprecated-Pending laws map all 1..k clauses."""
    specs_map = clause_specs if clause_specs is not None else CLAUSE_SPECS
    errors: list[str] = []
    for law in laws:
        if law.get("status") not in {"Confirmed", "Deprecated", "Deprecated-Pending"}:
            continue
        lid = str(law.get("id", ""))
        clauses = law.get("clauses") or ()
        expected = set(range(1, len(clauses) + 1))
        specs = specs_map.get(lid)
        if specs is None:
            errors.append(f"{lid}: missing CLAUSE_SPECS registration")
            continue
        actual = [s.clause for s in specs]
        if len(actual) != len(set(actual)) or set(actual) != expected:
            errors.append(
                f"{lid}: CLAUSE_SPECS indices {sorted(actual)} do not match 1..{len(clauses)}"
            )
    return errors


def validate_world_coupling(
    extra_predicates: dict[str, PredicateFn] | None = None,
    facts: dict[str, Any] | None = None,
    priors: dict[str, Any] | None = None,
) -> list[str]:
    """Verify every SymbolicWorld symbol is referenced by at least one predicate or axiom."""
    w = build_world()
    all_preds = dict(PREDICATES)
    if extra_predicates:
        all_preds.update(extra_predicates)
    exprs: list[z3.ExprRef] = list(domain_axioms(w, facts=facts, priors=priors))
    for fn in all_preds.values():
        exprs.append(fn(w))
    referenced = _collect_symbol_names(exprs)
    declared = {f.name for f in fields(SymbolicWorld)}
    orphans = sorted(declared - referenced)
    if orphans:
        return [f"unreferenced SymbolicWorld symbols: {orphans}"]
    return []


def validate_law_graph(
    laws: list[dict[str, Any]],
    extra_predicates: dict[str, PredicateFn] | None = None,
    facts: dict[str, Any] | None = None,
    priors: dict[str, Any] | None = None,
) -> list[str]:
    """Validate IDs, statuses, predicates, acyclic depends_on, refs, modules, and coupling."""
    ref_priors = priors if priors is not None else load_priors()
    valid_prior_refs = known_prior_refs(ref_priors)
    known_preds = set(PREDICATES)
    if extra_predicates:
        known_preds.update(extra_predicates)
    errors: list[str] = validate_priors(ref_priors)
    by_id: dict[str, dict[str, Any]] = {}
    for law in laws:
        lid = str(law.get("id", "")).strip()
        if not lid:
            errors.append("law entry missing id")
            continue
        if lid in by_id:
            errors.append(f"duplicate law id {lid!r}")
            continue
        by_id[lid] = law
        status = law.get("status")
        if status not in VALID_STATUSES:
            errors.append(f"{lid}: invalid status {status!r}")
        pred = law.get("predicate")
        if status == "Proposal":
            if pred is not None and pred not in known_preds:
                errors.append(f"{lid}: unknown predicate {pred!r}")
        elif pred not in known_preds:
            errors.append(f"{lid}: unknown predicate {pred!r}")
        for pref in law.get("prior_refs") or ():
            if pref not in valid_prior_refs:
                errors.append(f"{lid}: unknown prior_ref {pref!r}")
        for src in law.get("sources") or ():
            if not isinstance(src, str) or not src.startswith("https://"):
                errors.append(f"{lid}: source URL must start with https:// (got {src!r})")
        for mod in law.get("enforced_by") or ():
            if not isinstance(mod, str) or not _MOD_ID_RE.match(mod):
                errors.append(f"{lid}: invalid enforced_by module id {mod!r}")

    for lid, law in by_id.items():
        for dep in law.get("depends_on") or ():
            if dep not in by_id:
                errors.append(f"{lid}: dangling depends_on reference {dep!r}")
        status = law.get("status")
        sup = law.get("superseded_by")
        if status in {"Deprecated", "Deprecated-Pending"}:
            if not isinstance(sup, str) or sup not in by_id:
                errors.append(f"{lid}: deprecated law must declare valid superseded_by ref")
        elif sup is not None and (not isinstance(sup, str) or sup not in by_id):
            errors.append(f"{lid}: invalid superseded_by reference {sup!r}")

    white, gray, black = 0, 1, 2
    color = {lid: white for lid in by_id}

    def dfs(node: str) -> None:
        color[node] = gray
        for dep in by_id[node].get("depends_on") or ():
            if dep not in color:
                continue
            if color[dep] == gray:
                errors.append(f"dependency cycle involving {node} -> {dep}")
            elif color[dep] == white:
                dfs(dep)
        color[node] = black

    for lid in by_id:
        if color[lid] == white:
            dfs(lid)

    errors.extend(validate_clause_coverage(laws))
    errors.extend(
        validate_world_coupling(
            extra_predicates=extra_predicates,
            facts=facts,
            priors=ref_priors,
        )
    )
    return errors


def compute_impact(
    laws: list[dict[str, Any]], target_id: str
) -> tuple[list[str], list[str], list[str]]:
    """Compute 3-hop impact closure (R_delta, MOD_delta, V_delta) for a law change."""
    by_id = {law["id"]: law for law in laws}
    if target_id not in by_id:
        raise KeyError(f"unknown law id {target_id!r}")

    dependents: dict[str, list[str]] = {lid: [] for lid in by_id}
    for law in laws:
        for dep in law.get("depends_on") or ():
            if dep in dependents:
                dependents[dep].append(law["id"])

    seen = {target_id}
    q: deque[str] = deque([target_id])
    while q:
        cur = q.popleft()
        for nxt in sorted(dependents[cur]):
            if nxt not in seen:
                seen.add(nxt)
                q.append(nxt)

    r_delta = sorted(seen)
    mods: set[str] = set()
    gates: set[str] = set()
    for lid in r_delta:
        mods.update(by_id[lid].get("enforced_by") or ())
        gate = by_id[lid].get("ratchet_at")
        if gate:
            gates.add(str(gate))
    return r_delta, sorted(mods), sorted(gates)


def _model_witness(model: z3.ModelRef, keys: list[z3.ExprRef]) -> dict[str, str]:
    return {str(k): str(model.evaluate(k, model_completion=True)) for k in keys}


def check_laws(
    laws: list[dict[str, Any]],
    proposal_predicates: dict[str, PredicateFn] | None = None,
    facts: dict[str, Any] | None = None,
    priors: dict[str, Any] | None = None,
) -> GateAResult:
    """Gate A: enforce consistency, non-redundancy, and universal fault-survival proofs."""
    ref_priors = priors if priors is not None else load_priors()
    all_preds = dict(PREDICATES)
    if proposal_predicates:
        all_preds.update(proposal_predicates)

    graph_errors = validate_law_graph(
        laws,
        extra_predicates=proposal_predicates,
        facts=facts,
        priors=ref_priors,
    )
    if graph_errors:
        return GateAResult(consistent=False, errors=graph_errors)

    w = build_world()
    axioms = domain_axioms(w, facts=facts, priors=ref_priors)
    confirmed = [law for law in laws if law["status"] == "Confirmed"]
    proposals = [law for law in laws if law["status"] == "Proposal"]
    dep_pending = [law for law in laws if law["status"] == "Deprecated-Pending"]

    solver = z3.Solver()
    for idx, ax in enumerate(axioms):
        solver.assert_and_track(ax, f"axiom_{idx}")
    for law in confirmed:
        solver.assert_and_track(all_preds[law["predicate"]](w), law["id"])

    if solver.check() != z3.sat:
        core = sorted(str(c) for c in solver.unsat_core())
        return GateAResult(
            consistent=False,
            unsat_core=core,
            errors=[f"Confirmed laws are contradictory (unsat_core={core})"],
        )

    result = GateAResult(consistent=True)
    probe_vars = [
        w.owner_cred_on_any_machine,
        w.ai_holds_infra_custody,
        w.bot_access_ai_or_prod_vault,
        w.owner_can_self_merge,
        w.mitigation_saved_c_hr,
        w.rescue_via_cf,
        w.rescue_via_ts,
        w.ts_node_count,
        w.host_rollback_timer_minutes,
        w.inbound_wan_port_count,
        w.pool_outbound_tcp25_allowed,
        w.bot_reaches_openbao_or_dokploy_multihop,
        w.names_bijective,
        w.single_editable_facts_source,
        w.daily_op_cli_calls,
        w.secrets_tmpfs_only,
        w.actions_sha_pinned,
        w.ai_can_weaken_own_gate,
        w.unapproved_main_facts_read,
        w.prod_uses_train_tag_and_dual_approval,
        w.total_min_ram_gb,
        w.total_max_ram_gb,
        w.all_disks_discard_enabled,
        w.bot_snapshot_rollback_sec,
        w.all_vms_onboot_and_ordered,
        w.worm_retention_days,
        w.code_same_error_retry_max,
        w.bot_sandbox_installs_tailscale,
    ]

    for law in confirmed:
        lid = law["id"]
        sub = z3.Solver()
        for ax in axioms:
            sub.add(ax)
        for other in confirmed:
            if other["id"] != lid:
                sub.add(all_preds[other["predicate"]](w))
        sub.add(z3.Not(all_preds[law["predicate"]](w)))
        chk = sub.check()
        if chk == z3.sat:
            result.redundancy[lid] = {
                "non_redundant": True,
                "omission_witness": _model_witness(sub.model(), probe_vars),
            }
        else:
            result.redundancy[lid] = {"non_redundant": False, "omission_witness": {}}
            result.errors.append(f"{lid}: redundant law already implied by other Confirmed laws")

    result.fault_proofs = prove_fault_survival(laws, facts=facts, priors=ref_priors)
    for tid, info in result.fault_proofs.items():
        if not info["proven"]:
            detail = (
                f"dead_weight_laws={info['dead_weight_laws']}"
                if info.get("dead_weight_laws")
                else f"vacuous={info['vacuous']} counterexample={info['counterexample']}"
            )
            if info["advisory"]:
                result.advisory_notices.append(f"Advisory fault theorem {tid} failed: {detail}")
            else:
                result.errors.append(f"Fault theorem {tid} NOT proven ({detail})")

    for law in dep_pending:
        result.advisory_notices.append(
            f"Deprecated-Pending law {law['id']} awaits retirement verification "
            + f"(superseded_by={law.get('superseded_by')})"
        )

    for prop in proposals:
        pid = prop["id"]
        pred_name = prop.get("predicate")
        if pred_name is None:
            result.proposal_checks[pid] = {
                "mode": "text_only",
                "consistent": None,
                "non_redundant": None,
                "advisory_conflicts": [],
            }
            result.advisory_notices.append(f"Proposal {pid}: text-only draft (no Z3 predicate yet)")
            continue

        ps = z3.Solver()
        for idx, ax in enumerate(axioms):
            ps.assert_and_track(ax, f"axiom_{idx}")
        for law in confirmed:
            ps.assert_and_track(all_preds[law["predicate"]](w), law["id"])
        ps.assert_and_track(all_preds[pred_name](w), pid)
        if ps.check() != z3.sat:
            core = sorted(str(c) for c in ps.unsat_core())
            result.proposal_checks[pid] = {
                "mode": "advisory",
                "consistent": False,
                "non_redundant": None,
                "advisory_conflicts": core,
            }
            result.advisory_notices.append(
                f"Proposal {pid} conflicts with Confirmed laws {core} "
                + "(advisory only; deprecate conflicting laws before ratifying)"
            )
            continue

        red = z3.Solver()
        for ax in axioms:
            red.add(ax)
        for law in confirmed:
            red.add(all_preds[law["predicate"]](w))
        red.add(z3.Not(all_preds[pred_name](w)))
        non_redundant = red.check() == z3.sat
        result.proposal_checks[pid] = {
            "mode": "advisory",
            "consistent": True,
            "non_redundant": non_redundant,
            "advisory_conflicts": [],
        }
        if not non_redundant:
            result.advisory_notices.append(
                f"Proposal {pid} is already implied by Confirmed laws (advisory redundancy notice)"
            )

    return result


def check_repo(
    facts: dict[str, Any],
    laws: list[dict[str, Any]],
    ratchet: dict[str, Any],
    codeowners_path: Path = CODEOWNERS_PATH,
    production_path: Path = PRODUCTION_PATH,
    root: Path = REPO_ROOT,
    priors: dict[str, Any] | None = None,
) -> GateBResult:
    """Gate B: run tri-state repo checks (FAIL always blocks; PENDING blocks once ratcheted)."""
    ref_priors = priors if priors is not None else load_priors()
    ratcheted = set(ratchet.get("ratcheted_gates") or ())
    by_id = {law["id"]: law for law in laws}
    co_owners = parse_codeowners_owners(codeowners_path)
    ctx = RepoCheckContext(
        facts=facts,
        priors=ref_priors,
        laws_by_id=by_id,
        ratcheted=ratcheted,
        codeowners_paths=set(co_owners),
        codeowners_owners=co_owners,
        production_path=production_path,
        root=root,
    )
    result = GateBResult()

    ordered_ids: list[str] = [lid for lid in _GATE_B_ORDER if lid in GATE_B_CHECKS and lid in by_id]
    for law in laws:
        lid = law["id"]
        if lid in GATE_B_CHECKS and lid not in ordered_ids:
            ordered_ids.append(lid)

    for lid in ordered_ids:
        default_gate = str(by_id[lid].get("ratchet_at") or "")
        for finding in GATE_B_CHECKS[lid](ctx):
            record_gate_finding(result, ratcheted, default_gate, lid, finding)

    for law in laws:
        if law.get("status") != "Confirmed":
            continue
        lid = law["id"]
        gate = str(law.get("ratchet_at") or "")
        specs = CLAUSE_SPECS.get(lid) or ()
        all_policy = bool(specs) and all(s.surface == "policy_axiom" for s in specs)
        if gate in ratcheted and lid not in GATE_B_CHECKS and not all_policy:
            result.hard_errors.append(
                f"{lid} [{gate}]: ratcheted Confirmed law missing Gate B repo check"
            )

    return result
