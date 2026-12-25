"""Per-stack OpenTofu `tofu show -json` formal plan verification (#79 Slice 6)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Literal

import z3

from lib.formal.ir import EDGE_KINDS
from lib.formal.ir_artifacts import (
    STATEFUL_PROTECTED_RESOURCE_TYPES,
    STATELESS_RESOURCE_TYPES,
    validate_openbao_approle_least_privilege,
    validate_openbao_policy_least_privilege,
)
from lib.formal.ir_inventory import RepoIR, extract_flows
from lib.formal.laws import load_laws
from lib.formal.priors import load_priors
from lib.formal.registry import SPECS, build_axioms
from lib.formal.world import World, build_world
from lib.ssot import FACTS_PATH, OUT_OF_POOL_HOSTS, load_facts

PlanVerifyStatus = Literal["PASS", "FAIL", "NOT_COVERED"]

COVERED_PLAN_STACKS: dict[str, tuple[tuple[str, str], ...]] = {
    "stacks/00-foundation": (
        ("R-005", "V-M2-02"),
        ("R-019", "V-M2-10"),
        ("R-021", "V-M2-02"),
        ("R-026", "V-M2-02"),
    ),
    "stacks/15-secrets/prod": (
        ("R-011", "V-M2-01"),
        ("R-021", "V-M2-02"),
    ),
    "stacks/15-secrets/nonprod": (
        ("R-011", "V-M2-01"),
        ("R-021", "V-M2-02"),
    ),
}

_FORBIDDEN_FOUNDATION_TOKENS = (*sorted(OUT_OF_POOL_HOSTS), "Sys.Modify", "Perm.Modify")
_DESTRUCTIVE_ACTIONS = frozenset({"delete", "forget"})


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


def _iter_planned_resources(plan_json: dict[str, Any]) -> list[dict[str, Any]]:
    root_mod = ((plan_json.get("planned_values") or {}).get("root_module")) or {}
    out: list[dict[str, Any]] = []

    def _walk(mod: dict[str, Any]) -> None:
        for res in mod.get("resources") or ():
            if isinstance(res, dict):
                out.append(res)
        for child in mod.get("child_modules") or ():
            if isinstance(child, dict):
                _walk(child)

    if isinstance(root_mod, dict):
        _walk(root_mod)
    return out


def _iter_active_plan_resources(plan_json: dict[str, Any]) -> list[dict[str, Any]]:
    """Collect post-plan resource snapshots without ever echoing sensitive attribute values."""
    by_addr: dict[str, dict[str, Any]] = {}
    for res in _iter_planned_resources(plan_json):
        addr = str(res.get("address") or f"{res.get('type')}.{res.get('name')}")
        by_addr[addr] = {
            "address": addr,
            "type": str(res.get("type") or ""),
            "name": str(res.get("name") or ""),
            "index": res.get("index"),
            "values": res.get("values") if isinstance(res.get("values"), dict) else {},
        }
    for rc in plan_json.get("resource_changes") or ():
        if not isinstance(rc, dict):
            continue
        change = rc.get("change") if isinstance(rc.get("change"), dict) else {}
        actions = {str(a) for a in (change.get("actions") or ())}
        addr = str(rc.get("address") or f"{rc.get('type')}.{rc.get('name')}")
        if actions in ({"delete"}, {"forget"}):
            by_addr.pop(addr, None)
            continue
        after = change.get("after")
        if actions & {"create", "update"}:
            vals = dict(after) if isinstance(after, dict) else {}
            after_unk = change.get("after_unknown")
            if isinstance(after_unk, dict):
                for uk, uflag in after_unk.items():
                    if uflag is True:
                        vals.pop(uk, None)
            by_addr[addr] = {
                "address": addr,
                "type": str(rc.get("type") or ""),
                "name": str(rc.get("name") or ""),
                "index": rc.get("index"),
                "values": vals,
            }
        elif isinstance(after, dict) and addr not in by_addr:
            by_addr[addr] = {
                "address": addr,
                "type": str(rc.get("type") or ""),
                "name": str(rc.get("name") or ""),
                "index": rc.get("index"),
                "values": dict(after),
            }
    return list(by_addr.values())


def _is_persistent_vm(res: dict[str, Any], facts: dict[str, Any]) -> bool:
    machines = facts.get("machines") or {}
    vals = res.get("values") or {}
    vm_name = str(vals.get("name") or res.get("index") or res.get("name") or "")
    if vm_name in machines:
        return bool(machines[vm_name].get("keep"))
    return res.get("name") != "disposable"


def _extract_foundation_plan_ir(
    ir: RepoIR, plan_json: dict[str, Any], facts: dict[str, Any]
) -> None:
    b = ir.scalar_bindings
    active = _iter_active_plan_resources(plan_json)
    vms = [r for r in active if r["type"] == "proxmox_virtual_environment_vm"]

    bad_refs: list[str] = []
    for res in active:
        vals = res["values"]
        safe_meta = " ".join(
            str(x)
            for x in (
                res["address"],
                res["name"],
                res.get("index") or "",
                vals.get("name") or "",
                vals.get("pool_id") or "",
                vals.get("privileges") or "",
            )
        )
        hits = [
            t
            for t in _FORBIDDEN_FOUNDATION_TOKENS
            if re.search(rf"\b{re.escape(t)}\b", safe_meta)
        ]
        if hits:
            bad_refs.append(f"{res['address']}:{hits}")

    bad_discard: list[str] = []
    bad_onboot: list[str] = []
    bad_locks: list[str] = []
    if not vms:
        bad_onboot.append("plan defines zero proxmox_virtual_environment_vm resources")
    for vm in vms:
        addr = vm["address"]
        vals = vm["values"]
        if vals.get("on_boot") is not True:
            bad_onboot.append(f"{addr}:invalid_on_boot")
        for d in vals.get("disk") or ():
            if isinstance(d, dict) and str(d.get("discard", "")).lower() not in {"on", "true"}:
                bad_discard.append(f"{addr}:discard_disabled")
                break
        if _is_persistent_vm(vm, facts) and vals.get("protection") is not True:
            bad_locks.append(f"{addr}:invalid_protection")

    machines = facts.get("machines") or {}
    for rc in plan_json.get("resource_changes") or ():
        if not isinstance(rc, dict) or rc.get("type") != "proxmox_virtual_environment_vm":
            continue
        change = rc.get("change") if isinstance(rc.get("change"), dict) else {}
        actions = {str(a) for a in (change.get("actions") or ())}
        if not (actions & _DESTRUCTIVE_ACTIONS):
            continue
        addr = str(rc.get("address") or rc.get("name") or "vm")
        before = change.get("before") if isinstance(change.get("before"), dict) else {}
        vm_name = str(before.get("name") or rc.get("index") or rc.get("name") or "")
        is_keep = bool(machines[vm_name].get("keep")) if vm_name in machines else (
            rc.get("name") != "disposable"
        )
        if is_keep:
            bad_locks.append(f"{addr}:destructive_action({sorted(actions)})")

    b["rescue_managed_by_iac"] = bool(bad_refs)
    b["all_disks_discard_enabled"] = not bad_discard
    b["all_vms_onboot_and_ordered"] = not bad_onboot
    b["keep_vms_dual_delete_protected"] = not bad_locks
    if bad_refs:
        ir.fail_context[("R-005", "V-M2-02")] = f"foundation host-priv refs: {bad_refs}"
    if bad_discard:
        ir.fail_context[("R-026", "V-M2-02")] = f"disk discard violations: {bad_discard}"
    if bad_onboot:
        ir.fail_context[("R-019", "V-M2-10")] = f"on_boot violations: {bad_onboot}"
    if bad_locks:
        ir.fail_context[("R-021", "V-M2-02")] = f"delete-lock violations: {bad_locks}"


def _extract_secrets_plan_ir(
    ir: RepoIR, stack_rel: str, plan_json: dict[str, Any], facts: dict[str, Any]
) -> None:
    extract_flows(ir, r028_confirmed=False)
    b = ir.scalar_bindings
    b["bot_access_ai_or_prod_vault"] = False
    b["bot_access_prod_or_backup_r2"] = False
    b["staging_access_prod_or_backup_r2"] = False

    bad_locks: list[str] = []
    pol_errs: list[str] = []
    active = _iter_active_plan_resources(plan_json)
    allowed_types = STATEFUL_PROTECTED_RESOURCE_TYPES | STATELESS_RESOURCE_TYPES

    for rc in plan_json.get("resource_changes") or ():
        if not isinstance(rc, dict):
            continue
        rt = str(rc.get("type") or "")
        addr = str(rc.get("address") or f"{rt}.{rc.get('name')}")
        change = rc.get("change") if isinstance(rc.get("change"), dict) else {}
        actions = {str(a) for a in (change.get("actions") or ())}
        if rt and rt not in allowed_types:
            bad_locks.append(f"{addr}:unclassified_resource_type({rt})")
        if rt in STATEFUL_PROTECTED_RESOURCE_TYPES and (actions & _DESTRUCTIVE_ACTIONS):
            bad_locks.append(f"{addr}:destructive_action_on_stateful_secret_mount({sorted(actions)})")

    for res in active:
        rt = res["type"]
        addr = res["address"]
        if rt not in allowed_types:
            bad_locks.append(f"{addr}:unclassified_resource_type({rt})")
            continue
        if stack_rel == "stacks/15-secrets/nonprod":
            pol_errs.append(f"{addr}:nonprod_plan_declares_forbidden_{rt}")
            continue
        if rt == "vault_policy":
            vals = res["values"]
            pol_name = str(vals.get("name") or "")
            pol_hcl = vals.get("policy")
            pol_errs.extend(
                validate_openbao_policy_least_privilege(
                    pol_name, pol_hcl, addr, res["name"], facts=facts, is_plan=True
                )
            )
        elif rt == "vault_approle_auth_backend_role":
            vals = res["values"]
            pol_errs.extend(
                validate_openbao_approle_least_privilege(
                    vals.get("role_name"),
                    vals.get("token_policies"),
                    vals.get("policies"),
                    addr,
                    res["name"],
                    facts=facts,
                    is_plan=True,
                )
            )

    if stack_rel == "stacks/15-secrets/prod" and not active and not (
        plan_json.get("resource_changes") or ()
    ):
        pol_errs.append("empty 15-secrets/prod plan contains zero resources or changes")

    b["keep_vms_dual_delete_protected"] = not bad_locks
    b["staging_access_prod_vault_or_dokploy"] = bool(pol_errs)
    if bad_locks:
        ir.fail_context[("R-021", "V-M2-02")] = f"15-secrets delete-lock violations: {bad_locks}"
    if pol_errs:
        ir.fail_context[("R-011", "V-M2-01")] = f"15-secrets policy escalation: {pol_errs}"


def _bind_plan_ir(w: World, ir: RepoIR) -> list[tuple[str, z3.BoolRef]]:
    tracked: list[tuple[str, z3.BoolRef]] = []
    for sym, val in sorted(ir.scalar_bindings.items()):
        if not hasattr(w, sym):
            continue
        expr = getattr(w, sym)
        if isinstance(val, bool) and isinstance(expr, z3.BoolRef):
            tracked.append((f"plan_ir({sym}={val})", expr == z3.BoolVal(val)))
        elif isinstance(val, int) and isinstance(expr, z3.ArithRef):
            tracked.append((f"plan_ir({sym}={val})", expr == z3.IntVal(val)))
    for kind in EDGE_KINDS:
        edge_fn = getattr(w, kind)
        true_edges = ir.flow_edges_by_kind.get(kind) or {}
        for u_name in w.machine_names:
            for v_name in w.machine_names:
                if u_name == v_name:
                    continue
                u, v = w.nodes[u_name], w.nodes[v_name]
                if (u_name, v_name) in true_edges:
                    tracked.append((f"{kind}[{u_name}->{v_name}]", edge_fn(u, v)))
                else:
                    tracked.append((f"no_{kind}({u_name}->{v_name})", z3.Not(edge_fn(u, v))))
    return tracked


def verify_stack_plan(
    stack: str,
    plan_json: dict[str, Any],
    *,
    facts: dict[str, Any] | None = None,
    laws: list[dict[str, Any]] | None = None,
    priors: dict[str, Any] | None = None,
) -> StackPlanVerifyResult:
    """Verify a single stack's `tofu show -json` plan against its applicable Z3 law specs."""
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
    if norm_stack == "stacks/00-foundation":
        _extract_foundation_plan_ir(ir, plan_json, ref_facts)
    else:
        _extract_secrets_plan_ir(ir, norm_stack, plan_json, ref_facts)

    w = build_world("plan_", facts=ref_facts)
    axioms = [
        (f"ax_{i}", a) for i, a in enumerate(build_axioms(w, ref_facts, ref_priors, ref_laws))
    ]
    ir_tracked = _bind_plan_ir(w, ir)

    res = StackPlanVerifyResult(stack=norm_stack, status="PASS", applicable_gates=gates)
    for lid, gate in gates:
        spec = SPECS.get(lid)
        if spec is None:
            res.errors.append(f"{lid} [{gate}]: missing Z3 spec")
            continue
        clauses = [(tag, expr) for g, tag, expr in spec.clauses_fn(w) if g == gate]
        solver = z3.Solver()
        solver.set("random_seed", 0)
        for lbl, expr in axioms:
            solver.assert_and_track(expr, lbl)
        for lbl, expr in ir_tracked:
            solver.assert_and_track(expr, lbl)
        for tag, expr in clauses:
            solver.assert_and_track(expr, f"clause:{tag}")
        if solver.check() == z3.sat:
            res.passed_gates.append(f"{lid} [{gate}]: Z3 SAT ({len(clauses)} plan clause(s))")
        else:
            ctx_msg = ir.fail_context.get((lid, gate), "Z3 UNSAT on stack plan")
            res.errors.append(f"{lid} [{gate}]: {ctx_msg}")

    if res.errors:
        res.status = "FAIL"
    return res
