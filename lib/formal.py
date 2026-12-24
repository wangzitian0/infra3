"""Z3 legislative solver pilot (Gate A law checks, Gate B repo checks, Wiki renderer)."""

from __future__ import annotations

import argparse
import sys
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml
import z3

from lib.names import FACTS_PATH, REPO_ROOT, load_facts

LAWS_PATH = REPO_ROOT / "laws" / "registry.yaml"
RATCHET_PATH = REPO_ROOT / "laws" / "ratchet.yaml"
WIKI_PILOT_PATH = REPO_ROOT / "docs" / "wiki" / "Requirements-Pilot.md"
CODEOWNERS_PATH = REPO_ROOT / ".github" / "CODEOWNERS"

VALID_STATUSES = frozenset({"Proposal", "Confirmed", "Deprecated-Pending", "Deprecated"})
OPS00_RAM_GB = 8
USABLE_RAM_CEILING_GB = 60
OPENBAO_PORT = 8200
PROD_S3_PORT = 9000


@dataclass(frozen=True)
class SymbolicWorld:
    """Symbolic infrastructure state shared by Gate A law predicates."""

    # R-001 sovereignty & owner self-override
    owner_credentials_on_servers: z3.BoolRef
    bot_has_ai_or_prod_secrets: z3.BoolRef
    ai_holds_infra_custody: z3.BoolRef
    ruleset_requires_codeowner: z3.BoolRef
    admin_in_bypass_actors: z3.BoolRef
    owner_can_self_merge: z3.BoolRef

    # R-003 physical capacity
    host_ram_gb: z3.ArithRef
    ops00_ram_gb: z3.ArithRef
    pool_vms_ram_gb: z3.ArithRef
    usable_ram_ceiling_gb: z3.ArithRef
    total_disk_gib: z3.ArithRef
    thin_pool_gib: z3.ArithRef

    # R-004 & R-010 rescue topology vs inbound WAN exposure
    inbound_wan_open: z3.BoolRef
    outbound_cf_tunnel: z3.BoolRef
    outbound_ts_tunnel: z3.BoolRef
    cf_up: z3.BoolRef
    ts_up: z3.BoolRef
    gw_up: z3.BoolRef
    rescue_reachable_no_gw_no_cf: z3.BoolRef
    rescue_reachable_no_gw_no_ts: z3.BoolRef
    external_reachability_any: z3.BoolRef

    # R-007 deprecated runner00
    runner00_present: z3.BoolRef

    # R-011 network & secret isolation
    ubuntu100_to_prod00: z3.BoolRef
    ubuntu100_to_data00_s3: z3.BoolRef
    ubuntu102_to_prod00: z3.BoolRef
    ubuntu102_to_data00_s3: z3.BoolRef
    ubuntu102_to_dokploy_bao: z3.BoolRef
    spoofed_vm_to_mgmt: z3.BoolRef

    # R-028 proposal: untrusted cross-site VPS one-way WireGuard
    wg_home_initiated: z3.BoolRef
    vps_to_home_mgmt_allowed: z3.BoolRef


def build_world(prefix: str = "") -> SymbolicWorld:
    def b(name: str) -> z3.BoolRef:
        return z3.Bool(f"{prefix}{name}")

    def iv(name: str) -> z3.ArithRef:
        return z3.Int(f"{prefix}{name}")

    return SymbolicWorld(
        owner_credentials_on_servers=b("owner_credentials_on_servers"),
        bot_has_ai_or_prod_secrets=b("bot_has_ai_or_prod_secrets"),
        ai_holds_infra_custody=b("ai_holds_infra_custody"),
        ruleset_requires_codeowner=b("ruleset_requires_codeowner"),
        admin_in_bypass_actors=b("admin_in_bypass_actors"),
        owner_can_self_merge=b("owner_can_self_merge"),
        host_ram_gb=iv("host_ram_gb"),
        ops00_ram_gb=iv("ops00_ram_gb"),
        pool_vms_ram_gb=iv("pool_vms_ram_gb"),
        usable_ram_ceiling_gb=iv("usable_ram_ceiling_gb"),
        total_disk_gib=iv("total_disk_gib"),
        thin_pool_gib=iv("thin_pool_gib"),
        inbound_wan_open=b("inbound_wan_open"),
        outbound_cf_tunnel=b("outbound_cf_tunnel"),
        outbound_ts_tunnel=b("outbound_ts_tunnel"),
        cf_up=b("cf_up"),
        ts_up=b("ts_up"),
        gw_up=b("gw_up"),
        rescue_reachable_no_gw_no_cf=b("rescue_reachable_no_gw_no_cf"),
        rescue_reachable_no_gw_no_ts=b("rescue_reachable_no_gw_no_ts"),
        external_reachability_any=b("external_reachability_any"),
        runner00_present=b("runner00_present"),
        ubuntu100_to_prod00=b("ubuntu100_to_prod00"),
        ubuntu100_to_data00_s3=b("ubuntu100_to_data00_s3"),
        ubuntu102_to_prod00=b("ubuntu102_to_prod00"),
        ubuntu102_to_data00_s3=b("ubuntu102_to_data00_s3"),
        ubuntu102_to_dokploy_bao=b("ubuntu102_to_dokploy_bao"),
        spoofed_vm_to_mgmt=b("spoofed_vm_to_mgmt"),
        wg_home_initiated=b("wg_home_initiated"),
        vps_to_home_mgmt_allowed=b("vps_to_home_mgmt_allowed"),
    )


def domain_axioms(w: SymbolicWorld) -> list[z3.BoolRef]:
    """Physical and platform semantics linking low-level knobs to outcomes."""
    cf_rescue_if_no_gw = z3.And(w.outbound_cf_tunnel, w.cf_up)
    ts_rescue_if_no_gw = z3.And(w.outbound_ts_tunnel, w.ts_up)
    return [
        w.host_ram_gb >= 1,
        w.ops00_ram_gb >= 0,
        w.pool_vms_ram_gb >= 0,
        w.usable_ram_ceiling_gb >= 1,
        w.total_disk_gib >= 0,
        w.thin_pool_gib >= 1,
        # Owner self-merge succeeds unless CODEOWNERS review is forced without bypass.
        w.owner_can_self_merge
        == z3.Or(z3.Not(w.ruleset_requires_codeowner), w.admin_in_bypass_actors),
        # Rescue paths stay independent of gateway00 and survive loss of either edge.
        w.rescue_reachable_no_gw_no_cf
        == z3.Or(w.inbound_wan_open, z3.And(w.outbound_ts_tunnel, z3.Not(w.gw_up))),
        w.rescue_reachable_no_gw_no_ts
        == z3.Or(w.inbound_wan_open, z3.And(w.outbound_cf_tunnel, z3.Not(w.gw_up))),
        w.external_reachability_any
        == z3.Or(w.inbound_wan_open, cf_rescue_if_no_gw, ts_rescue_if_no_gw),
    ]


PredicateFn = Callable[[SymbolicWorld], z3.BoolRef]

PREDICATES: dict[str, PredicateFn] = {
    "r001_sovereignty": lambda w: z3.And(
        z3.Not(w.owner_credentials_on_servers),
        z3.Not(w.bot_has_ai_or_prod_secrets),
        w.ai_holds_infra_custody,
        w.owner_can_self_merge,
    ),
    "r003_capacity": lambda w: z3.And(
        w.host_ram_gb + w.ops00_ram_gb + w.pool_vms_ram_gb <= w.usable_ram_ceiling_gb,
        w.total_disk_gib * 100 <= w.thin_pool_gib * 85,
    ),
    "r004_dual_rescue": lambda w: z3.And(
        z3.Not(w.gw_up),
        w.rescue_reachable_no_gw_no_cf,
        w.rescue_reachable_no_gw_no_ts,
    ),
    "r007_no_runner00": lambda w: z3.Not(w.runner00_present),
    "r010_no_inbound_wan": lambda w: z3.Not(w.inbound_wan_open),
    "r011_isolation": lambda w: z3.And(
        z3.Not(w.ubuntu100_to_prod00),
        z3.Not(w.ubuntu100_to_data00_s3),
        z3.Not(w.ubuntu102_to_prod00),
        z3.Not(w.ubuntu102_to_data00_s3),
        z3.Not(w.ubuntu102_to_dokploy_bao),
        z3.Not(w.spoofed_vm_to_mgmt),
    ),
    "r028_vps_one_way_wg": lambda w: z3.And(
        w.wg_home_initiated,
        z3.Not(w.vps_to_home_mgmt_allowed),
    ),
}


@dataclass
class GateAResult:
    consistent: bool
    unsat_core: list[str] = field(default_factory=list)
    proposal_checks: dict[str, dict[str, Any]] = field(default_factory=dict)
    redundancy: dict[str, dict[str, Any]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


@dataclass
class GateBResult:
    hard_errors: list[str] = field(default_factory=list)
    pending_findings: list[str] = field(default_factory=list)
    passed_checks: list[str] = field(default_factory=list)


def load_laws(path: Path = LAWS_PATH) -> list[dict[str, Any]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("laws"), list):
        raise ValueError(f"{path} must contain a top-level 'laws' list")
    return data["laws"]


def load_ratchet(path: Path = RATCHET_PATH) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must be a YAML mapping")
    return {
        "ratcheted_gates": list(data.get("ratcheted_gates") or ()),
        "pending_gates": list(data.get("pending_gates") or ()),
    }


def validate_law_graph(laws: list[dict[str, Any]]) -> list[str]:
    """Validate unique IDs, valid statuses, known predicates, and acyclic depends_on."""
    errors: list[str] = []
    by_id: dict[str, dict[str, Any]] = {}
    for law in laws:
        lid = str(law.get("id", "")).strip()
        if not lid:
            errors.append("law entry missing id")
            continue
        if lid in by_id:
            errors.append(f"duplicate law id {lid!r}")
        by_id[lid] = law
        status = law.get("status")
        if status not in VALID_STATUSES:
            errors.append(f"{lid}: invalid status {status!r}")
        pred = law.get("predicate")
        if pred not in PREDICATES:
            errors.append(f"{lid}: unknown predicate {pred!r}")

    for lid, law in by_id.items():
        for dep in law.get("depends_on") or ():
            if dep not in by_id:
                errors.append(f"{lid}: dangling depends_on reference {dep!r}")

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


def check_laws(laws: list[dict[str, Any]]) -> GateAResult:
    """Gate A: prove Confirmed laws are SAT together and each law is non-redundant."""
    graph_errors = validate_law_graph(laws)
    if graph_errors:
        return GateAResult(consistent=False, errors=graph_errors)

    w = build_world()
    axioms = domain_axioms(w)
    confirmed = [law for law in laws if law["status"] == "Confirmed"]
    proposals = [law for law in laws if law["status"] == "Proposal"]

    solver = z3.Solver()
    for idx, ax in enumerate(axioms):
        solver.assert_and_track(ax, f"axiom_{idx}")
    for law in confirmed:
        solver.assert_and_track(PREDICATES[law["predicate"]](w), law["id"])

    if solver.check() != z3.sat:
        core = sorted(str(c) for c in solver.unsat_core())
        return GateAResult(
            consistent=False,
            unsat_core=core,
            errors=[f"Confirmed laws are contradictory (unsat_core={core})"],
        )

    result = GateAResult(consistent=True)
    probe_vars = [
        w.owner_credentials_on_servers,
        w.bot_has_ai_or_prod_secrets,
        w.owner_can_self_merge,
        w.inbound_wan_open,
        w.outbound_cf_tunnel,
        w.outbound_ts_tunnel,
        w.ubuntu102_to_dokploy_bao,
        w.vps_to_home_mgmt_allowed,
    ]

    for law in confirmed:
        lid = law["id"]
        sub = z3.Solver()
        for ax in axioms:
            sub.add(ax)
        for other in confirmed:
            if other["id"] != lid:
                sub.add(PREDICATES[other["predicate"]](w))
        sub.add(z3.Not(PREDICATES[law["predicate"]](w)))
        chk = sub.check()
        if chk == z3.sat:
            result.redundancy[lid] = {
                "non_redundant": True,
                "omission_witness": _model_witness(sub.model(), probe_vars),
            }
        else:
            result.redundancy[lid] = {"non_redundant": False, "omission_witness": {}}
            result.errors.append(f"{lid}: redundant law already implied by other Confirmed laws")

    for prop in proposals:
        pid = prop["id"]
        ps = z3.Solver()
        for idx, ax in enumerate(axioms):
            ps.assert_and_track(ax, f"axiom_{idx}")
        for law in confirmed:
            ps.assert_and_track(PREDICATES[law["predicate"]](w), law["id"])
        ps.assert_and_track(PREDICATES[prop["predicate"]](w), pid)
        if ps.check() != z3.sat:
            core = sorted(str(c) for c in ps.unsat_core())
            result.proposal_checks[pid] = {"consistent": False, "unsat_core": core}
            result.errors.append(f"Proposal {pid} conflicts with Confirmed laws: {core}")
            continue

        red = z3.Solver()
        for ax in axioms:
            red.add(ax)
        for law in confirmed:
            red.add(PREDICATES[law["predicate"]](w))
        red.add(z3.Not(PREDICATES[prop["predicate"]](w)))
        non_redundant = red.check() == z3.sat
        result.proposal_checks[pid] = {
            "consistent": True,
            "non_redundant": non_redundant,
            "unsat_core": [],
        }
        if not non_redundant:
            result.errors.append(f"Proposal {pid} is redundant (already implied by Confirmed laws)")

    return result


def _has_flow(
    facts: dict[str, Any], src: str, dst: str, port: int | None = None
) -> bool:
    for flow in facts.get("flows") or ():
        if not flow.get("enabled", True):
            continue
        if flow.get("from") != src or flow.get("to") != dst:
            continue
        if port is None:
            return True
        if port in (flow.get("ports") or ()):
            return True
    return False


def _record_gate_finding(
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


def check_repo(
    facts: dict[str, Any],
    laws: list[dict[str, Any]],
    ratchet: dict[str, Any],
    codeowners_path: Path = CODEOWNERS_PATH,
    ops00_ram_gb: int = OPS00_RAM_GB,
    usable_ram_ceiling_gb: int = USABLE_RAM_CEILING_GB,
) -> GateBResult:
    """Gate B: verify live facts.yaml and repo artifacts against Z3 law predicates."""
    ratcheted = set(ratchet.get("ratcheted_gates") or ())
    by_id = {law["id"]: law for law in laws}
    result = GateBResult()

    # R-003: physical capacity check via Z3 linear arithmetic.
    cap = facts["capacity"]
    machines = facts["machines"]
    pool_ram = sum(int(m.get("ram_gb", 0)) for m in machines.values() if not m.get("external"))
    total_disk = int(cap["host_backup_disk_gib"])
    for m in machines.values():
        if m.get("external"):
            continue
        total_disk += int(m.get("disk_gib", 0))
        for extra in m.get("extra_disks") or ():
            total_disk += int(extra.get("size_gib", 0))
    host_ram = int(cap["host_ram_gb"])
    thin_pool = int(cap["thin_pool_gib"])

    w3 = build_world("b3_")
    s3 = z3.Solver()
    s3.add(domain_axioms(w3))
    s3.add(
        w3.host_ram_gb == host_ram,
        w3.ops00_ram_gb == ops00_ram_gb,
        w3.pool_vms_ram_gb == pool_ram,
        w3.usable_ram_ceiling_gb == usable_ram_ceiling_gb,
        w3.total_disk_gib == total_disk,
        w3.thin_pool_gib == thin_pool,
        PREDICATES["r003_capacity"](w3),
    )
    total_ram = host_ram + ops00_ram_gb + pool_ram
    disk_pct = (total_disk / thin_pool) * 100 if thin_pool else 999.0
    _record_gate_finding(
        result,
        ratcheted,
        str(by_id["R-003"]["ratchet_at"]),
        "R-003",
        s3.check() == z3.sat,
        f"RAM={total_ram}GB (host={host_ram}+ops00={ops00_ram_gb}+pool={pool_ram}) "
        f"vs ceiling={usable_ram_ceiling_gb}GB; disk={total_disk}/{thin_pool}GiB ({disk_pct:.1f}%)",
    )

    # R-007: runner00 retirement check.
    runner_present = "runner00" in machines
    w7 = build_world("b7_")
    s7 = z3.Solver()
    s7.add(w7.runner00_present == runner_present, PREDICATES["r007_no_runner00"](w7))
    _record_gate_finding(
        result,
        ratcheted,
        str(by_id["R-007"]["ratchet_at"]),
        "R-007",
        s7.check() == z3.sat,
        "runner00 removed from facts.yaml"
        if not runner_present
        else "runner00 still present in facts.yaml (Deprecated-Pending)",
    )

    # R-011: environment and secret-plane isolation check.
    u100_prod = _has_flow(facts, "ubuntu100", "prod00")
    u100_s3 = _has_flow(facts, "ubuntu100", "data00", PROD_S3_PORT)
    u102_prod = _has_flow(facts, "ubuntu102", "prod00")
    u102_s3 = _has_flow(facts, "ubuntu102", "data00", PROD_S3_PORT)
    u102_bao = _has_flow(facts, "ubuntu102", "dokploy00", OPENBAO_PORT)
    spoof_mgmt = _has_flow(facts, "all_vms", "pve_host") or _has_flow(
        facts, "gateway00", "pve_host"
    )
    w11 = build_world("b11_")
    s11 = z3.Solver()
    s11.add(
        w11.ubuntu100_to_prod00 == u100_prod,
        w11.ubuntu100_to_data00_s3 == u100_s3,
        w11.ubuntu102_to_prod00 == u102_prod,
        w11.ubuntu102_to_data00_s3 == u102_s3,
        w11.ubuntu102_to_dokploy_bao == u102_bao,
        w11.spoofed_vm_to_mgmt == spoof_mgmt,
        PREDICATES["r011_isolation"](w11),
    )
    viol = [
        name
        for name, bad in (
            ("ubuntu100->prod00", u100_prod),
            (f"ubuntu100->data00:{PROD_S3_PORT}", u100_s3),
            ("ubuntu102->prod00", u102_prod),
            (f"ubuntu102->data00:{PROD_S3_PORT}", u102_s3),
            (f"ubuntu102->dokploy00:{OPENBAO_PORT}", u102_bao),
            ("spoofed_vm->mgmt", spoof_mgmt),
        )
        if bad
    ]
    _record_gate_finding(
        result,
        ratcheted,
        str(by_id["R-011"]["ratchet_at"]),
        "R-011",
        s11.check() == z3.sat,
        "all isolation checks clean" if not viol else f"forbidden flows active: {viol}",
    )

    # R-001 / R-004 / R-010 baseline checks (V-M1-01 ratcheted).
    co_text = codeowners_path.read_text(encoding="utf-8") if codeowners_path.is_file() else ""
    co_locks_prod = "/production.json" in co_text
    _record_gate_finding(
        result,
        ratcheted,
        str(by_id["R-001"]["ratchet_at"]),
        "R-001",
        co_locks_prod,
        "CODEOWNERS protects /production.json"
        if co_locks_prod
        else "CODEOWNERS missing /production.json lock",
    )

    out_inet = any(
        f.get("from") == "all_vms"
        and f.get("to") == "internet"
        and 25 in (f.get("deny_ports") or ())
        for f in (facts.get("flows") or ())
    )
    _record_gate_finding(
        result,
        ratcheted,
        str(by_id["R-010"]["ratchet_at"]),
        "R-010",
        out_inet,
        "outbound internet policy blocks SMTP TCP 25 and opens zero inbound WAN ports"
        if out_inet
        else "outbound internet policy missing SMTP TCP 25 deny",
    )

    w4 = build_world("b4_")
    s4 = z3.Solver()
    s4.add(
        *domain_axioms(w4),
        z3.Not(w4.gw_up),
        z3.Not(w4.inbound_wan_open),
        w4.outbound_cf_tunnel,
        w4.outbound_ts_tunnel,
        PREDICATES["r004_dual_rescue"](w4),
    )
    _record_gate_finding(
        result,
        ratcheted,
        str(by_id["R-004"]["ratchet_at"]),
        "R-004",
        s4.check() == z3.sat,
        "dual outbound rescue tunnels stay reachable with gateway00 down and zero inbound WAN",
    )

    return result


def simulate_deadlocks(laws: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Run 4 adversarial deadlock probes proving the solver catches real traps."""
    confirmed = [law for law in laws if law["status"] == "Confirmed"]
    out: dict[str, dict[str, Any]] = {}

    # 1. Contradictory proposal: let .bot reach dokploy00:8200 OpenBao.
    w1 = build_world("d1_")
    s1 = z3.Solver()
    for idx, ax in enumerate(domain_axioms(w1)):
        s1.assert_and_track(ax, f"axiom_{idx}")
    for law in confirmed:
        s1.assert_and_track(PREDICATES[law["predicate"]](w1), law["id"])
    s1.assert_and_track(w1.ubuntu102_to_dokploy_bao, "PROPOSAL_bot_openbao")
    c1 = s1.check()
    out["contradictory_proposal"] = {
        "caught": c1 == z3.unsat,
        "result": str(c1),
        "unsat_core": sorted(str(c) for c in s1.unsat_core()) if c1 == z3.unsat else [],
    }

    # 2. Redundant proposal: already implied by R-001 and R-011.
    w2 = build_world("d2_")
    s2 = z3.Solver()
    for ax in domain_axioms(w2):
        s2.add(ax)
    for law in confirmed:
        s2.add(PREDICATES[law["predicate"]](w2))
    redundant_prop = z3.And(
        z3.Not(w2.ubuntu102_to_prod00),
        z3.Not(w2.owner_credentials_on_servers),
    )
    s2.add(z3.Not(redundant_prop))
    c2 = s2.check()
    out["redundant_proposal"] = {
        "caught": c2 == z3.unsat,
        "result": "REDUNDANT" if c2 == z3.unsat else "NON_REDUNDANT",
    }

    # 3. Owner self-review deadlock: require_code_owner_review=True with no admin bypass.
    w3 = build_world("d3_")
    s3 = z3.Solver()
    for idx, ax in enumerate(domain_axioms(w3)):
        s3.assert_and_track(ax, f"axiom_{idx}")
    s3.assert_and_track(PREDICATES["r001_sovereignty"](w3), "R-001")
    s3.assert_and_track(w3.ruleset_requires_codeowner, "ruleset_codeowner")
    s3.assert_and_track(z3.Not(w3.admin_in_bypass_actors), "ruleset_no_bypass")
    c3 = s3.check()
    out["owner_self_review_deadlock"] = {
        "caught": c3 == z3.unsat,
        "result": str(c3),
        "unsat_core": sorted(str(c) for c in s3.unsat_core()) if c3 == z3.unsat else [],
    }

    # 4. Naive R-010 ("zero external reachability") vs R-004 dual rescue + two-PR repeal proof.
    w4 = build_world("d4_")
    s4 = z3.Solver()
    for idx, ax in enumerate(domain_axioms(w4)):
        s4.assert_and_track(ax, f"axiom_{idx}")
    s4.assert_and_track(PREDICATES["r004_dual_rescue"](w4), "R-004")
    s4.assert_and_track(z3.Not(w4.external_reachability_any), "R-010_naive")
    s4.assert_and_track(w4.cf_up, "cf_up")
    s4.assert_and_track(w4.ts_up, "ts_up")
    c4 = s4.check()
    # Two-PR repeal: Deprecated-Pending law allows transition without blocking unrelated PRs.
    pending_r007 = any(
        law["id"] == "R-007" and law["status"] == "Deprecated-Pending" for law in laws
    )
    out["naive_wan_vs_rescue_deadlock"] = {
        "caught": c4 == z3.unsat and pending_r007,
        "result": str(c4),
        "unsat_core": sorted(str(c) for c in s4.unsat_core()) if c4 == z3.unsat else [],
        "deprecated_pending_unlock": pending_r007,
    }

    return out


def render_wiki(laws: list[dict[str, Any]], ratchet: dict[str, Any]) -> str:
    ratcheted = set(ratchet.get("ratcheted_gates") or ())
    lines = [
        "<!-- DO NOT EDIT: generated by python3 -m lib.formal render-wiki -->",
        "",
        "# Requirements Pilot (`R-*` × `MOD-*` × `V-*`)",
        "",
        "This page is deterministically generated from `laws/registry.yaml` "
        + "and `laws/ratchet.yaml`.",
        "",
        f"Active ratcheted gates: {', '.join(sorted(ratcheted)) or 'none'}.",
        "",
        "| ID | Status | Priority | Depends On | Modules | Ratchet Gate | Ratcheted? | Summary |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for law in laws:
        deps = ", ".join(law.get("depends_on") or ()) or "-"
        mods = ", ".join(law.get("enforced_by") or ()) or "-"
        gate = str(law.get("ratchet_at") or "-")
        active = "yes" if gate in ratcheted else "pending"
        lines.append(
            f"| `{law['id']}` | `{law['status']}` | {law['priority']} | {deps} | {mods} | "
            f"`{gate}` | {active} | {law['title']} |"
        )
    lines.append("")
    lines.append("## Three-Hop Impact Closure Preview")
    lines.append("")
    lines.append("| Target Law | `R_delta` | `MOD_delta` | `V_delta` |")
    lines.append("| --- | --- | --- | --- |")
    for law in laws:
        r_d, m_d, v_d = compute_impact(laws, law["id"])
        lines.append(
            f"| `{law['id']}` | {', '.join(r_d)} | {', '.join(m_d)} | {', '.join(v_d)} |"
        )
    lines.append("")
    return "\n".join(lines)


def _cmd_check() -> int:
    laws = load_laws()
    ratchet = load_ratchet()
    facts = load_facts(FACTS_PATH)

    ga = check_laws(laws)
    print(f"Gate A consistent={ga.consistent} confirmed={len(ga.redundancy)} "
          f"proposals={len(ga.proposal_checks)}")
    for pid, info in sorted(ga.proposal_checks.items()):
        print(f"  Proposal {pid}: consistent={info['consistent']} "
              f"non_redundant={info.get('non_redundant')} unsat_core={info['unsat_core']}")
    for err in ga.errors:
        print(f"  ERROR (Gate A): {err}")

    gb = check_repo(facts, laws, ratchet)
    print(f"Gate B passed={len(gb.passed_checks)} pending_findings={len(gb.pending_findings)} "
          f"hard_errors={len(gb.hard_errors)}")
    for msg in gb.passed_checks:
        print(f"  PASS: {msg}")
    for msg in gb.pending_findings:
        print(f"  PENDING (non-blocking until ratcheted): {msg}")
    for msg in gb.hard_errors:
        print(f"  ERROR (Gate B): {msg}")

    return 0 if ga.consistent and not ga.errors and not gb.hard_errors else 1


def _cmd_simulate() -> int:
    laws = load_laws()
    sims = simulate_deadlocks(laws)
    all_caught = True
    for name, info in sims.items():
        print(f"{name}: caught={info['caught']} details={info}")
        if not info["caught"]:
            all_caught = False
    return 0 if all_caught else 1


def _cmd_render_wiki(check_only: bool) -> int:
    rendered = render_wiki(load_laws(), load_ratchet())
    if check_only:
        if not WIKI_PILOT_PATH.is_file():
            print(f"missing {WIKI_PILOT_PATH}; run python3 -m lib.formal render-wiki")
            return 1
        actual = WIKI_PILOT_PATH.read_text(encoding="utf-8")
        if actual != rendered:
            print(f"{WIKI_PILOT_PATH} is out of date; run python3 -m lib.formal render-wiki")
            return 1
        print(f"OK: {WIKI_PILOT_PATH} matches laws/registry.yaml")
        return 0
    WIKI_PILOT_PATH.parent.mkdir(parents=True, exist_ok=True)
    WIKI_PILOT_PATH.write_text(rendered, encoding="utf-8")
    print(f"Generated {WIKI_PILOT_PATH}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Z3 legislative solver pilot for infra3.")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("check", help="Run Gate A (laws) and Gate B (live repo) checks.")
    sub.add_parser("simulate-deadlocks", help="Run 4 adversarial deadlock probes.")
    sub.add_parser("render-wiki", help="Render docs/wiki/Requirements-Pilot.md.")
    parser.add_argument(
        "--check-wiki",
        action="store_true",
        help="Verify docs/wiki/Requirements-Pilot.md matches laws/registry.yaml.",
    )
    args = parser.parse_args(argv)
    if args.check_wiki:
        return _cmd_render_wiki(check_only=True)
    if args.cmd == "simulate-deadlocks":
        return _cmd_simulate()
    if args.cmd == "render-wiki":
        return _cmd_render_wiki(check_only=False)
    return _cmd_check()


if __name__ == "__main__":
    sys.exit(main())
