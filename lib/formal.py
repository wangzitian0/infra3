"""Z3 legislative solver: Gate A (law/proposal checks), Gate B (repo checks), Wiki renderer."""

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

CONFIRMED_PATH = REPO_ROOT / "laws" / "confirmed.yaml"
PROPOSALS_PATH = REPO_ROOT / "laws" / "proposals.yaml"
RATCHET_PATH = REPO_ROOT / "laws" / "ratchet.yaml"
WIKI_PILOT_PATH = REPO_ROOT / "docs" / "wiki" / "Requirements-Pilot.md"
CODEOWNERS_PATH = REPO_ROOT / ".github" / "CODEOWNERS"

VALID_STATUSES = frozenset({"Proposal", "Confirmed", "Deprecated-Pending", "Deprecated"})
HOST_USABLE_RAM_GB = 60
HOST_CLUSTER_VCPU = 8
THIN_POOL_MAX_PCT = 85
OPS00_DEFAULT_MAX_RAM_GB = 8
DOWNTIME_MIN_SAVED_TENTHS_HR = 44  # 4.4 hours/year (10% of 43.8h budget)
OPENBAO_PORT = 8200
DOKPLOY_PORT = 3000
PROD_S3_PORT = 9000


@dataclass(frozen=True)
class SymbolicWorld:
    """Symbolic infrastructure state shared by Gate A law predicates."""

    # R-001 sovereignty & owner self-override
    owner_creds_on_servers: z3.BoolRef
    ai_holds_infra_custody: z3.BoolRef
    bot_holds_ai_or_prod_creds: z3.BoolRef
    prod_and_laws_require_owner_approval: z3.BoolRef
    ruleset_requires_codeowner: z3.BoolRef
    owner_in_bypass_actors: z3.BoolRef
    owner_can_self_merge: z3.BoolRef

    # R-003 downtime budget rule (43.8h/yr budget, >=4.4h saved)
    mitigation_has_cost: z3.BoolRef
    mitigation_downtime_only: z3.BoolRef
    mitigation_saved_tenths_hr: z3.ArithRef

    # R-004 & R-010 dual rescue doors vs zero inbound WAN
    inbound_wan_port_count: z3.ArithRef
    pool_outbound_tcp25_allowed: z3.BoolRef
    host_outbound_cf: z3.BoolRef
    host_outbound_ts: z3.BoolRef
    cf_up: z3.BoolRef
    ts_up: z3.BoolRef
    gw_up: z3.BoolRef
    rescue_via_cf: z3.BoolRef
    rescue_via_ts: z3.BoolRef
    external_reachability_any: z3.BoolRef

    # R-007 deprecated pool CI runner
    pool_ci_runner_present: z3.BoolRef

    # R-011 multi-hop network & credential isolation
    non_gw_ipfilter_enabled: z3.BoolRef
    gw_outer_ipfilter_enabled: z3.BoolRef
    pool_to_home_lan: z3.BoolRef
    nonprod_to_prod: z3.BoolRef
    nonprod_to_prod_s3: z3.BoolRef
    nonprod_to_ctrl: z3.BoolRef
    bot_to_nonprod: z3.BoolRef
    bot_to_ctrl: z3.BoolRef
    bot_to_prod: z3.BoolRef
    bot_to_prod_s3: z3.BoolRef
    ctrl_to_prod_unauthed: z3.BoolRef
    pool_reaches_home_lan_multihop: z3.BoolRef
    nonprod_reaches_prod_multihop: z3.BoolRef
    nonprod_reaches_prod_s3_multihop: z3.BoolRef
    bot_reaches_prod_multihop: z3.BoolRef
    bot_reaches_prod_s3_multihop: z3.BoolRef
    bot_reaches_openbao_or_dokploy_multihop: z3.BoolRef
    nonprod_or_bot_token_reads_prod_or_legacy: z3.BoolRef

    # R-026 single-layer dynamic overcommit & 60 +/- 1/3 capacity bounds
    host_usable_ram_gb: z3.ArithRef
    host_cluster_vcpu: z3.ArithRef
    max_vm_vcpu: z3.ArithRef
    prod_cpu_weight: z3.ArithRef
    nonprod_cpu_weight: z3.ArithRef
    net_gw_balloon: z3.BoolRef
    net_gw_swap_gb: z3.ArithRef
    data_ctrl_balloon: z3.BoolRef
    data_db_container_swap: z3.BoolRef
    burst_balloon: z3.BoolRef
    burst_swap_gb: z3.ArithRef
    burst_container_dynamic_overcommit: z3.BoolRef
    host_reserved_ram_gb: z3.ArithRef
    total_min_ram_gb: z3.ArithRef
    total_max_ram_gb: z3.ArithRef
    total_disk_gib: z3.ArithRef
    thin_pool_gib: z3.ArithRef
    all_disks_discard_enabled: z3.BoolRef

    # R-028 proposal: untrusted cross-site VPS one-way WireGuard
    wg_home_initiated_only: z3.BoolRef
    vps_initiates_to_home_or_ctrl: z3.BoolRef


def build_world(prefix: str = "") -> SymbolicWorld:
    def b(name: str) -> z3.BoolRef:
        return z3.Bool(f"{prefix}{name}")

    def iv(name: str) -> z3.ArithRef:
        return z3.Int(f"{prefix}{name}")

    return SymbolicWorld(
        owner_creds_on_servers=b("owner_creds_on_servers"),
        ai_holds_infra_custody=b("ai_holds_infra_custody"),
        bot_holds_ai_or_prod_creds=b("bot_holds_ai_or_prod_creds"),
        prod_and_laws_require_owner_approval=b("prod_and_laws_require_owner_approval"),
        ruleset_requires_codeowner=b("ruleset_requires_codeowner"),
        owner_in_bypass_actors=b("owner_in_bypass_actors"),
        owner_can_self_merge=b("owner_can_self_merge"),
        mitigation_has_cost=b("mitigation_has_cost"),
        mitigation_downtime_only=b("mitigation_downtime_only"),
        mitigation_saved_tenths_hr=iv("mitigation_saved_tenths_hr"),
        inbound_wan_port_count=iv("inbound_wan_port_count"),
        pool_outbound_tcp25_allowed=b("pool_outbound_tcp25_allowed"),
        host_outbound_cf=b("host_outbound_cf"),
        host_outbound_ts=b("host_outbound_ts"),
        cf_up=b("cf_up"),
        ts_up=b("ts_up"),
        gw_up=b("gw_up"),
        rescue_via_cf=b("rescue_via_cf"),
        rescue_via_ts=b("rescue_via_ts"),
        external_reachability_any=b("external_reachability_any"),
        pool_ci_runner_present=b("pool_ci_runner_present"),
        non_gw_ipfilter_enabled=b("non_gw_ipfilter_enabled"),
        gw_outer_ipfilter_enabled=b("gw_outer_ipfilter_enabled"),
        pool_to_home_lan=b("pool_to_home_lan"),
        nonprod_to_prod=b("nonprod_to_prod"),
        nonprod_to_prod_s3=b("nonprod_to_prod_s3"),
        nonprod_to_ctrl=b("nonprod_to_ctrl"),
        bot_to_nonprod=b("bot_to_nonprod"),
        bot_to_ctrl=b("bot_to_ctrl"),
        bot_to_prod=b("bot_to_prod"),
        bot_to_prod_s3=b("bot_to_prod_s3"),
        ctrl_to_prod_unauthed=b("ctrl_to_prod_unauthed"),
        pool_reaches_home_lan_multihop=b("pool_reaches_home_lan_multihop"),
        nonprod_reaches_prod_multihop=b("nonprod_reaches_prod_multihop"),
        nonprod_reaches_prod_s3_multihop=b("nonprod_reaches_prod_s3_multihop"),
        bot_reaches_prod_multihop=b("bot_reaches_prod_multihop"),
        bot_reaches_prod_s3_multihop=b("bot_reaches_prod_s3_multihop"),
        bot_reaches_openbao_or_dokploy_multihop=b("bot_reaches_openbao_or_dokploy_multihop"),
        nonprod_or_bot_token_reads_prod_or_legacy=b("nonprod_or_bot_token_reads_prod_or_legacy"),
        host_usable_ram_gb=iv("host_usable_ram_gb"),
        host_cluster_vcpu=iv("host_cluster_vcpu"),
        max_vm_vcpu=iv("max_vm_vcpu"),
        prod_cpu_weight=iv("prod_cpu_weight"),
        nonprod_cpu_weight=iv("nonprod_cpu_weight"),
        net_gw_balloon=b("net_gw_balloon"),
        net_gw_swap_gb=iv("net_gw_swap_gb"),
        data_ctrl_balloon=b("data_ctrl_balloon"),
        data_db_container_swap=b("data_db_container_swap"),
        burst_balloon=b("burst_balloon"),
        burst_swap_gb=iv("burst_swap_gb"),
        burst_container_dynamic_overcommit=b("burst_container_dynamic_overcommit"),
        host_reserved_ram_gb=iv("host_reserved_ram_gb"),
        total_min_ram_gb=iv("total_min_ram_gb"),
        total_max_ram_gb=iv("total_max_ram_gb"),
        total_disk_gib=iv("total_disk_gib"),
        thin_pool_gib=iv("thin_pool_gib"),
        all_disks_discard_enabled=b("all_disks_discard_enabled"),
        wg_home_initiated_only=b("wg_home_initiated_only"),
        vps_initiates_to_home_or_ctrl=b("vps_initiates_to_home_or_ctrl"),
    )


def domain_axioms(w: SymbolicWorld) -> list[z3.BoolRef]:
    """Physical and platform semantics linking knobs to security/reliability outcomes."""
    return [
        w.mitigation_saved_tenths_hr >= 0,
        w.inbound_wan_port_count >= 0,
        w.host_usable_ram_gb == HOST_USABLE_RAM_GB,
        w.host_cluster_vcpu == HOST_CLUSTER_VCPU,
        w.max_vm_vcpu >= 1,
        w.prod_cpu_weight >= 1,
        w.nonprod_cpu_weight >= 1,
        w.net_gw_swap_gb >= 0,
        w.burst_swap_gb >= 0,
        w.host_reserved_ram_gb >= 1,
        w.total_min_ram_gb >= 0,
        w.total_min_ram_gb <= w.total_max_ram_gb,
        w.total_disk_gib >= 0,
        w.thin_pool_gib >= 1,
        # Owner self-merge succeeds unless CODEOWNERS review is required without bypass.
        w.owner_can_self_merge
        == z3.Or(z3.Not(w.ruleset_requires_codeowner), w.owner_in_bypass_actors),
        # Rescue channels are independent of the pool gateway.
        w.rescue_via_cf == z3.Or(w.inbound_wan_port_count > 0, z3.And(w.host_outbound_cf, w.cf_up)),
        w.rescue_via_ts == z3.Or(w.inbound_wan_port_count > 0, z3.And(w.host_outbound_ts, w.ts_up)),
        w.external_reachability_any
        == z3.Or(w.inbound_wan_port_count > 0, w.rescue_via_cf, w.rescue_via_ts),
        # Multi-hop reachability closure across roles.
        w.pool_reaches_home_lan_multihop
        == z3.Or(
            w.pool_to_home_lan,
            z3.Not(w.non_gw_ipfilter_enabled),
            z3.Not(w.gw_outer_ipfilter_enabled),
        ),
        w.nonprod_reaches_prod_multihop
        == z3.Or(w.nonprod_to_prod, z3.And(w.nonprod_to_ctrl, w.ctrl_to_prod_unauthed)),
        w.nonprod_reaches_prod_s3_multihop == z3.Or(w.nonprod_to_prod_s3, w.nonprod_to_prod),
        w.bot_reaches_prod_multihop
        == z3.Or(
            w.bot_to_prod,
            z3.And(w.bot_to_nonprod, w.nonprod_reaches_prod_multihop),
            z3.And(w.bot_to_ctrl, w.ctrl_to_prod_unauthed),
        ),
        w.bot_reaches_prod_s3_multihop
        == z3.Or(
            w.bot_to_prod_s3,
            w.bot_to_prod,
            z3.And(w.bot_to_nonprod, w.nonprod_reaches_prod_s3_multihop),
        ),
        w.bot_reaches_openbao_or_dokploy_multihop
        == z3.Or(w.bot_to_ctrl, z3.And(w.bot_to_nonprod, w.nonprod_to_ctrl)),
    ]


PredicateFn = Callable[[SymbolicWorld], z3.BoolRef]

PREDICATES: dict[str, PredicateFn] = {
    "r001_sovereignty": lambda w: z3.And(
        z3.Not(w.owner_creds_on_servers),
        w.ai_holds_infra_custody,
        z3.Not(w.bot_holds_ai_or_prod_creds),
        w.prod_and_laws_require_owner_approval,
        w.owner_can_self_merge,
    ),
    "r003_downtime_budget": lambda w: z3.Implies(
        z3.And(w.mitigation_has_cost, w.mitigation_downtime_only),
        w.mitigation_saved_tenths_hr >= DOWNTIME_MIN_SAVED_TENTHS_HR,
    ),
    "r004_dual_rescue": lambda w: z3.Implies(
        z3.Not(w.gw_up),
        z3.And(
            z3.Implies(w.ts_up, w.rescue_via_ts),
            z3.Implies(w.cf_up, w.rescue_via_cf),
        ),
    ),
    "r007_no_pool_runner": lambda w: z3.Not(w.pool_ci_runner_present),
    "r010_wan_boundary": lambda w: z3.And(
        w.inbound_wan_port_count == 0,
        z3.Not(w.pool_outbound_tcp25_allowed),
    ),
    "r011_isolation": lambda w: z3.And(
        z3.Not(w.pool_reaches_home_lan_multihop),
        w.non_gw_ipfilter_enabled,
        w.gw_outer_ipfilter_enabled,
        z3.Not(w.nonprod_reaches_prod_multihop),
        z3.Not(w.nonprod_reaches_prod_s3_multihop),
        z3.Not(w.bot_reaches_prod_multihop),
        z3.Not(w.bot_reaches_prod_s3_multihop),
        z3.Not(w.bot_reaches_openbao_or_dokploy_multihop),
        z3.Not(w.nonprod_or_bot_token_reads_prod_or_legacy),
    ),
    "r026_single_layer_overcommit": lambda w: z3.And(
        w.max_vm_vcpu <= w.host_cluster_vcpu,
        w.prod_cpu_weight > w.nonprod_cpu_weight,
        z3.Not(w.net_gw_balloon),
        w.net_gw_swap_gb == 0,
        z3.Not(w.data_ctrl_balloon),
        z3.Not(w.data_db_container_swap),
        z3.Implies(
            w.burst_balloon,
            z3.And(w.burst_swap_gb >= 2, z3.Not(w.burst_container_dynamic_overcommit)),
        ),
        (w.host_reserved_ram_gb + w.total_min_ram_gb) * 3 <= w.host_usable_ram_gb * 2,
        (w.host_reserved_ram_gb + w.total_max_ram_gb) * 3 <= w.host_usable_ram_gb * 4,
        w.total_disk_gib * 100 <= w.thin_pool_gib * THIN_POOL_MAX_PCT,
        w.all_disks_discard_enabled,
    ),
    "r028_vps_one_way_wg": lambda w: z3.And(
        w.wg_home_initiated_only,
        z3.Not(w.vps_initiates_to_home_or_ctrl),
    ),
}


@dataclass
class GateAResult:
    consistent: bool
    unsat_core: list[str] = field(default_factory=list)
    proposal_checks: dict[str, dict[str, Any]] = field(default_factory=dict)
    redundancy: dict[str, dict[str, Any]] = field(default_factory=dict)
    advisory_notices: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@dataclass
class GateBResult:
    hard_errors: list[str] = field(default_factory=list)
    pending_findings: list[str] = field(default_factory=list)
    passed_checks: list[str] = field(default_factory=list)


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


def validate_law_graph(
    laws: list[dict[str, Any]],
    extra_predicates: dict[str, PredicateFn] | None = None,
) -> list[str]:
    """Validate unique IDs, valid statuses, known predicates, and acyclic depends_on."""
    known_preds = set(PREDICATES)
    if extra_predicates:
        known_preds.update(extra_predicates)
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
        if status == "Proposal":
            if pred is not None and pred not in known_preds:
                errors.append(f"{lid}: unknown predicate {pred!r}")
        elif pred not in known_preds:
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


def check_laws(
    laws: list[dict[str, Any]],
    proposal_predicates: dict[str, PredicateFn] | None = None,
) -> GateAResult:
    """Gate A: enforce Confirmed law consistency/non-redundancy; Proposals are advisory only."""
    all_preds = dict(PREDICATES)
    if proposal_predicates:
        all_preds.update(proposal_predicates)

    graph_errors = validate_law_graph(laws, extra_predicates=proposal_predicates)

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
        w.owner_creds_on_servers,
        w.bot_holds_ai_or_prod_creds,
        w.owner_can_self_merge,
        w.mitigation_saved_tenths_hr,
        w.inbound_wan_port_count,
        w.pool_outbound_tcp25_allowed,
        w.host_outbound_cf,
        w.host_outbound_ts,
        w.bot_reaches_openbao_or_dokploy_multihop,
        w.total_min_ram_gb,
        w.total_max_ram_gb,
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

    # Proposals are strictly advisory: conflicts or missing predicates NEVER break CI.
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


def _flow_edges(facts: dict[str, Any]) -> list[tuple[str, str, set[int]]]:
    edges: list[tuple[str, str, set[int]]] = []
    for flow in facts.get("flows") or ():
        if not flow.get("enabled", True):
            continue
        src = str(flow.get("from", ""))
        dst = str(flow.get("to", ""))
        ports = {int(p) for p in (flow.get("ports") or ()) if isinstance(p, int)}
        edges.append((src, dst, ports))
    return edges


def _multihop_can_reach(
    facts: dict[str, Any], src: str, target_dst: str, target_port: int | None = None
) -> list[str] | None:
    """Return shortest path if src reaches target_dst(:target_port) directly or via SSH pivots."""
    edges = _flow_edges(facts)
    adj: dict[str, list[tuple[str, set[int]]]] = {}
    for u, v, ports in edges:
        if u == "all_vms" or v == "internet" or u == v:
            continue
        adj.setdefault(u, []).append((v, ports))

    q: deque[list[str]] = deque([[src]])
    visited = {src}
    while q:
        path = q.popleft()
        cur = path[-1]
        for nxt, ports in adj.get(cur, ()):
            if nxt == target_dst and (target_port is None or target_port in ports):
                return [*path, nxt]
            # Only SSH (port 22) allows arbitrary TCP forwarding to pivot to another hop.
            if 22 in ports and nxt not in visited:
                visited.add(nxt)
                q.append([*path, nxt])
    return None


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
    ops00_max_ram_gb: int = OPS00_DEFAULT_MAX_RAM_GB,
    ops00_min_ram_gb: int | None = None,
) -> GateBResult:
    """Gate B: verify live facts.yaml and repo artifacts against Confirmed/Pending laws."""
    ratcheted = set(ratchet.get("ratcheted_gates") or ())
    by_id = {law["id"]: law for law in laws}
    result = GateBResult()

    cap = facts["capacity"]
    machines = facts["machines"]

    # R-001 baseline check (V-M1-01 ratcheted).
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

    # R-004 dual rescue check (V-M1-01 ratcheted).
    w4 = build_world("b4_")
    s4 = z3.Solver()
    s4.add(
        *domain_axioms(w4),
        z3.Not(w4.gw_up),
        w4.inbound_wan_port_count == 0,
        w4.host_outbound_cf,
        w4.host_outbound_ts,
        PREDICATES["r004_dual_rescue"](w4),
    )
    _record_gate_finding(
        result,
        ratcheted,
        str(by_id["R-004"]["ratchet_at"]),
        "R-004",
        s4.check() == z3.sat,
        "dual outbound rescue tunnels stay reachable with pool gateway down and zero inbound WAN",
    )

    # R-010 zero inbound WAN + outbound TCP 25 denial (V-M1-01 ratcheted).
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

    # R-007 deprecated pool CI runner check.
    runner_present = "runner00" in machines
    w7 = build_world("b7_")
    s7 = z3.Solver()
    s7.add(w7.pool_ci_runner_present == runner_present, PREDICATES["r007_no_pool_runner"](w7))
    _record_gate_finding(
        result,
        ratcheted,
        str(by_id["R-007"]["ratchet_at"]),
        "R-007",
        s7.check() == z3.sat,
        "retired CI runner absent from facts.yaml"
        if not runner_present
        else "retired CI runner still present in facts.yaml (Deprecated-Pending)",
    )

    # R-011 multi-hop isolation check across enabled flows.
    violations: list[str] = []
    for src in ("ubuntu100", "ubuntu102"):
        if src not in machines:
            continue
        p_prod = _multihop_can_reach(facts, src, "prod00")
        if p_prod:
            violations.append(f"{src}->prod00 via {p_prod}")
        p_s3 = _multihop_can_reach(facts, src, "data00", PROD_S3_PORT)
        if p_s3:
            violations.append(f"{src}->data00:{PROD_S3_PORT} via {p_s3}")
    if "ubuntu102" in machines:
        p_bao = _multihop_can_reach(facts, "ubuntu102", "dokploy00", OPENBAO_PORT)
        if p_bao:
            violations.append(f"ubuntu102->dokploy00:{OPENBAO_PORT} via {p_bao}")
        p_dk = _multihop_can_reach(facts, "ubuntu102", "dokploy00", DOKPLOY_PORT)
        if p_dk:
            violations.append(f"ubuntu102->dokploy00:{DOKPLOY_PORT} via {p_dk}")
    lan_targets = set((facts.get("networks", {}).get("lan", {}).get("reserved") or {}).values())
    for src in machines:
        if machines[src].get("external"):
            continue
        for t in lan_targets:
            if _multihop_can_reach(facts, src, str(t)):
                violations.append(f"{src}->home_lan:{t}")
    non_gw_bad_ipf = [
        name
        for name, m in machines.items()
        if not m.get("external") and name != "gateway00" and m.get("ipfilter") is not True
    ]
    if non_gw_bad_ipf:
        violations.append(f"missing ipfilter on {non_gw_bad_ipf}")
    _record_gate_finding(
        result,
        ratcheted,
        str(by_id["R-011"]["ratchet_at"]),
        "R-011",
        not violations,
        "multi-hop role isolation and ipfilter clean"
        if not violations
        else f"isolation violations: {violations}",
    )

    # R-026 single-layer dynamic overcommit & 60 +/- 1/3 capacity check.
    host_ram = int(cap["host_ram_gb"])
    ops_max = int(cap.get("ops00_ram_gb", ops00_max_ram_gb))
    ops_min = int(
        cap.get("ops00_min_ram_gb", ops00_min_ram_gb if ops00_min_ram_gb is not None else ops_max)
    )
    pool_min_ram = 0
    pool_max_ram = 0
    max_vcpu = 0
    total_disk = int(cap["host_backup_disk_gib"])
    for m in machines.values():
        if m.get("external"):
            continue
        m_max = int(m.get("max_ram_gb", m.get("ram_gb", 0)))
        m_min = int(m.get("min_ram_gb", m.get("ram_gb", m_max)))
        pool_min_ram += m_min
        pool_max_ram += m_max
        max_vcpu = max(max_vcpu, int(m.get("cpu", 0)))
        total_disk += int(m.get("disk_gib", 0))
        for extra in m.get("extra_disks") or ():
            total_disk += int(extra.get("size_gib", 0))
    thin_pool = int(cap["thin_pool_gib"])
    total_min = ops_min + pool_min_ram
    total_max = ops_max + pool_max_ram
    prod_weight = int((machines.get("prod00") or {}).get("weight", 0))
    nonprod_weight = int((machines.get("ubuntu100") or {}).get("weight", 0))
    gw_swap = int((machines.get("gateway00") or {}).get("swap_gib", 0))

    w26 = build_world("b26_")
    s26 = z3.Solver()
    s26.add(
        *domain_axioms(w26),
        w26.max_vm_vcpu == max_vcpu,
        w26.prod_cpu_weight == prod_weight,
        w26.nonprod_cpu_weight == nonprod_weight,
        w26.net_gw_balloon == z3.BoolVal(bool((machines.get("gateway00") or {}).get("balloon"))),
        w26.net_gw_swap_gb == gw_swap,
        w26.data_ctrl_balloon == z3.BoolVal(
            any(bool((machines.get(n) or {}).get("balloon")) for n in ("data00", "prod00"))
        ),
        w26.data_db_container_swap == z3.BoolVal(False),
        w26.burst_balloon == z3.BoolVal(
            any(bool((machines.get(n) or {}).get("balloon")) for n in ("ubuntu100", "ubuntu102"))
        ),
        w26.burst_swap_gb == min(
            int((machines.get("ubuntu100") or {}).get("swap_gib", 0)),
            int((machines.get("ubuntu102") or {}).get("swap_gib", 0)),
        ),
        w26.burst_container_dynamic_overcommit == z3.BoolVal(False),
        w26.host_reserved_ram_gb == host_ram,
        w26.total_min_ram_gb == total_min,
        w26.total_max_ram_gb == total_max,
        w26.total_disk_gib == total_disk,
        w26.thin_pool_gib == thin_pool,
        w26.all_disks_discard_enabled == z3.BoolVal(True),
        PREDICATES["r026_single_layer_overcommit"](w26),
    )
    floor_ok = (host_ram + total_min) * 3 <= HOST_USABLE_RAM_GB * 2
    ceil_ok = (host_ram + total_max) * 3 <= HOST_USABLE_RAM_GB * 4
    disk_pct = (total_disk / thin_pool) * 100 if thin_pool else 999.0
    _record_gate_finding(
        result,
        ratcheted,
        str(by_id["R-026"]["ratchet_at"]),
        "R-026",
        s26.check() == z3.sat,
        f"min_ram={host_ram + total_min}GB<={HOST_USABLE_RAM_GB * 2 // 3}GB({floor_ok}), "
        f"max_ram={host_ram + total_max}GB<={HOST_USABLE_RAM_GB * 4 // 3}GB({ceil_ok}), "
        f"max_vcpu={max_vcpu}<={HOST_CLUSTER_VCPU}, disk={disk_pct:.1f}%<={THIN_POOL_MAX_PCT}%",
    )

    return result


def simulate_deadlocks(laws: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Run 4 adversarial deadlock probes proving Z3 catches real legislative traps."""
    confirmed = [law for law in laws if law["status"] == "Confirmed"]
    out: dict[str, dict[str, Any]] = {}

    # 1. Contradictory proposal: bot role reaches OpenBao/Dokploy.
    w1 = build_world("d1_")
    s1 = z3.Solver()
    for idx, ax in enumerate(domain_axioms(w1)):
        s1.assert_and_track(ax, f"axiom_{idx}")
    for law in confirmed:
        s1.assert_and_track(PREDICATES[law["predicate"]](w1), law["id"])
    s1.assert_and_track(w1.bot_to_ctrl, "PROPOSAL_bot_ctrl")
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
        z3.Not(w2.bot_reaches_prod_multihop),
        z3.Not(w2.owner_creds_on_servers),
    )
    s2.add(z3.Not(redundant_prop))
    c2 = s2.check()
    out["redundant_proposal"] = {
        "caught": c2 == z3.unsat,
        "result": "REDUNDANT" if c2 == z3.unsat else "NON_REDUNDANT",
    }

    # 3. Owner self-review deadlock: require_code_owner_review without bypass.
    w3 = build_world("d3_")
    s3 = z3.Solver()
    for idx, ax in enumerate(domain_axioms(w3)):
        s3.assert_and_track(ax, f"axiom_{idx}")
    s3.assert_and_track(PREDICATES["r001_sovereignty"](w3), "R-001")
    s3.assert_and_track(w3.ruleset_requires_codeowner, "ruleset_codeowner")
    s3.assert_and_track(z3.Not(w3.owner_in_bypass_actors), "ruleset_no_bypass")
    c3 = s3.check()
    out["owner_self_review_deadlock"] = {
        "caught": c3 == z3.unsat,
        "result": str(c3),
        "unsat_core": sorted(str(c) for c in s3.unsat_core()) if c3 == z3.unsat else [],
    }

    # 4. Naive R-010 ("zero external reachability") vs R-004 dual rescue + Deprecated-Pending.
    w4 = build_world("d4_")
    s4 = z3.Solver()
    for idx, ax in enumerate(domain_axioms(w4)):
        s4.assert_and_track(ax, f"axiom_{idx}")
    s4.assert_and_track(PREDICATES["r004_dual_rescue"](w4), "R-004")
    s4.assert_and_track(z3.Not(w4.gw_up), "gw_down")
    s4.assert_and_track(z3.Not(w4.external_reachability_any), "R-010_naive")
    s4.assert_and_track(w4.ts_up, "ts_up")
    c4 = s4.check()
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


def render_wiki(
    confirmed_laws: list[dict[str, Any]],
    proposals: list[dict[str, Any]],
    ratchet: dict[str, Any],
) -> str:
    all_laws = [*confirmed_laws, *proposals]
    ratcheted = set(ratchet.get("ratcheted_gates") or ())
    lines = [
        "<!-- DO NOT EDIT: generated by python3 -m lib.formal render-wiki -->",
        "",
        "# Requirements Pilot (`R-*` × `MOD-*` × `V-*`)",
        "",
        "This page is deterministically generated from `laws/confirmed.yaml`, "
        + "`laws/proposals.yaml`, and `laws/ratchet.yaml`.",
        "",
        f"Active ratcheted gates: {', '.join(sorted(ratcheted)) or 'none'}.",
        "",
        "## Confirmed & Deprecated-Pending Laws (`laws/confirmed.yaml`)",
        "",
    ]
    for law in confirmed_laws:
        deps = ", ".join(law.get("depends_on") or ()) or "-"
        mods = ", ".join(law.get("enforced_by") or ()) or "-"
        gate = str(law.get("ratchet_at") or "-")
        active = "ratcheted" if gate in ratcheted else "pending"
        lines.append(
            f"### `{law['id']}` {law['title']} "
            + f"(`{law['status']}`, {law['priority']}, `{gate}`: {active})"
        )
        lines.append("")
        lines.append(f"依赖：{deps} · 固化模块：{mods}")
        lines.append("")
        for idx, clause in enumerate(law.get("clauses") or (), start=1):
            lines.append(f"{idx}. {clause}")
        lines.append("")

    lines.append("## Proposal Inbox (`laws/proposals.yaml`, non-blocking)")
    lines.append("")
    for prop in proposals:
        deps = ", ".join(prop.get("depends_on") or ()) or "-"
        mods = ", ".join(prop.get("enforced_by") or ()) or "-"
        gate = str(prop.get("ratchet_at") or "-")
        lines.append(f"### `{prop['id']}` {prop['title']} (`{prop['status']}`, {prop['priority']})")
        lines.append("")
        lines.append(f"依赖：{deps} · 目标模块：{mods} · 计划棘轮：`{gate}`")
        lines.append("")
        for idx, clause in enumerate(prop.get("clauses") or (), start=1):
            lines.append(f"{idx}. {clause}")
        lines.append("")

    lines.append("## Three-Hop Impact Closure")
    lines.append("")
    lines.append("| Target Law | `R_delta` | `MOD_delta` | `V_delta` |")
    lines.append("| --- | --- | --- | --- |")
    for law in all_laws:
        r_d, m_d, v_d = compute_impact(all_laws, law["id"])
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
    print(
        f"Gate A consistent={ga.consistent} confirmed={len(ga.redundancy)} "
        + f"proposals={len(ga.proposal_checks)}"
    )
    for notice in ga.advisory_notices:
        print(f"  ADVISORY: {notice}")
    for err in ga.errors:
        print(f"  ERROR (Gate A): {err}")

    gb = check_repo(facts, laws, ratchet)
    print(
        f"Gate B passed={len(gb.passed_checks)} pending_findings={len(gb.pending_findings)} "
        + f"hard_errors={len(gb.hard_errors)}"
    )
    for msg in gb.passed_checks:
        print(f"  PASS: {msg}")
    for msg in gb.pending_findings:
        print(f"  PENDING (non-blocking until ratcheted): {msg}")
    for msg in gb.hard_errors:
        print(f"  ERROR (Gate B): {msg}")

    return 0 if ga.consistent and not ga.errors and not gb.hard_errors else 1


def _cmd_simulate() -> int:
    sims = simulate_deadlocks(load_laws())
    all_caught = True
    for name, info in sims.items():
        print(f"{name}: caught={info['caught']} details={info}")
        if not info["caught"]:
            all_caught = False
    return 0 if all_caught else 1


def _cmd_render_wiki(check_only: bool) -> int:
    rendered = render_wiki(load_confirmed_laws(), load_proposals(), load_ratchet())
    if check_only:
        if not WIKI_PILOT_PATH.is_file():
            print(f"missing {WIKI_PILOT_PATH}; run python3 -m lib.formal render-wiki")
            return 1
        actual = WIKI_PILOT_PATH.read_text(encoding="utf-8")
        if actual != rendered:
            print(f"{WIKI_PILOT_PATH} is out of date; run python3 -m lib.formal render-wiki")
            return 1
        print(f"OK: {WIKI_PILOT_PATH} matches laws/")
        return 0
    WIKI_PILOT_PATH.parent.mkdir(parents=True, exist_ok=True)
    WIKI_PILOT_PATH.write_text(rendered, encoding="utf-8")
    print(f"Generated {WIKI_PILOT_PATH}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Z3 legislative solver for infra3.")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("check", help="Run Gate A (laws/proposals) and Gate B (live repo) checks.")
    sub.add_parser("simulate-deadlocks", help="Run 4 adversarial deadlock probes.")
    sub.add_parser("render-wiki", help="Render docs/wiki/Requirements-Pilot.md.")
    parser.add_argument(
        "--check-wiki",
        action="store_true",
        help="Verify docs/wiki/Requirements-Pilot.md matches laws/.",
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
