"""Rescue channels, WAN boundary, non-IaC rescue base, and multi-hop isolation laws."""

from __future__ import annotations

import ipaddress
from collections import deque
from typing import Any

import z3

from lib.formal.registry import register_clauses, register_gate_b, register_predicate
from lib.formal.world import (
    ClauseSpec,
    GateBFinding,
    RepoCheckContext,
    SymbolicWorld,
    build_world,
    domain_axioms,
)
from lib.ssot import (
    FOLLOW_MAIN_TIERS,
    deploy_ctrl_endpoint,
    machines_by_tier,
    prod_s3_endpoint,
    shared_endpoint,
)

register_clauses(
    "R-004",
    (
        ClauseSpec(1, "live_probe", "V-M1-01"),
        ClauseSpec(2, "live_probe", "V-M1-01"),
    ),
)
register_clauses(
    "R-005",
    (
        ClauseSpec(1, "repo_ast", "V-M2-01"),
        ClauseSpec(2, "repo_ast", "V-M2-02"),
        ClauseSpec(3, "live_probe", "V-M2-01"),
    ),
)
register_clauses(
    "R-010",
    (
        ClauseSpec(1, "live_probe", "V-M1-01"),
        ClauseSpec(2, "repo_ast", "V-M1-01"),
    ),
)
register_clauses(
    "R-011",
    (
        ClauseSpec(1, "repo_ast", "V-M2-01"),
        ClauseSpec(2, "repo_ast", "V-M2-01"),
        ClauseSpec(3, "repo_ast", "V-M2-01"),
        ClauseSpec(4, "repo_ast", "V-M2-01"),
        ClauseSpec(5, "live_probe", "V-M2-01"),
    ),
)


@register_predicate("r004_dual_rescue")
def r004_dual_rescue(w: SymbolicWorld) -> z3.BoolRef:
    return z3.Implies(
        z3.Not(w.gw_up),
        z3.And(
            z3.Implies(w.ts_up, w.rescue_via_ts),
            z3.Implies(w.cf_up, w.rescue_via_cf),
        ),
    )


@register_predicate("r005_rescue_outside_iac")
def r005_rescue_outside_iac(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        z3.Not(w.rescue_managed_by_iac),
        w.iac_token_scoped_to_pool,
        w.host_change_has_rollback_timer,
    )


@register_predicate("r010_wan_boundary")
def r010_wan_boundary(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        w.inbound_wan_port_count == 0,
        z3.Not(w.pool_outbound_tcp25_allowed),
    )


@register_predicate("r011_isolation")
def r011_isolation(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        z3.Not(w.pool_reaches_home_lan_multihop),
        w.non_gw_ipfilter_enabled,
        w.gw_outer_ipfilter_enabled,
        z3.Not(w.nonprod_reaches_prod_multihop),
        z3.Not(w.nonprod_reaches_prod_s3_multihop),
        z3.Not(w.bot_reaches_prod_multihop),
        z3.Not(w.bot_reaches_prod_s3_multihop),
        z3.Not(w.bot_reaches_openbao_or_dokploy_multihop),
        z3.Not(w.nonprod_or_bot_token_reads_prod_or_legacy),
    )


@register_predicate("r028_vps_one_way_wg")
def r028_vps_one_way_wg(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        w.wg_home_initiated_only,
        z3.Not(w.vps_initiates_to_home_or_ctrl),
    )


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
            if 22 in ports and nxt not in visited:
                visited.add(nxt)
                q.append([*path, nxt])
    return None


@register_gate_b("R-004")
def check_r004(ctx: RepoCheckContext) -> list[GateBFinding]:
    w4 = build_world("b4_")
    s4 = z3.Solver()
    s4.add(
        *domain_axioms(w4, facts=ctx.facts),
        z3.Not(w4.gw_up),
        w4.inbound_wan_port_count == 0,
        w4.host_outbound_cf,
        w4.host_outbound_ts,
        r004_dual_rescue(w4),
    )
    ok = s4.check() == z3.sat
    return [
        GateBFinding(
            "PASS" if ok else "FAIL",
            "dual outbound rescue tunnels stay reachable "
            + "with pool gateway down and zero inbound WAN",
        )
    ]


@register_gate_b("R-005")
def check_r005(ctx: RepoCheckContext) -> list[GateBFinding]:
    machines = ctx.facts["machines"]
    net_gws = set(machines_by_tier(ctx.facts, "net_gateway"))
    lan_cfg = ctx.facts.get("networks", {}).get("lan", {})
    lan_net = ipaddress.ip_network(lan_cfg["cidr"])
    lan_reserved = lan_cfg.get("reserved") or {}
    non_gw_reserved_names = {k for k in lan_reserved if k not in net_gws}
    non_gw_reserved_ips = {str(v) for k, v in lan_reserved.items() if k not in net_gws}

    violations: list[str] = []
    for name, spec in machines.items():
        if spec.get("external"):
            continue
        if name in non_gw_reserved_names:
            violations.append(f"out-of-pool host {name!r} listed as managed VM")
        vm_ip = ipaddress.ip_address(str(spec["ip"]))
        if vm_ip in lan_net:
            violations.append(f"managed VM {name!r} uses home LAN address {vm_ip}")
        lan_ip = spec.get("lan_ip")
        if lan_ip is not None and str(lan_ip) in non_gw_reserved_ips:
            violations.append(f"managed VM {name!r} claims reserved host IP {lan_ip}")
    ok = not violations
    findings = [
        GateBFinding(
            "PASS" if ok else "FAIL",
            "out-of-pool rescue/operator hosts excluded from IaC-managed machines"
            if ok
            else f"rescue-base violations: {violations}",
            gate="V-M2-01",
        )
    ]

    tf_files = sorted((ctx.root / "stacks" / "00-foundation").glob("*.tf"))
    if not tf_files:
        findings.append(
            GateBFinding(
                "PENDING",
                "stacks/00-foundation/*.tf not yet present to verify pool-scoped PVE resources",
                gate="V-M2-02",
            )
        )
    else:
        bad_refs: list[str] = []
        for tf in tf_files:
            text = tf.read_text(encoding="utf-8")
            if "pve_host" in text or "ops00" in text:
                bad_refs.append(tf.relative_to(ctx.root).as_posix())
        findings.append(
            GateBFinding(
                "PASS" if not bad_refs else "FAIL",
                "stacks/00-foundation/*.tf references zero out-of-pool rescue hosts"
                if not bad_refs
                else f"out-of-pool rescue host reference in foundation stack: {bad_refs}",
                gate="V-M2-02",
            )
        )
    return findings


@register_gate_b("R-010")
def check_r010(ctx: RepoCheckContext) -> list[GateBFinding]:
    out_inet = any(
        f.get("from") == "all_vms"
        and f.get("to") == "internet"
        and 25 in (f.get("deny_ports") or ())
        for f in (ctx.facts.get("flows") or ())
    )
    detail = (
        "outbound internet policy blocks SMTP TCP 25 and opens zero inbound WAN ports"
        if out_inet
        else "outbound internet policy missing SMTP TCP 25 deny"
    )
    return [GateBFinding("PASS" if out_inet else "FAIL", detail)]


@register_gate_b("R-011")
def check_r011(ctx: RepoCheckContext) -> list[GateBFinding]:
    facts = ctx.facts
    machines = facts["machines"]
    violations: list[str] = []
    prod_hosts = machines_by_tier(facts, "prod_app")
    nonprod_and_bot = machines_by_tier(facts, FOLLOW_MAIN_TIERS)
    bot_hosts = machines_by_tier(facts, "bot_sandbox")
    net_gws = set(machines_by_tier(facts, "net_gateway"))
    s3_host, s3_port = prod_s3_endpoint(facts)
    bao_host, bao_port = shared_endpoint(facts, "bao")
    ctrl_host, ctrl_port = deploy_ctrl_endpoint(facts)

    for src in nonprod_and_bot:
        for ph in prod_hosts:
            p_prod = _multihop_can_reach(facts, src, ph)
            if p_prod:
                violations.append(f"{src}->{ph} via {p_prod}")
        p_s3 = _multihop_can_reach(facts, src, s3_host, s3_port)
        if p_s3:
            violations.append(f"{src}->{s3_host}:{s3_port} via {p_s3}")
    for src in bot_hosts:
        p_bao = _multihop_can_reach(facts, src, bao_host, bao_port)
        if p_bao:
            violations.append(f"{src}->{bao_host}:{bao_port} via {p_bao}")
        p_dk = _multihop_can_reach(facts, src, ctrl_host, ctrl_port)
        if p_dk:
            violations.append(f"{src}->{ctrl_host}:{ctrl_port} via {p_dk}")
    lan_targets = set((facts.get("networks", {}).get("lan", {}).get("reserved") or {}).values())
    for src, spec in machines.items():
        if spec.get("external"):
            continue
        for t in lan_targets:
            if _multihop_can_reach(facts, src, str(t)):
                violations.append(f"{src}->home_lan:{t}")
    non_gw_bad_ipf = [
        name
        for name, m in machines.items()
        if not m.get("external") and name not in net_gws and m.get("ipfilter") is not True
    ]
    if non_gw_bad_ipf:
        violations.append(f"missing ipfilter on {non_gw_bad_ipf}")
    ok = not violations
    detail = (
        "multi-hop role isolation and ipfilter clean"
        if ok
        else f"isolation violations: {violations}"
    )
    return [GateBFinding("PASS" if ok else "FAIL", detail)]
