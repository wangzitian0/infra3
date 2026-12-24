"""Rescue channels, WAN boundary, non-IaC rescue base, and multi-hop isolation laws."""

from __future__ import annotations

import ipaddress
import re
from collections import deque
from typing import Any

import z3

from lib.formal.registry import register_clauses, register_gate_b, register_predicate
from lib.formal.world import (
    HOST_ROLLBACK_MAX_MIN,
    ClauseSpec,
    GateBFinding,
    RepoCheckContext,
    SymbolicWorld,
    build_world,
    domain_axioms,
)
from lib.ssot import (
    FOLLOW_MAIN_TIERS,
    OUT_OF_POOL_HOSTS,
    all_deploy_ctrl_endpoints,
    machines_by_tier,
    prod_s3_endpoint,
    shared_endpoint,
)

_HCL_FORBIDDEN_TOKENS = (*sorted(OUT_OF_POOL_HOSTS), "Sys.Modify", "Perm.Modify")

register_clauses(
    "R-004",
    (
        ClauseSpec(1, "live_probe", "V-M1-01"),
        ClauseSpec(2, "live_probe", "V-M1-01"),
        ClauseSpec(3, "live_probe", "V-M1-01"),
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
        ClauseSpec(2, "live_probe", "V-M1-01"),
        ClauseSpec(3, "repo_ast", "V-M1-01"),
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
    return z3.And(
        z3.Implies(
            z3.Not(w.gw_up),
            z3.And(
                z3.Implies(w.cf_up, w.rescue_via_cf),
                z3.Implies(w.ts_up, w.rescue_via_ts),
            ),
        ),
        w.cf_local_audtag_enforced,
        w.root_ssh_disabled,
        w.ts_node_count <= w.ts_max_nodes,
    )


@register_predicate("r005_rescue_outside_iac")
def r005_rescue_outside_iac(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        z3.Not(w.rescue_managed_by_iac),
        w.iac_token_scoped_to_pool,
        w.workstation_fw_restricted_to_host,
        w.host_rollback_timer_minutes > 0,
        w.host_rollback_timer_minutes <= HOST_ROLLBACK_MAX_MIN,
        w.host_manual_edit_logged_to_drive,
    )


@register_predicate("r010_wan_boundary")
def r010_wan_boundary(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        w.inbound_wan_port_count == 0,
        z3.Not(w.host_accepts_public_ipv6_ra),
        z3.Not(w.pool_outbound_tcp25_allowed),
    )


@register_predicate("r011_isolation")
def r011_isolation(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        z3.Not(w.pool_reaches_home_lan_multihop),
        z3.Not(w.home_lan_device_reaches_ops),
        w.non_gw_ipfilter_enabled,
        z3.Not(w.gw_inner_ipfilter_enabled),
        w.gw_outer_ipfilter_enabled,
        z3.Not(w.ts_gw_reaches_host_or_ops),
        z3.Not(w.nonprod_reaches_prod_multihop),
        z3.Not(w.nonprod_reaches_prod_s3_multihop),
        z3.Not(w.bot_reaches_prod_multihop),
        z3.Not(w.bot_reaches_prod_s3_multihop),
        z3.Not(w.bot_reaches_openbao_or_dokploy_multihop),
        z3.Not(w.staging_access_prod_vault_or_dokploy),
        z3.Not(w.staging_access_prod_or_backup_r2),
        z3.Not(w.bot_access_prod_or_backup_r2),
    )


@register_predicate("r028_vps_one_way_wg")
def r028_vps_one_way_wg(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        w.wg_home_initiated_only,
        w.vps_public_non_wg_open_ports == 0,
        z3.Not(w.vps_initiates_to_home_or_ctrl),
    )


def _strip_hcl_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    lines: list[str] = []
    for raw in text.splitlines():
        stripped = raw.lstrip()
        if stripped.startswith("#") or stripped.startswith("//"):
            continue
        lines.append(raw)
    return "\n".join(lines)


def _flow_edges(facts: dict[str, Any]) -> list[tuple[str, str, set[int]]]:
    machines = [
        name
        for name, spec in (facts.get("machines") or {}).items()
        if isinstance(spec, dict) and not spec.get("external")
    ]
    edges: list[tuple[str, str, set[int]]] = []
    for flow in facts.get("flows") or ():
        if not flow.get("enabled", True):
            continue
        raw_src = str(flow.get("from", ""))
        dst = str(flow.get("to", ""))
        ports = {
            int(p)
            for p in (flow.get("ports") or ())
            if isinstance(p, int) and not isinstance(p, bool)
        }
        srcs = machines if raw_src == "all_vms" else [raw_src]
        for src in srcs:
            edges.append((src, dst, ports))
    return edges


def _multihop_can_reach(
    facts: dict[str, Any],
    src: str,
    target_dst: str,
    target_port: int | None = None,
) -> list[str] | None:
    """Return shortest path if src reaches target_dst(:port) directly or via SSH pivots."""
    edges = _flow_edges(facts)
    adj: dict[str, list[tuple[str, set[int]]]] = {}
    for u, v, ports in edges:
        if v == "internet" or u == v:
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
            if 22 in ports:
                if nxt == target_dst:
                    return [*path, nxt]
                if nxt not in visited:
                    visited.add(nxt)
                    q.append([*path, nxt])
    return None


@register_gate_b("R-004")
def check_r004(ctx: RepoCheckContext) -> list[GateBFinding]:
    w4 = build_world("b4_")
    premise = [
        *domain_axioms(w4, facts=ctx.facts, priors=ctx.priors),
        z3.Not(w4.gw_up),
        w4.inbound_wan_port_count == 0,
        z3.Or(w4.cf_up, w4.ts_up),
        r004_dual_rescue(w4),
    ]
    sp = z3.Solver()
    sp.add(*premise)
    s4 = z3.Solver()
    s4.add(*premise, z3.Not(w4.rescue_survives))
    ok = sp.check() == z3.sat and s4.check() == z3.unsat
    return [
        GateBFinding(
            "PASS" if ok else "FAIL",
            "non-vacuous universal proof: dual outbound rescue tunnels survive gateway outage "
            + "and every single-door failure (UNSAT)"
            if ok
            else "R-004 counterexample or vacuous premise detected",
        )
    ]


@register_gate_b("R-005")
def check_r005(ctx: RepoCheckContext) -> list[GateBFinding]:
    machines = ctx.facts["machines"]
    net_gws = set(machines_by_tier(ctx.facts, "net_gateway"))
    lan_cfg = ctx.facts.get("networks", {}).get("lan", {})
    lan_net = ipaddress.ip_network(lan_cfg["cidr"])
    lan_reserved = lan_cfg.get("reserved") or {}
    non_gw_reserved_names = {k for k in lan_reserved if k not in net_gws} | OUT_OF_POOL_HOSTS
    non_gw_reserved_ips = {str(v) for k, v in lan_reserved.items() if k not in net_gws}

    violations: list[str] = []
    cap = ctx.facts.get("capacity") or {}
    for key in ("ops00_ram_gb", "ops00_disk_gib"):
        val = cap.get(key)
        if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
            violations.append(f"out-of-pool host 'ops00' missing explicit positive capacity.{key}")
    for name, spec in machines.items():
        if name in non_gw_reserved_names:
            violations.append(f"out-of-pool host {name!r} listed as managed VM")
        if spec.get("lan_ip") is not None and name not in net_gws:
            violations.append(f"non-gateway VM {name!r} claims home LAN address {spec['lan_ip']}")
        if spec.get("external"):
            continue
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
            cleaned = _strip_hcl_comments(tf.read_text(encoding="utf-8"))
            hits = [
                tok
                for tok in _HCL_FORBIDDEN_TOKENS
                if re.search(rf"\b{re.escape(tok)}\b", cleaned)
            ]
            if hits:
                bad_refs.append(f"{tf.relative_to(ctx.root).as_posix()}:{hits}")
        findings.append(
            GateBFinding(
                "PASS" if not bad_refs else "FAIL",
                "stacks/00-foundation/*.tf references zero out-of-pool hosts or host-level privs"
                if not bad_refs
                else f"out-of-pool/host-priv reference in foundation stack: {bad_refs}",
                gate="V-M2-02",
            )
        )
    return findings


@register_gate_b("R-010")
def check_r010(ctx: RepoCheckContext) -> list[GateBFinding]:
    flows = ctx.facts.get("flows") or ()
    out_inet = any(
        f.get("enabled", True)
        and f.get("from") == "all_vms"
        and f.get("to") == "internet"
        and 25 in (f.get("deny_ports") or ())
        and 25 not in (f.get("ports") or ())
        for f in flows
    )
    smtp_allowed = any(
        f.get("enabled", True) and 25 in (f.get("ports") or ())
        for f in flows
    )
    ok = out_inet and not smtp_allowed
    detail = (
        "outbound internet policy blocks SMTP TCP 25 with zero enabled TCP 25 flows"
        if ok
        else "outbound internet policy missing active SMTP TCP 25 deny or allows TCP 25"
    )
    return [GateBFinding("PASS" if ok else "FAIL", detail)]


@register_gate_b("R-011")
def check_r011(ctx: RepoCheckContext) -> list[GateBFinding]:
    facts = ctx.facts
    machines = facts["machines"]
    non_external = [n for n, m in machines.items() if not m.get("external")]
    violations: list[str] = []
    prod_hosts = set(machines_by_tier(facts, "prod_app"))
    data_hosts = set(machines_by_tier(facts, "shared_data"))
    nonprod_and_bot = set(machines_by_tier(facts, FOLLOW_MAIN_TIERS))
    bot_hosts = set(machines_by_tier(facts, "bot_sandbox"))
    net_gws = set(machines_by_tier(facts, "net_gateway"))
    s3_host, s3_port = prod_s3_endpoint(facts)
    bao_host, bao_port = shared_endpoint(facts, "bao")
    ctrl_endpoints = all_deploy_ctrl_endpoints(facts)

    allowed_data_ports: dict[str, set[int]] = {}
    for key in ("otlp", "analytics"):
        if key in (facts.get("shared") or {}):
            host, port = shared_endpoint(facts, key)
            allowed_data_ports.setdefault(host, set()).add(port)

    edges = _flow_edges(facts)
    for src in non_external:
        for gw in net_gws:
            if src == gw:
                continue
            p_gw = _multihop_can_reach(facts, src, gw, 22)
            if p_gw:
                violations.append(f"{src}->gateway:{gw}:22 via {p_gw}")

    for src in sorted(nonprod_and_bot):
        for ph in sorted(prod_hosts):
            p_prod = _multihop_can_reach(facts, src, ph)
            if p_prod:
                violations.append(f"{src}->{ph} via {p_prod}")
        p_s3 = _multihop_can_reach(facts, src, s3_host, s3_port)
        if p_s3:
            violations.append(f"{src}->{s3_host}:{s3_port} via {p_s3}")
        pivot_hosts = {src} | {
            mid for mid in non_external if mid != src and _multihop_can_reach(facts, src, mid, 22)
        }
        for u, v, ports in edges:
            if u in pivot_hosts and v in allowed_data_ports:
                extra = sorted(ports - allowed_data_ports[v])
                if extra:
                    violations.append(f"{src}(via {u})->{v} non-telemetry ports {extra}")

    for u, v, _ports in edges:
        if u in (prod_hosts | data_hosts) and v in nonprod_and_bot:
            violations.append(f"reverse flow {u}->{v}")
        if v in bot_hosts and u != v:
            violations.append(f"inbound flow {u}->{v} into bot_sandbox")

    for src in sorted(bot_hosts):
        p_bao = _multihop_can_reach(facts, src, bao_host, bao_port)
        if p_bao:
            violations.append(f"{src}->{bao_host}:{bao_port} via {p_bao}")
        for ctrl_host, ctrl_port in ctrl_endpoints:
            p_dk = _multihop_can_reach(facts, src, ctrl_host, ctrl_port)
            if p_dk:
                violations.append(f"{src}->{ctrl_host}:{ctrl_port} via {p_dk}")

    lan_cfg = facts.get("networks", {}).get("lan", {})
    lan_net = ipaddress.ip_network(lan_cfg["cidr"])
    lan_reserved = lan_cfg.get("reserved") or {}
    lan_targets = {str(v) for v in lan_reserved.values()}
    for flow in facts.get("flows") or ():
        if not flow.get("enabled", True):
            continue
        dst = str(flow.get("to", ""))
        if dst in lan_targets:
            violations.append(f"{flow.get('from')}->home_lan:{dst}")
            continue
        try:
            if ipaddress.ip_network(dst, strict=False).overlaps(lan_net):
                violations.append(f"{flow.get('from')}->home_lan_subnet:{dst}")
        except ValueError:
            continue

    non_gw_bad_ipf = [
        name
        for name, m in machines.items()
        if not m.get("external") and name not in net_gws and m.get("ipfilter") is not True
    ]
    if non_gw_bad_ipf:
        violations.append(f"missing ipfilter on {non_gw_bad_ipf}")
    for gw in sorted(net_gws):
        if machines[gw].get("ipfilter") is not False:
            violations.append(f"gateway {gw!r} must keep inner ipfilter=false")
        gw_lan = str(machines[gw].get("lan_ip") or "")
        expected_gw_lan = str(lan_reserved.get(gw) or "")
        if not gw_lan or gw_lan != expected_gw_lan:
            violations.append(f"gateway {gw!r} lan_ip {gw_lan!r} != reserved {expected_gw_lan!r}")

    ok = not violations
    detail = (
        "multi-hop role isolation, gateway/SSH-pivot closure, "
        + "reverse-flow block, and ipfilter clean"
        if ok
        else f"isolation violations: {violations}"
    )
    return [GateBFinding("PASS" if ok else "FAIL", detail)]
