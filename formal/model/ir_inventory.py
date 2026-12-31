"""The network flows. The rest moved to lib/repo_reading, which the older model reads from here
until it is removed."""

from __future__ import annotations

import ipaddress

from formal.engine.registry import (
    EDGE_KINDS,
    RepoIR,
    detect_untracked_ir_literals,
    record_ir_error,
)
from lib.repo_reading.capacity import (  # noqa: F401
    extract_capacity,
)
from lib.repo_reading.inventory import (  # noqa: F401
    KEEP_TRUE_TIERS,
    OUT_OF_POOL_HOSTS,
    PRODUCTION_PINNED_TIERS,
    REQUIRED_KEEP_TIERS,
    RETIRED_RUNNER_RE,
    THIN_POOL_DEFAULT_MAX_RATIO,
    VALID_TIERS,
    compute_disk_summary,
    compute_ram_summary,
    dns_port,
    validate_production_json,
    vps_canary_allowlist,
)
from lib.ssot import (
    FOLLOW_MAIN_TIERS,
    all_deploy_ctrl_endpoints,
    is_strict_int,
    machines_by_tier,
    prod_s3_endpoint,
    shared_endpoint,
)

__all__ = [
    "EDGE_KINDS",
    "KEEP_TRUE_TIERS",
    "OUT_OF_POOL_HOSTS",
    "PRODUCTION_PINNED_TIERS",
    "REQUIRED_KEEP_TIERS",
    "RETIRED_RUNNER_RE",
    "THIN_POOL_DEFAULT_MAX_RATIO",
    "VALID_TIERS",
    "RepoIR",
    "compute_disk_summary",
    "compute_ram_summary",
    "detect_untracked_ir_literals",
    "dns_port",
    "extract_capacity",
    "extract_flows",
    "record_ir_error",
    "validate_production_json",
    "vps_canary_allowlist",
]


def extract_flows(ir: RepoIR, *, r028_confirmed: bool = False) -> None:
    facts = ir.facts
    machines = facts.get("machines") or {}
    pool = [n for n, m in machines.items() if isinstance(m, dict) and not m.get("external")]
    lan_net = ipaddress.ip_network(facts["networks"]["lan"]["cidr"])
    reserved_lan = set((facts["networks"]["lan"].get("reserved") or {}).values())
    canary_allow = vps_canary_allowlist(facts)
    bao_host, bao_port = shared_endpoint(facts, "bao")
    s3_host, s3_port = prod_s3_endpoint(facts)
    ctrl_eps = set(all_deploy_ctrl_endpoints(facts))
    ctrl_ports = {p for _h, p in ctrl_eps}
    pivot_ctrl_hosts = set(machines_by_tier(facts, "deploy_ctrl")) | set(
        machines_by_tier(facts, "nonprod_app")
    )
    net_gws = set(machines_by_tier(facts, "net_gateway"))
    prod_hosts = set(machines_by_tier(facts, "prod_app"))
    data_hosts = set(machines_by_tier(facts, "shared_data"))
    nonprod_and_bot = set(machines_by_tier(facts, FOLLOW_MAIN_TIERS))
    bot_hosts = set(machines_by_tier(facts, "bot_sandbox"))
    vps_hosts = set(machines_by_tier(facts, "external_vps"))
    allowed_data_ports: dict[str, set[int]] = {}
    for key in ("otlp", "analytics"):
        if key in (facts.get("shared") or {}):
            h, p = shared_endpoint(facts, key)
            allowed_data_ports.setdefault(h, set()).add(p)

    b = ir.scalar_bindings
    b["pool_outbound_tcp25_allowed"] = False
    ir.assume("inbound_wan_port_count", 0, "L1 home router WAN port table outside IaC (R-010)")
    ir.assume(
        "host_accepts_public_ipv6_ra",
        False,
        "L1 PVE host accept_ra=0 sysctl outside IaC (R-010)",
    )
    b["reverse_prod_or_data_to_nonprod"] = False
    b["inbound_to_bot_sandbox"] = False
    b["vps_flow_exceeds_canary_allowlist"] = False
    b["home_runtime_depends_on_vps"] = False
    b["vps_federation_enabled_in_facts"] = False
    ir.assume(
        "ts_gw_reaches_host_or_ops",
        False,
        "Tailscale ACL policy managed in Tailscale admin console (R-011)",
    )
    ir.assume(
        "home_lan_device_reaches_ops",
        False,
        "L1 out-of-pool <ops00-vmid>.fw managed outside IaC (R-005, R-011)",
    )

    has_out_inet_deny25 = False
    r09_bad: list[str] = []
    r11_bad: list[str] = []
    for idx, flow in enumerate(facts.get("flows") or ()):
        src, dst = flow.get("from"), flow.get("to")
        ports, deny_ports = flow.get("ports"), flow.get("deny_ports", ())
        enabled, phase = flow.get("enabled", True), flow.get("phase")
        if (
            not isinstance(ports, list)
            or not ports
            or not all(is_strict_int(p) and 1 <= p <= 65535 for p in ports)
        ):
            record_ir_error(
                ir,
                "R-011",
                "V-M2-01",
                f"flow[{idx}]: ports must be a non-empty list of valid integer ports",
            )
            continue
        if src not in machines and src != "all_vms":
            record_ir_error(ir, "R-011", "V-M2-01", f"flow[{idx}]: unknown source {src!r}")
            continue
        if dst not in machines and dst != "internet":
            detail = f"flow[{idx}]: unknown destination {dst!r}"
            if enabled:
                try:
                    if ipaddress.ip_network(str(dst), strict=False).overlaps(lan_net):
                        detail = f"flow[{idx}]: forbidden flow overlapping LAN {dst!r}"
                        r11_bad.append(detail)
                except ValueError:
                    # Non-CIDR unknown symbolic destination; still rejected unconditionally below.
                    pass
            record_ir_error(ir, "R-011", "V-M2-01", detail)
            continue
        if not enabled:
            continue
        if dst in reserved_lan:
            r11_bad.append(f"flow[{idx}]: forbidden flow targeting LAN/management {dst!r}")
            continue
        if 25 in ports:
            b["pool_outbound_tcp25_allowed"] = True
        if src == "all_vms" and dst == "internet" and 25 in (deny_ports or ()) and 25 not in ports:
            has_out_inet_deny25 = True
        if dst == "internet":
            continue

        if dst in vps_hosts and src not in set(machines_by_tier(facts, "deploy_ctrl")):
            b["home_runtime_depends_on_vps"] = True
            r09_bad.append(f"enabled home runtime flow {src}->{dst} couples to external_vps")
        if src in vps_hosts:
            b["vps_federation_enabled_in_facts"] = True
            if not r028_confirmed:
                r09_bad.append(f"enabled inbound VPS flow {src}->{dst} before R-028 ratification")
            allow = canary_allow.get(dst)
            if phase != "m3_8_canary" or allow is None or not set(ports).issubset(allow):
                b["vps_flow_exceeds_canary_allowlist"] = True
                r11_bad.append(
                    f"flow[{idx}]: {src} canary flow to {dst!r}:{ports} exceeds allowlist"
                )

        sources = pool if src == "all_vms" else [str(src)]
        port_set = {int(p) for p in ports}
        lbl = f"flow({src}->{dst}:{sorted(port_set)})"
        for s_node in sources:
            if s_node == dst:
                continue
            ir.flow_edges_by_kind["any_flow_edge"][(s_node, dst)] = lbl
            if 22 in port_set or (dst in pivot_ctrl_hosts and bool(port_set & ctrl_ports)):
                ir.flow_edges_by_kind["ssh_edge"][(s_node, dst)] = lbl
                if 22 in port_set and dst in net_gws:
                    r11_bad.append(f"{s_node}->gateway:{dst}:22")
            if dst == s3_host and (s3_port in port_set or 22 in port_set):
                ir.flow_edges_by_kind["prod_s3_edge"][(s_node, dst)] = lbl
            if dst == bao_host and (bao_port in port_set or 22 in port_set):
                ir.flow_edges_by_kind["bao_edge"][(s_node, dst)] = lbl
            if any(h == dst and (p in port_set or 22 in port_set) for h, p in ctrl_eps):
                ir.flow_edges_by_kind["ctrl_edge"][(s_node, dst)] = lbl
            if dst in allowed_data_ports and (port_set - allowed_data_ports[dst]):
                ir.flow_edges_by_kind["non_telemetry_data_edge"][(s_node, dst)] = lbl
                extra = sorted(port_set - allowed_data_ports[dst])
                r11_bad.append(f"{s_node}->{dst} non-telemetry ports {extra}")
            if s_node in (prod_hosts | data_hosts) and dst in nonprod_and_bot:
                b["reverse_prod_or_data_to_nonprod"] = True
                r11_bad.append(f"reverse flow {s_node}->{dst} violates one-way egress (R-011)")
            if dst in bot_hosts:
                b["inbound_to_bot_sandbox"] = True
                r11_bad.append(f"inbound flow {s_node}->{dst} into bot_sandbox")

    if not has_out_inet_deny25:
        b["pool_outbound_tcp25_allowed"] = True
    bad_ipf = [
        n
        for n, m in machines.items()
        if not m.get("external") and n not in net_gws and m.get("ipfilter") is not True
    ]
    b["non_gw_ipfilter_enabled"] = not bad_ipf
    lan_reserved = facts["networks"]["lan"].get("reserved") or {}
    gw_inner_bad = any(machines[gw].get("ipfilter") is not False for gw in net_gws)
    gw_outer_bad = any(
        not str(machines[gw].get("lan_ip") or "")
        or str(machines[gw].get("lan_ip")) != str(lan_reserved.get(gw) or "")
        for gw in net_gws
    )
    b["gw_inner_ipfilter_enabled"] = gw_inner_bad
    b["gw_outer_ipfilter_enabled"] = not gw_outer_bad
    if gw_inner_bad:
        for gw in sorted(net_gws):
            if machines[gw].get("ipfilter") is not False:
                r11_bad.append(f"gateway {gw!r} must keep inner ipfilter=false")
    if gw_outer_bad:
        for gw in sorted(net_gws):
            if not str(machines[gw].get("lan_ip") or "") or str(
                machines[gw].get("lan_ip")
            ) != str(lan_reserved.get(gw) or ""):
                r11_bad.append(f"gateway {gw!r} lan_ip mismatch with reserved LAN IP")
    if bad_ipf:
        r11_bad.append(f"missing ipfilter on {bad_ipf}")
    if r09_bad:
        ir.fail_context[("R-009", "V-M2-01")] = f"VPS decoupling violations: {r09_bad}"
    if r11_bad:
        ir.fail_context[("R-011", "V-M2-01")] = f"isolation violations: {r11_bad}"
