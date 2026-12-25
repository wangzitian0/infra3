"""Pure non-Z3 repository conformance checks for L1-L2 rescue, WAN boundary, and isolation."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

import networkx as nx

from lib.formal.parsers import extract_hcl_resources, hcl_unquote, load_hcl_file, walk_hcl_tokens
from lib.formal.registry import register_check
from lib.formal.verify import Finding, VerifyContext
from lib.ssot import (
    FOLLOW_MAIN_TIERS,
    OUT_OF_POOL_HOSTS,
    all_deploy_ctrl_endpoints,
    is_strict_int,
    machines_by_tier,
    prod_s3_endpoint,
    shared_endpoint,
    vps_canary_allowlist,
)

_HCL_FORBIDDEN_TOKENS = (*sorted(OUT_OF_POOL_HOSTS), "Sys.Modify", "Perm.Modify")
_ACCESS_RESOURCE_TYPES = frozenset({
    "cloudflare_zero_trust_access_application",
    "cloudflare_access_application",
    "cloudflare_zero_trust_access_policy",
    "cloudflare_access_policy",
})
_PVE_VNC_REGEX = "^/api2/json/nodes/[^/]+/(qemu|lxc)/[0-9]+/vncwebsocket$"
_ACCESS_PATH_KEYS = ("path", "domain", "destinations", "self_hosted_domains")


def _audit_access_ast(obj: Any, has_vnc_regex: bool, rel: str, bad: list[str]) -> None:
    if isinstance(obj, dict):
        raw_dec = obj.get("decision")
        dec = str(hcl_unquote(raw_dec)).lower() if isinstance(raw_dec, str) else ""
        if dec == "bypass" and not has_vnc_regex:
            bad.append(f"{rel}:unrestricted_bypass")
        elif dec == "non_identity" and not re.search(
            r"\bservice_token\b", "\n".join(walk_hcl_tokens(obj.get("include")))
        ):
            bad.append(f"{rel}:non_identity_without_service_token")
        for k, v in obj.items():
            if k != "__comments__":
                _audit_access_ast(v, has_vnc_regex, rel, bad)
    elif isinstance(obj, list):
        for item in obj:
            _audit_access_ast(item, has_vnc_regex, rel, bad)


@register_check("R-008")
def check_r008(ctx: VerifyContext) -> list[Finding]:
    shared = ctx.facts.get("shared") or {}
    public_labels = [k for k, v in shared.items() if isinstance(v, dict) and v.get("public_label")]
    findings = [
        Finding(
            "PASS" if public_labels else "FAIL",
            f"zero-client HTTPS browser rescue public_labels={sorted(public_labels)}"
            if public_labels
            else "R-008 missing public_label entries in facts.yaml shared services",
            gate="V-M1-01",
        )
    ]
    tf_files = sorted((ctx.root / "stacks").rglob("*.tf")) if (ctx.root / "stacks").is_dir() else []
    bad_access: list[str] = []
    base_access_count = 0
    for tf in tf_files:
        rel = tf.relative_to(ctx.root).as_posix()
        rows, dups, perr = extract_hcl_resources(tf, _ACCESS_RESOURCE_TYPES)
        if perr or dups:
            bad_access.append(f"{rel}:{perr or dups}")
            continue
        if not rows:
            continue
        if "10-base/" in rel:
            base_access_count += len(rows)
        for _rtype, _lbl, body in rows:
            path_vals = [body[k] for k in _ACCESS_PATH_KEYS if k in body]
            has_vnc = _PVE_VNC_REGEX in walk_hcl_tokens(path_vals)
            _audit_access_ast(body, has_vnc, rel, bad_access)
    if bad_access:
        findings.append(Finding("FAIL", f"unsafe Access policy in {bad_access}", gate="V-M2-05"))
    elif base_access_count == 0:
        findings.append(
            Finding(
                "PENDING",
                "stacks/10-base/*.tf Access resources not yet present to audit ingress policies",
                gate="V-M2-05",
            )
        )
    else:
        findings.append(
            Finding(
                "PASS",
                f"audited {base_access_count} Access resource(s): all enforce auth/service_token",
                gate="V-M2-05",
            )
        )
    return findings


@register_check("R-009")
def check_r009(ctx: VerifyContext) -> list[Finding]:
    facts = ctx.facts
    machines = facts.get("machines") or {}
    vps_hosts = set(machines_by_tier(facts, "external_vps"))
    deploy_ctrls = set(machines_by_tier(facts, "deploy_ctrl"))
    wg_net = ipaddress.ip_network(facts["networks"]["wireguard"]["cidr"])
    violations: list[str] = []

    for env_name, env_spec in (facts.get("envs") or {}).items():
        host = env_spec.get("at")
        if host not in machines or machines[host].get("external"):
            violations.append(f"env {env_name!r} maps to external/missing host {host!r}")
    for svc_name, svc_spec in (facts.get("shared") or {}).items():
        host = svc_spec.get("at")
        if host not in machines or machines[host].get("external"):
            violations.append(f"shared {svc_name!r} maps to external/missing host {host!r}")
    for app_name, app_spec in (facts.get("apps") or {}).items():
        if app_name == "canary_vps" or not isinstance(app_spec, dict):
            continue
        for env_name, host in (app_spec.get("at") or {}).items():
            if host not in machines or machines[host].get("external"):
                violations.append(f"app {app_name}[{env_name}] maps to external host {host!r}")

    for vps in sorted(vps_hosts):
        spec = machines[vps]
        if not spec.get("external"):
            violations.append(f"external_vps {vps!r} must set external: true")
        wg_raw = spec.get("wg_ip")
        try:
            if wg_raw is None or ipaddress.ip_address(str(wg_raw)) not in wg_net:
                violations.append(f"external_vps {vps!r} wg_ip {wg_raw!r} outside {wg_net}")
        except ValueError:
            violations.append(f"external_vps {vps!r} invalid wg_ip {wg_raw!r}")

    r028_confirmed = (ctx.laws_by_id.get("R-028") or {}).get("status") == "Confirmed"
    for flow in facts.get("flows") or ():
        if not flow.get("enabled", True):
            continue
        src, dst = str(flow.get("from", "")), str(flow.get("to", ""))
        if dst in vps_hosts and src not in deploy_ctrls:
            violations.append(f"enabled home runtime flow {src}->{dst} couples to external_vps")
        if src in vps_hosts and not r028_confirmed:
            violations.append(f"enabled inbound VPS flow {src}->{dst} before R-028 ratification")

    return [
        Finding(
            "PASS" if not violations else "FAIL",
            "home envs/shared/rustfs run strictly on local VMs with zero runtime VPS flows"
            if not violations
            else f"VPS decoupling violations: {violations}",
            gate="V-M2-01",
        )
    ]


def flow_edges(facts: dict[str, Any]) -> list[tuple[str, str, set[int]]]:
    """Expand enabled flows (including 'all_vms') into (src, dst, port_set) edges."""
    pool = [
        name for name, spec in (facts.get("machines") or {}).items()
        if isinstance(spec, dict) and not spec.get("external")
    ]
    edges: list[tuple[str, str, set[int]]] = []
    for flow in facts.get("flows") or ():
        if not flow.get("enabled", True):
            continue
        raw_src, dst = str(flow.get("from", "")), str(flow.get("to", ""))
        ports = {int(p) for p in (flow.get("ports") or ()) if is_strict_int(p)}
        for src in (pool if raw_src == "all_vms" else [raw_src]):
            edges.append((src, dst, ports))
    return edges


def multihop_can_reach(
    facts: dict[str, Any], src: str, target_dst: str, target_port: int | None = None
) -> list[str] | None:
    """Return shortest path if src reaches target_dst(:port) directly or via SSH (22) pivots."""
    pivot_graph = nx.DiGraph()
    direct_sources: set[str] = set()
    for u, v, ports in flow_edges(facts):
        if v == "internet" or u == v:
            continue
        if v == target_dst and (target_port is None or target_port in ports or 22 in ports):
            direct_sources.add(u)
        if 22 in ports:
            pivot_graph.add_edge(u, v)
    if src in direct_sources:
        return [src, target_dst]
    if src not in pivot_graph:
        return None
    best: list[str] | None = None
    for mid in sorted(direct_sources):
        if mid not in pivot_graph or not nx.has_path(pivot_graph, src, mid):
            continue
        path = [*nx.shortest_path(pivot_graph, src, mid), target_dst]
        if best is None or len(path) < len(best):
            best = path
    return best


def validate_flows(facts: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    machines = facts["machines"]
    non_ext = [n for n, m in machines.items() if isinstance(m, dict) and not m.get("external")]
    lan_net = ipaddress.ip_network(facts["networks"]["lan"]["cidr"])
    reserved_lan = set(facts["networks"]["lan"]["reserved"].values())
    canary_allowlist = vps_canary_allowlist(facts)
    bao_host, bao_port = shared_endpoint(facts, "bao")
    s3_host, s3_port = prod_s3_endpoint(facts)
    ctrl_eps = all_deploy_ctrl_endpoints(facts)
    net_gws = set(machines_by_tier(facts, "net_gateway"))
    bot_hosts = set(machines_by_tier(facts, "bot_sandbox"))
    nonprod_and_bot = set(machines_by_tier(facts, FOLLOW_MAIN_TIERS))
    prod_hosts = set(machines_by_tier(facts, "prod_app"))
    data_hosts = set(machines_by_tier(facts, "shared_data"))
    vps_hosts = set(machines_by_tier(facts, "external_vps"))
    allowed_data_ports: dict[str, set[int]] = {}
    for key in ("otlp", "analytics"):
        if key in (facts.get("shared") or {}):
            h, p = shared_endpoint(facts, key)
            allowed_data_ports.setdefault(h, set()).add(p)

    for idx, flow in enumerate(facts.get("flows", ())):
        src, dst = flow.get("from"), flow.get("to")
        ports, deny_ports = flow.get("ports"), flow.get("deny_ports", ())
        enabled, phase = flow.get("enabled", True), flow.get("phase")
        if not isinstance(ports, list) or not ports or not all(
            is_strict_int(p) and 1 <= p <= 65535 for p in ports
        ):
            errors.append(f"flow[{idx}]: ports must be a non-empty list of valid integer ports")
            continue
        if src not in machines and src != "all_vms":
            errors.append(f"flow[{idx}]: unknown source {src!r}")
        if dst not in machines and dst != "internet":
            errors.append(f"flow[{idx}]: unknown destination {dst!r}")
        if enabled and dst in reserved_lan:
            errors.append(f"flow[{idx}]: forbidden flow targeting LAN/management {dst!r}")
        elif enabled and isinstance(dst, str) and dst not in machines and dst != "internet":
            try:
                if ipaddress.ip_network(dst, strict=False).overlaps(lan_net):
                    errors.append(f"flow[{idx}]: forbidden flow overlapping LAN {dst!r}")
            except ValueError:
                # Non-CIDR symbolic destination; already validated against machines/internet above.
                pass
        if enabled and 25 in ports:
            errors.append(f"flow[{idx}]: SMTP TCP 25 is forbidden on enabled flows (R-010)")
        if enabled and dst in net_gws and 22 in ports:
            errors.append(f"flow[{idx}]: SSH to gateway {dst!r}:22 exposes $HOME_LAN_CIDR (R-011)")
        if src in bot_hosts and enabled and dst == bao_host and bao_port in ports:
            errors.append(
                f"flow[{idx}]: {src} must not reach {bao_host}:{bao_port} OpenBao (R-011)"
            )
        if enabled and src in (prod_hosts | data_hosts) and dst in nonprod_and_bot:
            errors.append(
                f"flow[{idx}]: reverse flow {src}->{dst} violates one-way egress (R-011)"
            )
        if enabled and dst in bot_hosts and src != dst:
            errors.append(
                f"flow[{idx}]: inbound flow {src}->{dst} into bot_sandbox is forbidden (R-011)"
            )
        if src in vps_hosts and enabled:
            allow = canary_allowlist.get(dst)
            if phase != "m3_8_canary":
                errors.append(f"flow[{idx}]: pre-wipe {src} cannot have enabled flow to {dst!r}")
            elif allow is None or not set(ports).issubset(allow):
                errors.append(
                    f"flow[{idx}]: {src} canary flow to {dst!r}:{ports} exceeds allowlist"
                )
        if (src in nonprod_and_bot or src == "all_vms") and enabled:
            if dst in prod_hosts:
                errors.append(f"flow[{idx}]: {src} must not reach {dst} (Q9 isolation)")
            if dst == s3_host and s3_port in ports:
                errors.append(f"flow[{idx}]: {src} must not reach {s3_host}:{s3_port} prod S3 (Q9)")
        if src == "all_vms" and dst == "internet":
            if not isinstance(deny_ports, list) or 25 not in deny_ports:
                errors.append(f"flow[{idx}]: outbound internet flow must deny port 25")

    edges = flow_edges(facts)
    for src in non_ext:
        for gw in sorted(net_gws):
            if src != gw and (p := multihop_can_reach(facts, src, gw, 22)):
                errors.append(f"{src}->gateway:{gw}:22 via {p}")
    for src in sorted(nonprod_and_bot):
        for ph in sorted(prod_hosts):
            if p := multihop_can_reach(facts, src, ph):
                errors.append(f"{src}->{ph} via {p}")
        if p := multihop_can_reach(facts, src, s3_host, s3_port):
            errors.append(f"{src}->{s3_host}:{s3_port} via {p}")
        pivots = {src} | {
            mid for mid in non_ext if mid != src and multihop_can_reach(facts, src, mid, 22)
        }
        for u, v, ports in edges:
            if u in pivots and v in allowed_data_ports:
                if extra := sorted(ports - allowed_data_ports[v]):
                    errors.append(f"{src}(via {u})->{v} non-telemetry ports {extra}")
    for src in sorted(bot_hosts):
        for h, port in [(bao_host, bao_port), *ctrl_eps]:
            if p := multihop_can_reach(facts, src, h, port):
                errors.append(f"{src}->{h}:{port} via {p}")
    return errors


@register_check("R-004")
def check_r004(ctx: VerifyContext) -> list[Finding]:
    ts_p = ctx.priors["vendor_and_platform_priors"]["tailscale_free_plan"]
    max_nodes = ts_p["max_rescue_mgmt_nodes"]
    net_gws = set(machines_by_tier(ctx.facts, "net_gateway"))
    lan_reserved = (ctx.facts.get("networks", {}).get("lan", {}) or {}).get("reserved") or {}
    errs: list[str] = []
    if max_nodes > 3:
        errs.append(f"tailscale max_rescue_mgmt_nodes={max_nodes} > 3")
    if "pve_host" not in lan_reserved:
        errs.append("networks.lan.reserved missing pve_host")
    if not (net_gws & set(lan_reserved)):
        errs.append("networks.lan.reserved missing declared net_gateway")
    if len(net_gws) > 1:
        errs.append(f"expected <= 1 net_gateway Tailscale node in pool (got {sorted(net_gws)})")
    return [
        Finding(
            "PASS" if not errs else "FAIL",
            f"rescue inventory verified: tailscale cap={max_nodes}<=3, "
            + f"reserved={sorted(lan_reserved)}"
            if not errs
            else f"R-004 rescue inventory violations: {errs}",
        )
    ]


@register_check("R-005")
def check_r005(ctx: VerifyContext) -> list[Finding]:
    machines = ctx.facts["machines"]
    net_gws = set(machines_by_tier(ctx.facts, "net_gateway"))
    lan_cfg = ctx.facts.get("networks", {}).get("lan", {})
    lan_net = ipaddress.ip_network(lan_cfg["cidr"])
    lan_reserved = lan_cfg.get("reserved") or {}
    non_gw_names = {k for k in lan_reserved if k not in net_gws} | OUT_OF_POOL_HOSTS
    non_gw_ips = {str(v) for k, v in lan_reserved.items() if k not in net_gws}
    cap = ctx.facts.get("capacity") or {}
    violations = [
        f"out-of-pool host 'ops00' missing explicit positive capacity.{k}"
        for k in ("ops00_ram_gb", "ops00_disk_gib")
        if not is_strict_int(cap.get(k)) or cap[k] <= 0
    ]
    for name, spec in machines.items():
        if name in non_gw_names:
            violations.append(f"out-of-pool host {name!r} listed as managed VM")
        if spec.get("lan_ip") is not None and name not in net_gws:
            violations.append(f"non-gateway VM {name!r} claims home LAN address {spec['lan_ip']}")
        if spec.get("external"):
            continue
        if ipaddress.ip_address(str(spec["ip"])) in lan_net:
            violations.append(f"managed VM {name!r} uses home LAN address {spec['ip']}")
        if spec.get("lan_ip") is not None and str(spec["lan_ip"]) in non_gw_ips:
            violations.append(f"managed VM {name!r} claims reserved host IP {spec['lan_ip']}")
    findings = [
        Finding(
            "PASS" if not violations else "FAIL",
            "out-of-pool rescue/operator hosts excluded from IaC-managed machines"
            if not violations
            else f"rescue-base violations: {violations}",
            gate="V-M2-01",
        )
    ]
    tf_files = sorted((ctx.root / "stacks" / "00-foundation").rglob("*.tf"))
    if not tf_files:
        findings.append(
            Finding("PENDING", "stacks/00-foundation/*.tf not yet present", gate="V-M2-02")
        )
    else:
        bad_refs: list[str] = []
        for tf in tf_files:
            rel = tf.relative_to(ctx.root).as_posix()
            try:
                tokens = "\n".join(walk_hcl_tokens(load_hcl_file(tf)))
            except ValueError as exc:
                bad_refs.append(f"{rel}:{exc}")
                continue
            hits = [
                tok for tok in _HCL_FORBIDDEN_TOKENS if re.search(rf"\b{re.escape(tok)}\b", tokens)
            ]
            if hits:
                bad_refs.append(f"{rel}:{hits}")
        findings.append(
            Finding(
                "PASS" if not bad_refs else "FAIL",
                "stacks/00-foundation/*.tf references zero out-of-pool hosts or host-level privs"
                if not bad_refs
                else f"out-of-pool/host-priv reference in foundation stack: {bad_refs}",
                gate="V-M2-02",
            )
        )
    return findings


@register_check("R-010")
def check_r010(ctx: VerifyContext) -> list[Finding]:
    flows = ctx.facts.get("flows") or ()
    out_inet = any(
        f.get("enabled", True) and f.get("from") == "all_vms" and f.get("to") == "internet"
        and 25 in (f.get("deny_ports") or ()) and 25 not in (f.get("ports") or ())
        for f in flows
    )
    smtp_allowed = any(f.get("enabled", True) and 25 in (f.get("ports") or ()) for f in flows)
    ok = out_inet and not smtp_allowed
    return [
        Finding(
            "PASS" if ok else "FAIL",
            "outbound internet policy blocks SMTP TCP 25 with zero enabled TCP 25 flows"
            if ok
            else "outbound internet policy missing active SMTP TCP 25 deny or allows TCP 25",
        )
    ]


@register_check("R-011")
def check_r011(ctx: VerifyContext) -> list[Finding]:
    facts = ctx.facts
    machines = facts["machines"]
    net_gws = set(machines_by_tier(facts, "net_gateway"))
    lan_reserved = (facts.get("networks", {}).get("lan", {}) or {}).get("reserved") or {}
    violations = [
        e for e in validate_flows(facts)
        if "SMTP TCP 25" not in e and "deny port 25" not in e
    ]
    bad_ipf = [
        n for n, m in machines.items()
        if not m.get("external") and n not in net_gws and m.get("ipfilter") is not True
    ]
    if bad_ipf:
        violations.append(f"missing ipfilter on {bad_ipf}")
    for gw in sorted(net_gws):
        if machines[gw].get("ipfilter") is not False:
            violations.append(f"gateway {gw!r} must keep inner ipfilter=false")
        gw_lan = str(machines[gw].get("lan_ip") or "")
        exp_lan = str(lan_reserved.get(gw) or "")
        if not gw_lan or gw_lan != exp_lan:
            violations.append(f"gateway {gw!r} lan_ip mismatch with reserved LAN IP")
    return [
        Finding(
            "PASS" if not violations else "FAIL",
            "multi-hop role isolation, gateway/SSH-pivot closure, "
            + "reverse-flow block, and ipfilter clean"
            if not violations
            else f"isolation violations: {violations}",
        )
    ]
