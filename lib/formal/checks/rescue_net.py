"""Pure non-Z3 repository conformance checks for L1-L2 rescue, WAN boundary, and isolation."""

from __future__ import annotations

import ipaddress
import re

from lib.formal.parsers import load_hcl_file, walk_hcl_tokens
from lib.formal.registry import register_check
from lib.formal.verify import Finding, VerifyContext
from lib.ssot import OUT_OF_POOL_HOSTS, machines_by_tier
from lib.validate import validate_flows

_HCL_FORBIDDEN_TOKENS = (*sorted(OUT_OF_POOL_HOSTS), "Sys.Modify", "Perm.Modify")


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
        if not isinstance(cap.get(k), int) or isinstance(cap.get(k), bool) or cap[k] <= 0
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
