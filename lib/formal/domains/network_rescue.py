"""Rescue channels, WAN boundary, non-IaC rescue base, and multi-hop isolation laws."""

from __future__ import annotations

import ipaddress
import re

import z3

from lib.formal.domains._parsers import load_hcl_file, walk_hcl_tokens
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
from lib.ssot import OUT_OF_POOL_HOSTS, machines_by_tier
from lib.validate import validate_flows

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
            z3.And(z3.Implies(w.cf_up, w.rescue_via_cf), z3.Implies(w.ts_up, w.rescue_via_ts)),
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


@register_gate_b("R-004")
def check_r004(ctx: RepoCheckContext) -> list[GateBFinding]:
    w4 = build_world("b4_")
    premise = [
        *domain_axioms(w4, facts=ctx.facts, priors=ctx.priors),
        z3.Not(w4.gw_up), w4.inbound_wan_port_count == 0,
        z3.Or(w4.cf_up, w4.ts_up), r004_dual_rescue(w4),
    ]
    sp, s4 = z3.Solver(), z3.Solver()
    sp.add(*premise)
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
        GateBFinding(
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
            GateBFinding("PENDING", "stacks/00-foundation/*.tf not yet present", gate="V-M2-02")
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
        f.get("enabled", True) and f.get("from") == "all_vms" and f.get("to") == "internet"
        and 25 in (f.get("deny_ports") or ()) and 25 not in (f.get("ports") or ())
        for f in flows
    )
    smtp_allowed = any(f.get("enabled", True) and 25 in (f.get("ports") or ()) for f in flows)
    ok = out_inet and not smtp_allowed
    return [
        GateBFinding(
            "PASS" if ok else "FAIL",
            "outbound internet policy blocks SMTP TCP 25 with zero enabled TCP 25 flows"
            if ok
            else "outbound internet policy missing active SMTP TCP 25 deny or allows TCP 25",
        )
    ]


@register_gate_b("R-011")
def check_r011(ctx: RepoCheckContext) -> list[GateBFinding]:
    facts = ctx.facts
    machines = facts["machines"]
    net_gws = set(machines_by_tier(facts, "net_gateway"))
    lan_reserved = (facts.get("networks", {}).get("lan", {}) or {}).get("reserved") or {}
    # Delegate flow/multi-hop/SSH-pivot isolation checks to single SSOT validate_flows.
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
    ok = not violations
    return [
        GateBFinding(
            "PASS" if ok else "FAIL",
            "multi-hop role isolation, gateway/SSH-pivot closure, "
            + "reverse-flow block, and ipfilter clean"
            if ok
            else f"isolation violations: {violations}",
        )
    ]
