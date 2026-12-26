"""Per-stack OpenTofu `tofu show -json` plan IR extractors covering all 7 stacks."""

from __future__ import annotations

import json
import re
from typing import Any

from lib.formal.domains.monitoring import (
    _parse_cron_interval_sec,
    extract_monitoring_and_watchdog_facts,
)
from lib.formal.ir_artifacts import (
    STATEFUL_PROTECTED_RESOURCE_TYPES,
    STATELESS_RESOURCE_TYPES,
    validate_openbao_approle_least_privilege,
    validate_openbao_policy_least_privilege,
)
from lib.formal.ir_inventory import RepoIR, extract_flows
from lib.ssot import OUT_OF_POOL_HOSTS, REPO_ROOT, get_internal_domain

__all__ = ["extract_stack_plan_ir"]

_FORBIDDEN_FOUNDATION_TOKENS = (*sorted(OUT_OF_POOL_HOSTS), "Sys.Modify", "Perm.Modify")
_DESTRUCTIVE_ACTIONS = frozenset({"delete", "forget"})
_PVE_VNC_REGEX = "^/api2/json/nodes/[^/]+/(qemu|lxc)/[0-9]+/vncwebsocket$"
_DOKPLOY_RESOURCE_TYPES = frozenset(
    {
        "dokploy_project",
        "dokploy_environment",
        "dokploy_compose",
        "dokploy_deployment",
        "dokploy_domain",
        "dokploy_server",
        "dokploy_ssh_key",
        "tls_private_key",
    }
)
_CLOUD_EDGE_RESOURCE_TYPES = frozenset(
    {
        "cloudflare_dns_record",
        "cloudflare_workers_cron_trigger",
        "cloudflare_workers_kv_namespace",
        "cloudflare_workers_script",
        "cloudflare_workers_script_subdomain",
        "cloudflare_zero_trust_access_application",
        "cloudflare_zero_trust_access_service_token",
        "cloudflare_zero_trust_tunnel_cloudflared_config",
    }
)
_LEGACY_PLAINTEXT_PLATFORM_ENVS = (
    "SIGNOZ_JWT_SECRET",
    "ANALYTICS_COOKIE_SECRET",
    "ANALYTICS_PG_PASSWORD",
    "ANALYTICS_REDIS_PASSWORD",
)
_FORBIDDEN_STAGING_PROD_PATHS = ("/srv/infra3-prod", "/srv/rustfs/data")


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


def _seed_plan_module_facts(
    ir: RepoIR, norm_stack: str, active: list[dict[str, Any]], encap_errs: list[str]
) -> None:
    """Derive plan-level module partition, encapsulation, and inline-config booleans."""
    from lib.engine.modules import load_modules, resolve_path_owner

    mods = load_modules()
    owner, _winners = resolve_path_owner(f"{norm_stack}/", mods)
    b = ir.scalar_bindings
    b["module_partition_clean"] = owner is not None
    b["module_encapsulation_clean"] = not encap_errs
    bad_inline = False
    for res in active:
        if res["type"] == "dokploy_compose":
            body = str((res["values"] or {}).get("compose_file_content") or "")
            if "/etc/dokploy/configs/" in body:
                bad_inline = True
    b["sidecar_configs_inlined_in_compose"] = not bad_inline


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
    ir: RepoIR, plan_json: dict[str, Any], facts: dict[str, Any]
) -> None:
    extract_flows(ir, r028_confirmed=False)
    b = ir.scalar_bindings
    ir.assume(
        "bot_access_ai_or_prod_vault",
        False,
        "out-of-plan R-011 symbol during 15-secrets plan check",
    )
    ir.assume(
        "bot_access_prod_or_backup_r2",
        False,
        "out-of-plan R-011 symbol during 15-secrets plan check",
    )
    ir.assume(
        "staging_access_prod_or_backup_r2",
        False,
        "out-of-plan R-011 symbol during 15-secrets plan check",
    )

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

    if not active and not (plan_json.get("resource_changes") or ()):
        pol_errs.append("empty 15-secrets/prod plan contains zero resources or changes")

    b["keep_vms_dual_delete_protected"] = not bad_locks
    b["staging_access_prod_vault_or_dokploy"] = bool(pol_errs)
    if bad_locks:
        ir.fail_context[("R-021", "V-M2-02")] = f"15-secrets delete-lock violations: {bad_locks}"
    if pol_errs:
        ir.fail_context[("R-011", "V-M2-01")] = f"15-secrets policy escalation: {pol_errs}"


def _extract_10_base_plan_ir(ir: RepoIR, plan_json: dict[str, Any]) -> None:
    b = ir.scalar_bindings
    active = _iter_active_plan_resources(plan_json)
    bad_refs: list[str] = []
    bad_access: list[str] = []
    bad_locks: list[str] = []
    encap_errs: list[str] = []
    dokploy_outside = 0

    for rc in plan_json.get("resource_changes") or ():
        if not isinstance(rc, dict):
            continue
        rt = str(rc.get("type") or "")
        addr = str(rc.get("address") or f"{rt}.{rc.get('name')}")
        change = rc.get("change") if isinstance(rc.get("change"), dict) else {}
        actions = {str(a) for a in (change.get("actions") or ())}
        if rt in STATEFUL_PROTECTED_RESOURCE_TYPES and (actions & _DESTRUCTIVE_ACTIONS):
            bad_locks.append(f"{addr}:destructive_action_on_stateful_resource({sorted(actions)})")

    for res in active:
        rt = res["type"]
        addr = res["address"]
        vals = res["values"]
        if rt not in _CLOUD_EDGE_RESOURCE_TYPES:
            encap_errs.append(f"{addr}:non_cloud_edge_resource({rt})")
            if rt.startswith(("dokploy_", "vault_")):
                ir.unit_edges_by_kind["unit_converge_dep"][("MOD-04.edge", "MOD-04.ctrl")] = (
                    f"{addr}:10-base references home control-plane resource {rt}"
                )
            if rt.startswith("dokploy_"):
                dokploy_outside += 1
        safe_meta = " ".join(
            str(x)
            for x in (
                addr,
                res["name"],
                res.get("index") or "",
                vals.get("name") or "",
                vals.get("domain") or "",
            )
        )
        hits = [
            t
            for t in _FORBIDDEN_FOUNDATION_TOKENS
            if re.search(rf"\b{re.escape(t)}\b", safe_meta)
        ]
        if hits:
            bad_refs.append(f"{addr}:{hits}")
        if "access" in rt:
            for pol in vals.get("policies") or ():
                if isinstance(pol, dict) and str(pol.get("decision") or "").lower() == "bypass":
                    dom = str(vals.get("domain") or "")
                    if _PVE_VNC_REGEX not in dom:
                        bad_access.append(f"{addr}:unexpected_bypass_policy")

    if not active and not (plan_json.get("resource_changes") or ()):
        encap_errs.append("empty 10-base plan contains zero resources or changes")

    b["rescue_managed_by_iac"] = bool(bad_refs)
    b["access_bypass_outside_vnc_ws"] = bool(bad_access)
    b["keep_vms_dual_delete_protected"] = not bad_locks
    b["dokploy_provider_outside_stack_module"] = dokploy_outside
    has_wd_kv = any(
        r["type"] == "cloudflare_workers_kv_namespace" and r["name"] == "watchdog"
        for r in active
    )
    uses_d1 = any(r["type"] == "cloudflare_d1_database" for r in active)
    wd_script = next(
        (
            r
            for r in active
            if r["type"] == "cloudflare_workers_script"
            and r["name"] == "watchdog"
            and str((r["values"] or {}).get("script_name") or "") == "infra3-watchdog"
        ),
        None,
    )
    has_wd_script = wd_script is not None
    cron_secs = [
        _parse_cron_interval_sec(str(s.get("cron") or ""))
        for r in active
        if r["type"] == "cloudflare_workers_cron_trigger" and r["name"] == "watchdog"
        for s in ((r["values"] or {}).get("schedules") or ())
        if isinstance(s, dict)
    ]
    cron_secs = [s for s in cron_secs if s > 0]
    cron_sec = max(cron_secs) if cron_secs else 0

    prod_hb_max_age_sec = 900
    prod_hb_min_write_sec = 300
    prod_hb_changes = 24
    sched_hb_min_write_sec = 43200
    sched_hb_changes = 2
    if wd_script is not None:
        for bind in (wd_script["values"] or {}).get("bindings") or ():
            if isinstance(bind, dict) and bind.get("name") == "WATCHDOG_HEARTBEATS_JSON":
                try:
                    hb_list = json.loads(str(bind.get("text") or "[]"))
                except (TypeError, ValueError):
                    hb_list = []
                for hb in hb_list if isinstance(hb_list, list) else ():
                    if not isinstance(hb, dict):
                        continue
                    if hb.get("name") == "platform-alerting-probes":
                        prod_hb_max_age_sec = int(hb.get("maxAgeSeconds", prod_hb_max_age_sec))
                        prod_hb_min_write_sec = int(
                            hb.get("minWriteIntervalSeconds", prod_hb_min_write_sec)
                        )
                        prod_hb_changes = int(
                            hb.get("statusChangeWritesPerDay", prod_hb_changes)
                        )
                    elif hb.get("name") == "ops-checks-scheduler":
                        sched_hb_min_write_sec = int(
                            hb.get("minWriteIntervalSeconds", sched_hb_min_write_sec)
                        )
                        sched_hb_changes = int(
                            hb.get("statusChangeWritesPerDay", sched_hb_changes)
                        )

    wd_plan_ok = (has_wd_kv or uses_d1) and has_wd_script and cron_sec > 0
    plan_detect_sec = (cron_sec + prod_hb_max_age_sec) if wd_plan_ok else 0
    plan_daily_writes = (
        (
            (86400 // cron_sec)
            + (86400 // max(1, prod_hb_min_write_sec))
            + (86400 // max(1, sched_hb_min_write_sec))
            + prod_hb_changes
            + sched_hb_changes
            + 48
        )
        if wd_plan_ok
        else 0
    )
    plan_daily_invocations = ((86400 // cron_sec) + 1440 + 24) if wd_plan_ok else 0

    if (REPO_ROOT / "services" / "watchdog" / "worker.js").is_file():
        mon = extract_monitoring_and_watchdog_facts(
            REPO_ROOT, ir.facts, production_path=REPO_ROOT / "production.json"
        )
        b["unmonitored_dag_root_count"] = mon["unmonitored_dag_root_count"]
        b["unmonitored_dag_terminal_count"] = mon["unmonitored_dag_terminal_count"]
        b["unmonitored_module_count"] = mon["unmonitored_module_count"]
        b["vps_offline_triggers_home_prod_alert"] = mon["vps_offline_triggers_home_prod_alert"]
        b["in_domain_monitor_unguarded_count"] = mon["in_domain_monitor_unguarded_count"]
        b["oob_deadman_chain_live_verified"] = bool(wd_plan_ok and mon["static_chain_wired"])
        b["p0_worst_case_detect_sec"] = (
            max(plan_detect_sec, mon["p0_worst_case_detect_sec"]) if wd_plan_ok else 0
        )
        b["missing_or_stale_signal_evaluates_green"] = mon[
            "missing_or_stale_signal_evaluates_green"
        ]
        b["single_status_surface_present"] = mon["single_status_surface_present"]
        b["sla_ledger_backdates_coalesce_window"] = mon["sla_ledger_backdates_coalesce_window"]
        b["alert_channels_isolated_by_env_and_kind"] = mon[
            "alert_channels_isolated_by_env_and_kind"
        ]
        b["monitor_probe_debounce_count"] = mon["monitor_probe_debounce_count"]
        b["im_channel_alerts_only_on_real_fault"] = mon["im_channel_alerts_only_on_real_fault"]
        b["monitor_suppresses_dag_child_cascades"] = mon[
            "monitor_suppresses_dag_child_cascades"
        ]
        b["alert_fallback_channel_independent"] = mon["alert_fallback_channel_independent"]
        b["monitor_holds_prod_write_creds"] = mon["monitor_holds_prod_write_creds"]
        b["monitor_uses_d1_backend"] = uses_d1 or mon["monitor_uses_d1_backend"]
        b["monitor_daily_writes"] = max(plan_daily_writes, mon["monitor_daily_writes"])
        b["monitor_daily_invocations"] = max(
            plan_daily_invocations, mon["monitor_daily_invocations"]
        )
        b["monitor_public_surface_leaks_raw_detail"] = mon[
            "monitor_public_surface_leaks_raw_detail"
        ]
    else:
        reason = "out-of-plan R-022 repo artifact omitted from formal snapshot"
        ir.assume("unmonitored_dag_root_count", 0, reason)
        ir.assume("unmonitored_dag_terminal_count", 0, reason)
        ir.assume("unmonitored_module_count", 0, reason)
        ir.assume("vps_offline_triggers_home_prod_alert", False, reason)
        ir.assume("in_domain_monitor_unguarded_count", 0, reason)
        ir.assume("missing_or_stale_signal_evaluates_green", False, reason)
        ir.assume("single_status_surface_present", True, reason)
        ir.assume("sla_ledger_backdates_coalesce_window", False, reason)
        ir.assume("alert_channels_isolated_by_env_and_kind", True, reason)
        ir.assume("monitor_probe_debounce_count", 3, reason)
        ir.assume("im_channel_alerts_only_on_real_fault", True, reason)
        ir.assume("monitor_suppresses_dag_child_cascades", True, reason)
        ir.assume("alert_fallback_channel_independent", True, reason)
        ir.assume("monitor_holds_prod_write_creds", False, reason)
        ir.assume("monitor_public_surface_leaks_raw_detail", False, reason)
        b["oob_deadman_chain_live_verified"] = wd_plan_ok
        b["monitor_uses_d1_backend"] = uses_d1
        b["p0_worst_case_detect_sec"] = plan_detect_sec
        b["monitor_daily_writes"] = plan_daily_writes
        b["monitor_daily_invocations"] = plan_daily_invocations
    _seed_plan_module_facts(ir, "stacks/10-base", active, encap_errs)
    if not wd_plan_ok:
        ir.fail_context[("R-022", "V-M2-09")] = (
            "10-base plan disables or omits watchdog state backend, Worker script "
            "(infra3-watchdog), or valid Cron trigger"
        )
    if bad_refs:
        ir.fail_context[("R-005", "V-M2-02")] = f"10-base rescue/host refs: {bad_refs}"
    if bad_access:
        ir.fail_context[("R-008", "V-M2-05")] = f"10-base Access bypass violations: {bad_access}"
    if bad_locks:
        ir.fail_context[("R-021", "V-M2-02")] = f"10-base delete-lock violations: {bad_locks}"
    if encap_errs:
        ir.fail_context[("R-016", "V-M2-04")] = f"10-base edge boundary errors: {encap_errs}"
        ir.fail_context[("R-016", "V-M2-07")] = f"10-base edge boundary errors: {encap_errs}"


def _extract_dokploy_module_plan_ir(
    ir: RepoIR,
    norm_stack: str,
    plan_json: dict[str, Any],
    facts: dict[str, Any],
) -> None:
    b = ir.scalar_bindings
    active = _iter_active_plan_resources(plan_json)
    internal_dom = get_internal_domain(facts)
    vps_hosts = {
        n
        for n, m in (facts.get("machines") or {}).items()
        if isinstance(m, dict) and m.get("external")
    }
    encap_errs: list[str] = []
    dokploy_outside = 0
    platform_errs: list[str] = []
    app_iso_errs: list[str] = []

    for res in active:
        rt = res["type"]
        addr = res["address"]
        vals = res["values"]
        if rt not in _DOKPLOY_RESOURCE_TYPES:
            encap_errs.append(f"{addr}:unexpected_resource_type({rt})")
        elif not addr.startswith("module."):
            dokploy_outside += 1
            encap_errs.append(f"{addr}:dokploy_resource_outside_module_stack")

        if norm_stack == "stacks/10-base/nodes" and rt == "dokploy_server":
            ip_addr = str(vals.get("ip_address") or "")
            if any(h in ip_addr for h in vps_hosts):
                encap_errs.append(f"{addr}:external_vps_registered_on_dokploy00")
                ir.unit_edges_by_kind["unit_converge_dep"][("MOD-06.vps", "MOD-04.ctrl")] = (
                    f"{addr}:vps server registered on home dokploy00"
                )

        if norm_stack == "stacks/20-platform" and rt == "dokploy_compose":
            env_blob = str(vals.get("env") or "")
            for bad_env in _LEGACY_PLAINTEXT_PLATFORM_ENVS:
                if f"{bad_env}=" in env_blob:
                    platform_errs.append(f"{addr}:legacy_plaintext_env({bad_env})")

        if norm_stack == "stacks/30-apps/staging" and rt == "dokploy_compose":
            env_blob = str(vals.get("env") or "")
            compose_blob = str(vals.get("compose_file_content") or "")
            for bad_path in _FORBIDDEN_STAGING_PROD_PATHS:
                if bad_path in env_blob or bad_path in compose_blob:
                    app_iso_errs.append(f"{addr}:staging_mounts_prod_path({bad_path})")
            if "/production/" in env_blob or "/production/" in compose_blob:
                app_iso_errs.append(f"{addr}:staging_references_production_secret_path")

        if norm_stack == "stacks/30-apps/production" and rt == "dokploy_compose":
            env_blob = str(vals.get("env") or "")
            compose_blob = str(vals.get("compose_file_content") or "")
            if "/staging/" in env_blob or "/staging/" in compose_blob:
                app_iso_errs.append(f"{addr}:production_references_staging_secret_path")
            if any(
                f"{h}_" in addr or f"infra3-production-{h}" in str(vals.get("name") or "")
                for h in vps_hosts
            ):
                if internal_dom in env_blob or internal_dom in compose_blob:
                    app_iso_errs.append(f"{addr}:ext_vps_depends_on_home_internal_domain")
                    ir.unit_edges_by_kind["unit_run_dep"][("MOD-06.vps", "MOD-04.ctrl")] = (
                        f"{addr}:ext_vps compose references home {internal_dom}"
                    )

    if not active and not (plan_json.get("resource_changes") or ()):
        encap_errs.append(f"empty {norm_stack} plan contains zero resources or changes")

    all_encap = [*encap_errs, *platform_errs]
    b["dokploy_provider_outside_stack_module"] = dokploy_outside
    _seed_plan_module_facts(ir, norm_stack, active, all_encap)
    if all_encap:
        ir.fail_context[("R-016", "V-M2-04")] = f"{norm_stack} module violations: {all_encap}"
        ir.fail_context[("R-016", "V-M2-07")] = f"{norm_stack} module violations: {all_encap}"

    if norm_stack in {"stacks/30-apps/production", "stacks/30-apps/staging"}:
        extract_flows(ir, r028_confirmed=False)
        ir.assume(
            "bot_access_ai_or_prod_vault",
            False,
            "out-of-plan R-011 symbol during 30-apps plan check",
        )
        ir.assume(
            "bot_access_prod_or_backup_r2",
            False,
            "out-of-plan R-011 symbol during 30-apps plan check",
        )
        ir.assume(
            "staging_access_prod_or_backup_r2",
            False,
            "out-of-plan R-011 symbol during 30-apps plan check",
        )
        b["staging_access_prod_vault_or_dokploy"] = bool(app_iso_errs)
        if app_iso_errs:
            ir.fail_context[("R-011", "V-M2-01")] = (
                f"{norm_stack} isolation violations: {app_iso_errs}"
            )


def extract_stack_plan_ir(
    ir: RepoIR, norm_stack: str, plan_json: dict[str, Any], facts: dict[str, Any]
) -> None:
    """Populate `ir` from a single covered stack's `tofu show -json` plan."""
    if norm_stack == "stacks/00-foundation":
        _extract_foundation_plan_ir(ir, plan_json, facts)
    elif norm_stack == "stacks/15-secrets/prod":
        _extract_secrets_plan_ir(ir, plan_json, facts)
    elif norm_stack == "stacks/10-base":
        _extract_10_base_plan_ir(ir, plan_json)
    else:
        _extract_dokploy_module_plan_ir(ir, norm_stack, plan_json, facts)
