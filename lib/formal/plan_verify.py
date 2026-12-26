"""Per-stack OpenTofu `tofu show -json` plan IR extractors covering all 7 stacks."""

from __future__ import annotations

import json
import re
from typing import Any

from lib.formal.extractors.monitoring import (
    bind_r022_monitoring_ir,
    bind_r022_slim_plan_ir,
    derive_watchdog_budget,
    extract_monitoring_and_watchdog_facts,
    parse_cron_interval_sec,
)
from lib.formal.ir_artifacts import (
    STATEFUL_PROTECTED_RESOURCE_TYPES,
    STATELESS_RESOURCE_TYPES,
    validate_access_policies,
    validate_openbao_approle_least_privilege,
    validate_openbao_policy_least_privilege,
)
from lib.formal.ir_inventory import RepoIR, extract_flows
from lib.formal.parsers import strict_yaml_load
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
        "cloudflare_zero_trust_access_policy",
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
            unknown_keys: set[str] = set()
            after_unk = change.get("after_unknown")
            if isinstance(after_unk, dict):
                for uk, uflag in after_unk.items():
                    if uflag is True:
                        vals.pop(uk, None)
                        unknown_keys.add(str(uk))
            by_addr[addr] = {
                "address": addr,
                "type": str(rc.get("type") or ""),
                "name": str(rc.get("name") or ""),
                "index": rc.get("index"),
                "values": vals,
                "unknown_keys": unknown_keys,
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


def _extract_dokploy_compose_payload(
    addr: str, vals: dict[str, Any], *, unknown_keys: set[str] | frozenset[str] = frozenset()
) -> tuple[dict[str, str], str, list[str]]:
    """Parse real dokploy_compose (env map + raw.compose_file single block), failing closed."""
    errs: list[str] = []
    if "compose_file_content" in vals:
        errs.append(f"{addr}:unsupported_compose_file_content_attribute")
    compose_blob = ""
    raw = vals.get("raw")
    has_alt_src = any(
        isinstance(vals.get(k), dict) and bool(vals[k])
        for k in ("git", "github", "gitlab", "gitea", "bitbucket")
    )
    if has_alt_src:
        errs.append(f"{addr}:unsupported_dokploy_compose_source")
    if isinstance(raw, dict):
        cf = raw.get("compose_file")
        if isinstance(cf, str) and cf.strip():
            compose_blob = cf
        else:
            errs.append(f"{addr}:missing_or_empty_raw_compose_file")
    else:
        errs.append(f"{addr}:missing_or_invalid_raw_block")

    raw_env = vals.get("env")
    env_map: dict[str, str] = {}
    if "env" in unknown_keys:
        errs.append(f"{addr}:unknown_env_map")
    elif raw_env is None:
        env_map = {}
    elif isinstance(raw_env, dict) and all(
        isinstance(k, str) and (v is None or isinstance(v, str)) for k, v in raw_env.items()
    ):
        env_map = {k: ("" if v is None else v) for k, v in raw_env.items()}
    else:
        errs.append(f"{addr}:invalid_env_map_type({type(raw_env).__name__})")
    return env_map, compose_blob, errs


def _extract_compose_service_env_keys(
    addr: str, compose_blob: str, errs: list[str]
) -> set[str]:
    """Return all YAML service environment keys declared in a compose file."""
    if not compose_blob.strip():
        return set()
    try:
        doc = strict_yaml_load(compose_blob, addr, errs)
    except Exception as exc:
        errs.append(f"{addr}:invalid_compose_yaml({type(exc).__name__})")
        return set()
    if not isinstance(doc, dict):
        errs.append(f"{addr}:invalid_compose_yaml_root")
        return set()
    services = doc.get("services")
    if not isinstance(services, dict):
        return set()
    keys: set[str] = set()
    for svc in services.values():
        if not isinstance(svc, dict):
            continue
        env = svc.get("environment")
        if isinstance(env, dict):
            keys.update(str(k) for k in env)
        elif isinstance(env, list):
            for item in env:
                if isinstance(item, str) and item.strip():
                    keys.add(item.split("=", 1)[0].strip())
    return keys


def _seed_plan_module_facts(
    ir: RepoIR,
    norm_stack: str,
    active: list[dict[str, Any]],
    encap_errs: list[str],
    *,
    compose_bodies: list[str] | None = None,
) -> None:
    """Derive plan-level module partition, encapsulation, and inline-config booleans."""
    from lib.engine.modules import load_modules, resolve_path_owner

    mods = load_modules()
    owner, _winners = resolve_path_owner(f"{norm_stack}/", mods)
    b = ir.scalar_bindings
    bad_inline = False
    if compose_bodies is not None:
        bad_inline = any("/etc/dokploy/configs/" in body for body in compose_bodies)
    else:
        for res in active:
            if res["type"] == "dokploy_compose":
                _env_map, body, schema_errs = _extract_dokploy_compose_payload(
                    res["address"],
                    res["values"] or {},
                    unknown_keys=res.get("unknown_keys") or frozenset(),
                )
                encap_errs.extend(schema_errs)
                if "/etc/dokploy/configs/" in body:
                    bad_inline = True
    b["module_partition_clean"] = owner is not None
    b["module_encapsulation_clean"] = not encap_errs
    b["sidecar_configs_inlined_in_compose"] = not bad_inline


def _check_plan_access(res: dict[str, Any], bad_access: list[str]) -> None:
    rt, vals = res["type"], res["values"]
    if "access" not in rt or rt.endswith("_service_token"):
        return
    standalone = rt.endswith("_policy")
    targets: list[str] = []
    if not standalone:
        for k in ("domain", "path"):
            if isinstance(vals.get(k), str):
                targets.append(vals[k])
        for s in vals.get("self_hosted_domains") or ():
            if isinstance(s, str):
                targets.append(s)
        for d in vals.get("destinations") or ():
            if (
                isinstance(d, dict)
                and isinstance(d.get("uri"), str)
                and d["uri"].strip()
                and not (set(d) - {"type", "uri"})
            ):
                targets.append(d["uri"])
            else:
                targets.append("<non_uri_destination>")
    bad_access.extend(
        validate_access_policies(
            res["address"],
            is_standalone_policy=standalone,
            app_targets=targets,
            raw_policies=vals if standalone else vals.get("policies"),
            allow_hcl_expr=False,
        )
    )


def _extract_foundation_plan_ir(
    ir: RepoIR, plan_json: dict[str, Any], facts: dict[str, Any]
) -> None:
    b = ir.scalar_bindings
    active = _iter_active_plan_resources(plan_json)
    vms = [r for r in active if r["type"] == "proxmox_virtual_environment_vm"]
    machines = facts.get("machines") or {}
    gw_name = next((k for k, m in machines.items() if m.get("tier") == "net_gateway"), "gateway00")
    gw_vm_ids = {
        r["values"].get("vm_id")
        for r in vms
        if str(r["values"].get("name") or r.get("index") or r.get("name") or "") == gw_name
        and r["values"].get("vm_id") is not None
    }

    bad_refs: list[str] = []
    bad_access: list[str] = []
    for res in active:
        rt, vals = res["type"], res["values"]
        safe_meta = " ".join(
            str(x)
            for x in (
                res["address"],
                res["name"],
                res.get("index") or "",
                vals.get("name") or "",
                vals.get("pool_id") or "",
                vals.get("privileges") or "",
                vals.get("domain") or "",
            )
        )
        hits = [
            t
            for t in _FORBIDDEN_FOUNDATION_TOKENS
            if re.search(rf"\b{re.escape(t)}\b", safe_meta)
        ]
        if hits:
            bad_refs.append(f"{res['address']}:{hits}")
        if rt.startswith("proxmox_virtual_environment_firewall_"):
            if vals.get("vm_id") is None and vals.get("container_id") is None:
                bad_refs.append(f"{res['address']}:node_level_firewall")
            elif rt == "proxmox_virtual_environment_firewall_options":
                is_gw = (
                    res.get("name") == "disposable"
                    and str(res.get("index") or "") == gw_name
                    and (not gw_vm_ids or vals.get("vm_id") in gw_vm_ids)
                )
                if (
                    vals.get("enabled") is not True
                    or vals.get("macfilter") is not True
                    or vals.get("ndp") is not False
                    or vals.get("radv") is not False
                    or vals.get("input_policy") != "DROP"
                    or (
                        not is_gw
                        and (
                            vals.get("ipfilter") is not True
                            or vals.get("output_policy") != "DROP"
                        )
                    )
                ):
                    bad_refs.append(f"{res['address']}:weak_firewall_options")
        _check_plan_access(res, bad_access)

    bad_discard: list[str] = []
    bad_onboot: list[str] = []
    bad_locks: list[str] = []
    if not vms:
        bad_onboot.append("plan defines zero proxmox_virtual_environment_vm resources")
    for vm in vms:
        addr = vm["address"]
        vals = vm["values"]
        vm_name = str(vals.get("name") or vm.get("index") or vm.get("name") or "")
        if vals.get("on_boot") is not True:
            bad_onboot.append(f"{addr}:invalid_on_boot")
        for d in vals.get("disk") or ():
            if isinstance(d, dict) and str(d.get("discard", "")).lower() not in {"on", "true"}:
                bad_discard.append(f"{addr}:discard_disabled")
                break
        if vm_name in machines:
            spec = machines[vm_name]
            mem = vals.get("memory") or ()
            if not mem or not isinstance(mem[0], dict):
                bad_discard.append(f"{addr}:missing_memory_block")
            else:
                exp_ded = int(spec["ram_gb"]) * 1024
                exp_flt = int(spec["min_ram_gb"]) * 1024 if spec.get("balloon") else 0
                if (
                    mem[0].get("dedicated") != exp_ded
                    or int(mem[0].get("floating") or 0) != exp_flt
                ):
                    bad_discard.append(f"{addr}:memory_drift")
            cpu = vals.get("cpu") or ()
            if not cpu or not isinstance(cpu[0], dict):
                bad_discard.append(f"{addr}:missing_cpu_block")
            elif cpu[0].get("cores") != int(spec["cpu"]):
                bad_discard.append(f"{addr}:cpu_drift")
        if (
            _is_persistent_vm(vm, facts) or vm_name not in machines
        ) and vals.get("protection") is not True:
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
    b["access_bypass_outside_vnc_ws"] = bool(bad_access)
    b["all_disks_discard_enabled"] = not bad_discard
    b["all_vms_onboot_and_ordered"] = not bad_onboot
    b["keep_vms_dual_delete_protected"] = not bad_locks
    if bad_refs:
        ir.fail_context[("R-005", "V-M2-02")] = f"foundation host-priv refs: {bad_refs}"
    if bad_access:
        ir.fail_context[("R-008", "V-M2-05")] = f"foundation Access violations: {bad_access}"
    if bad_discard:
        ir.fail_context[("R-026", "V-M2-02")] = f"disk/capacity violations: {bad_discard}"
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
        _check_plan_access(res, bad_access)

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
        parse_cron_interval_sec(str(s.get("cron") or ""))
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
    if wd_plan_ok:
        plan_detect_sec, plan_daily_writes, plan_daily_invocations = derive_watchdog_budget(
            cron_sec=cron_sec,
            prod_hb_max_age_sec=prod_hb_max_age_sec,
            prod_hb_min_write_sec=prod_hb_min_write_sec,
            prod_hb_changes=prod_hb_changes,
            sched_hb_min_write_sec=sched_hb_min_write_sec,
            sched_hb_changes=sched_hb_changes,
        )
    else:
        plan_detect_sec, plan_daily_writes, plan_daily_invocations = 0, 0, 0

    if (REPO_ROOT / "services" / "watchdog" / "worker.js").is_file():
        mon = extract_monitoring_and_watchdog_facts(
            REPO_ROOT, ir.facts, production_path=REPO_ROOT / "production.json"
        )
        bind_r022_monitoring_ir(ir, mon)
        b["oob_deadman_chain_live_verified"] = bool(wd_plan_ok and mon["static_chain_wired"])
        b["p0_worst_case_detect_sec"] = (
            max(plan_detect_sec, mon["p0_worst_case_detect_sec"]) if wd_plan_ok else 0
        )
        b["monitor_uses_d1_backend"] = uses_d1 or mon["monitor_uses_d1_backend"]
        b["monitor_daily_writes"] = max(plan_daily_writes, mon["monitor_daily_writes"])
        b["monitor_daily_invocations"] = max(
            plan_daily_invocations, mon["monitor_daily_invocations"]
        )
    else:
        bind_r022_slim_plan_ir(
            ir,
            wd_plan_ok=wd_plan_ok,
            uses_d1=uses_d1,
            plan_detect_sec=plan_detect_sec,
            plan_daily_writes=plan_daily_writes,
            plan_daily_invocations=plan_daily_invocations,
        )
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

    compose_bodies: list[str] = []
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

        if rt == "dokploy_compose" and norm_stack in {
            "stacks/20-platform",
            "stacks/30-apps/staging",
            "stacks/30-apps/production",
        }:
            env_map, compose_blob, schema_errs = _extract_dokploy_compose_payload(
                addr, vals, unknown_keys=res.get("unknown_keys") or frozenset()
            )
            encap_errs.extend(schema_errs)
            compose_bodies.append(compose_blob)
            env_lines = "\n".join(f"{k}={v}" for k, v in sorted(env_map.items()))
            if norm_stack == "stacks/20-platform":
                compose_env_keys = _extract_compose_service_env_keys(addr, compose_blob, encap_errs)
                for bad_env in _LEGACY_PLAINTEXT_PLATFORM_ENVS:
                    if bad_env in env_map or bad_env in compose_env_keys:
                        platform_errs.append(f"{addr}:legacy_plaintext_env({bad_env})")
            elif norm_stack == "stacks/30-apps/staging":
                for bad_path in _FORBIDDEN_STAGING_PROD_PATHS:
                    if bad_path in env_lines or bad_path in compose_blob:
                        app_iso_errs.append(f"{addr}:staging_mounts_prod_path({bad_path})")
                if "/production/" in env_lines or "/production/" in compose_blob:
                    app_iso_errs.append(f"{addr}:staging_references_production_secret_path")
            elif norm_stack == "stacks/30-apps/production":
                if "/staging/" in env_lines or "/staging/" in compose_blob:
                    app_iso_errs.append(f"{addr}:production_references_staging_secret_path")
                if any(
                    f"{h}_" in addr or f"infra3-production-{h}" in str(vals.get("name") or "")
                    for h in vps_hosts
                ):
                    if internal_dom in env_lines or internal_dom in compose_blob:
                        app_iso_errs.append(f"{addr}:ext_vps_depends_on_home_internal_domain")
                        ir.unit_edges_by_kind["unit_run_dep"][("MOD-06.vps", "MOD-04.ctrl")] = (
                            f"{addr}:ext_vps compose references home {internal_dom}"
                        )

    if not active and not (plan_json.get("resource_changes") or ()):
        encap_errs.append(f"empty {norm_stack} plan contains zero resources or changes")

    all_encap = [*encap_errs, *platform_errs]
    b["dokploy_provider_outside_stack_module"] = dokploy_outside
    _seed_plan_module_facts(ir, norm_stack, active, all_encap, compose_bodies=compose_bodies)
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
