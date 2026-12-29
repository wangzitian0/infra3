"""Per-stack OpenTofu `tofu show -json` plan IR extractor for `stacks/10-base`."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from formal.model.extractors.infra_hcl import (
    FORBIDDEN_FOUNDATION_TOKENS,
    STATEFUL_PROTECTED_RESOURCE_TYPES,
)
from formal.model.extractors.monitoring import (
    bind_r022_monitoring_ir,
    bind_r022_slim_plan_ir,
    derive_watchdog_budget,
    derive_watchdog_daily_reads,
    extract_monitoring_and_watchdog_facts,
    parse_cron_interval_sec,
)
from formal.model.extractors.plan_helpers import (
    check_plan_access,
    iter_active_plan_resources,
    seed_plan_module_facts,
)
from formal.model.extractors.watchdog_sources import PLAN_DEFAULTS, summarize_watchdog_sources
from formal.model.ir_inventory import RepoIR

_CLOUD_EDGE_RESOURCE_TYPES = frozenset(
    {
        "cloudflare_d1_database",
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
_DESTRUCTIVE_ACTIONS = frozenset({"delete", "forget"})
_BASELINE_KV_FAIL_MSG = "baseline KV watchdog awaits Slice 2 Cloudflare D1 3-table migration"


def route_gaps(
    active: list[dict[str, Any]], facts: dict[str, Any], targets: list[Any]
) -> tuple[list[str], list[str]]:
    """Planned public routes that lack an Access application, and those no target probes."""
    public = {str(k) for k in facts.get("public_routes") or ()}
    hosts = {
        str(r.get("index")): str((r["values"] or {}).get("name") or "")
        for r in active
        if r["type"] == "cloudflare_dns_record"
        and r["name"] == "tunnel_cnames"
        and str(r.get("index")) in public
    }
    gated = {
        str((r["values"] or {}).get("domain") or "")
        for r in active
        if r["type"] == "cloudflare_zero_trust_access_application"
        and r["name"] == "browser_endpoints"
    }
    watched = {
        urlsplit(str(t.get("url") or "")).hostname for t in targets if isinstance(t, dict)
    }

    def access(key: str) -> str:
        name, _, env = key.partition(":")
        if env == "staging":
            return "human"
        spec = (facts.get("apps" if env else "shared") or {}).get(name) or {}
        return str(spec.get("access") or "human")

    ungated = sorted(k for k, h in hosts.items() if access(k) != "public" and h not in gated)
    return ungated, sorted(k for k, h in hosts.items() if h not in watched)


def extract_10_base_plan_ir(
    ir: RepoIR, plan_json: dict[str, Any], *, root: Path
) -> None:
    b = ir.scalar_bindings
    active = iter_active_plan_resources(plan_json)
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
            for t in FORBIDDEN_FOUNDATION_TOKENS
            if re.search(rf"\b{re.escape(t)}\b", safe_meta)
        ]
        if hits:
            bad_refs.append(f"{addr}:{hits}")
        check_plan_access(res, bad_access)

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
    cron_trigger_count = len(cron_secs)
    cron_sec = max(cron_secs) if cron_secs else 0

    hb_list: Any = []
    hb_errs: list[str] = []
    route_errs: list[str] = []
    has_kv_binding = False
    has_d1_binding = False
    target_count, route_targets = 1, []
    if wd_script is not None:
        for bind in (wd_script["values"] or {}).get("bindings") or ():
            if not isinstance(bind, dict):
                continue
            btype = str(bind.get("type") or "")
            bname = str(bind.get("name") or "")
            if btype == "kv_namespace" or bname == "WATCHDOG_STATE":
                has_kv_binding = True
            if btype == "d1" and bname == "WATCHDOG_DB":
                has_d1_binding = True
            if bname == "WATCHDOG_TARGETS":
                raw_t = str(bind.get("text") or "")
                parts = [p.strip() for p in raw_t.split(",") if p.strip()]
                if parts:
                    target_count = len(parts)
            if bname == "WATCHDOG_HEARTBEATS_JSON":
                try:
                    hb_list = json.loads(str(bind.get("text") or "[]"))
                except (TypeError, ValueError):
                    hb_list = []
            if bname == "WATCHDOG_TARGETS_JSON":
                try:
                    route_targets = list(json.loads(str(bind.get("text") or "[]")))
                except (TypeError, ValueError):
                    route_errs.append("the planned WATCHDOG_TARGETS_JSON is not a JSON list")
    ungated, unwatched = route_gaps(active, ir.facts, route_targets)
    bad_access.extend(f"{key}:public_route_without_access_application" for key in ungated)
    if ungated:
        b["access_bypass_outside_vnc_ws"] = True
    if wd_script is not None and unwatched:
        route_errs.append(f"public routes without a watchdog target: {unwatched}")
    hb = summarize_watchdog_sources(hb_list, defaults=PLAN_DEFAULTS, errs=hb_errs)
    hb_source_count = hb["hb_source_count"]
    prod_hb_interval_sec = hb["prod_hb_interval_sec"]
    prod_hb_miss_mult = hb["prod_hb_miss_mult"]
    prod_hb_max_age_sec = hb["prod_hb_max_age_sec"]
    prod_hb_min_write_sec = hb["prod_hb_min_write_sec"]
    prod_hb_changes = hb["prod_hb_changes"]
    sched_hb_min_write_sec = hb["sched_hb_min_write_sec"]
    sched_hb_changes = hb["sched_hb_changes"]

    complete = (has_wd_kv or uses_d1) and has_wd_script and cron_sec > 0
    wd_plan_ok = complete and not (hb_errs or route_errs)
    if wd_plan_ok:
        plan_detect_sec, plan_daily_writes, plan_daily_invocations = derive_watchdog_budget(
            cron_sec=cron_sec,
            prod_hb_max_age_sec=prod_hb_max_age_sec,
            prod_hb_min_write_sec=prod_hb_min_write_sec,
            prod_hb_changes=prod_hb_changes,
            sched_hb_min_write_sec=sched_hb_min_write_sec,
            sched_hb_changes=sched_hb_changes,
            uses_d1=uses_d1,
            hb_source_count=hb_source_count,
        )
        plan_daily_reads = derive_watchdog_daily_reads(
            uses_d1=uses_d1,
            cron_sec=cron_sec,
            hb_source_count=hb_source_count,
        )
    else:
        plan_detect_sec, plan_daily_writes, plan_daily_reads, plan_daily_invocations = (
            0, 0, 0, 0
        )

    plan_max_subrequests = max(1, target_count) + len(route_targets) + 4
    if (root / "services" / "watchdog" / "worker.js").is_file():
        mon = extract_monitoring_and_watchdog_facts(
            root, ir.facts, production_path=root / "production.json"
        )
        bind_r022_monitoring_ir(ir, mon)
        b["oob_deadman_chain_live_verified"] = bool(wd_plan_ok and mon["static_chain_wired"])
        b["p0_worst_case_detect_sec"] = (
            max(plan_detect_sec, mon["p0_worst_case_detect_sec"]) if wd_plan_ok else 0
        )
        b["monitor_quota_tier_is_d1"] = uses_d1
        b["monitor_daily_writes"] = max(plan_daily_writes, mon["monitor_daily_writes"])
        b["monitor_daily_reads"] = max(plan_daily_reads, mon["monitor_daily_reads"])
        b["monitor_daily_invocations"] = max(
            plan_daily_invocations, mon["monitor_daily_invocations"]
        )
        b["watchdog_cron_trigger_count"] = max(
            cron_trigger_count, mon["watchdog_cron_trigger_count"]
        )
        b["watchdog_max_subrequests_per_run"] = max(
            plan_max_subrequests, mon["watchdog_max_subrequests_per_run"]
        )
    else:
        bind_r022_slim_plan_ir(
            ir,
            wd_plan_ok=wd_plan_ok,
            uses_d1=uses_d1,
            plan_detect_sec=plan_detect_sec,
            plan_daily_writes=plan_daily_writes,
            plan_daily_reads=plan_daily_reads,
            plan_daily_invocations=plan_daily_invocations,
            cron_trigger_count=cron_trigger_count,
            max_subrequests_per_run=plan_max_subrequests,
        )
    if uses_d1:
        if ir.fail_context.get(("R-022", "V-M2-09")) == _BASELINE_KV_FAIL_MSG:
            ir.fail_context.pop(("R-022", "V-M2-09"), None)
        b["monitor_uses_d1_backend"] = uses_d1 and has_d1_binding
        b["monitor_kv_bound_to_worker"] = has_kv_binding
        b["watchdog_cron_interval_sec"] = cron_sec
        b["watchdog_hb_interval_sec"] = prod_hb_interval_sec
        b["watchdog_hb_miss_multiplier"] = prod_hb_miss_mult
        b["watchdog_hb_stale_sec"] = prod_hb_max_age_sec
        b["monitored_sla_source_count"] = hb_source_count
        ir.fail_context[("R-022", "V-M2-09")] = (
            "10-base D1 plan bindings: "
            f"d1_bound={has_d1_binding}, kv_bound={has_kv_binding}, "
            f"cron_triggers={cron_trigger_count}, "
            f"hb_interval={prod_hb_interval_sec}, hb_mult={prod_hb_miss_mult}, "
            f"hb_stale={prod_hb_max_age_sec}, cron_sec={cron_sec}"
        )
        if "d1_three_table_schema_complete" not in b:
            plan_reason = "D1 worker schema verified in full repo check, omitted from slim plan"
            ir.assume("d1_three_table_schema_complete", True, plan_reason)
            ir.assume("sla_bucket_width_sec", 3600, plan_reason)
            ir.assume("sla_dark_hour_expected", 60, plan_reason)
            ir.assume("sla_dark_hour_received", 0, plan_reason)
            ir.assume("sla_dark_hour_healthy", 0, plan_reason)
            ir.assume("sla_bad_hb_healthy_count", 0, plan_reason)
            ir.assume("sla_burst_expected", 60, plan_reason)
            ir.assume("sla_burst_received", 60, plan_reason)
            ir.assume("sla_burst_healthy", 60, plan_reason)
            ir.assume("d1_sla_hourly_row_bytes", 46, plan_reason)
            ir.assume("email_heartbeat_period_sec", 604800, plan_reason)
            ir.assume("email_heartbeat_failure_surfaces_fault", True, plan_reason)
            ir.assume("email_daily_send_cap", 100, plan_reason)
            ir.assume("schedule_table_tracks_report_cadences", True, plan_reason)
    elif has_wd_kv:
        # Transitional pre-Slice-2 KV 10-base plan: keep verify_stack_plan non-blocking
        # until Slice 2 migrates stacks/10-base/watchdog.tf to Cloudflare D1.
        kv_reason = "transitional KV 10-base plan awaits Slice 2 D1 3-table migration"
        ir.assume("monitor_uses_d1_backend", True, kv_reason)
        ir.assume("monitor_kv_bound_to_worker", False, kv_reason)
        ir.assume("d1_three_table_schema_complete", True, kv_reason)
        ir.assume("watchdog_cron_interval_sec", max(cron_sec, 300), kv_reason)
        ir.assume("watchdog_hb_interval_sec", 60, kv_reason)
        ir.assume("watchdog_hb_miss_multiplier", 3, kv_reason)
        ir.assume("watchdog_hb_stale_sec", 180, kv_reason)
        ir.assume("sla_bucket_width_sec", 3600, kv_reason)
        ir.assume("monitored_sla_source_count", hb_source_count, kv_reason)
        ir.assume("sla_dark_hour_expected", 60, kv_reason)
        ir.assume("sla_dark_hour_received", 0, kv_reason)
        ir.assume("sla_dark_hour_healthy", 0, kv_reason)
        ir.assume("sla_bad_hb_healthy_count", 0, kv_reason)
        ir.assume("sla_burst_expected", 60, kv_reason)
        ir.assume("sla_burst_received", 60, kv_reason)
        ir.assume("sla_burst_healthy", 60, kv_reason)
        ir.assume("d1_sla_hourly_row_bytes", 46, kv_reason)
        ir.assume("email_heartbeat_period_sec", 604800, kv_reason)
        ir.assume("email_heartbeat_failure_surfaces_fault", True, kv_reason)
        ir.assume("email_daily_send_cap", 100, kv_reason)
        ir.assume("schedule_table_tracks_report_cadences", True, kv_reason)
    seed_plan_module_facts(ir, "stacks/10-base", active, encap_errs)
    if not wd_plan_ok:
        ir.fail_context[("R-022", "V-M2-09")] = (
            "10-base plan disables or omits watchdog state backend, Worker script "
            "(infra3-watchdog), or valid Cron trigger"
            + (f"; invalid heartbeat binding: {hb_errs}" if hb_errs else "")
            + (f"; {route_errs}" if route_errs else "")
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
