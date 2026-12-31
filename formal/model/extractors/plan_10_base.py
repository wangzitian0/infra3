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
    derive_p0_detect_sec,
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
        if env == "ingest":
            return "public"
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

    hb_list: Any = []
    hb_errs: list[str] = []
    route_errs: list[str] = []
    has_d1_binding = False
    route_targets = []
    if wd_script is not None:
        for bind in (wd_script["values"] or {}).get("bindings") or ():
            if not isinstance(bind, dict):
                continue
            btype = str(bind.get("type") or "")
            bname = str(bind.get("name") or "")
            if btype == "d1" and bname == "WATCHDOG_DB":
                has_d1_binding = True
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
    # The Worker records no heartbeat without its database.
    complete = has_d1_binding and uses_d1 and has_wd_script and cron_sec > 0
    wd_plan_ok = complete and not (hb_errs or route_errs)
    plan_detect_sec = (
        derive_p0_detect_sec(cron_sec=cron_sec, prod_hb_max_age_sec=hb["prod_hb_max_age_sec"])
        if wd_plan_ok
        else 0
    )

    if (root / "services" / "watchdog" / "worker.js").is_file():
        mon = extract_monitoring_and_watchdog_facts(
            root, ir.facts, production_path=root / "production.json"
        )
        bind_r022_monitoring_ir(ir, mon)
        b["oob_deadman_chain_live_verified"] = bool(wd_plan_ok and mon["static_chain_wired"])
        b["p0_worst_case_detect_sec"] = (
            max(plan_detect_sec, mon["p0_worst_case_detect_sec"]) if wd_plan_ok else 0
        )
    else:
        bind_r022_slim_plan_ir(ir, wd_plan_ok=wd_plan_ok, plan_detect_sec=plan_detect_sec)
    if uses_d1:
        ir.fail_context[("R-022", "V-M2-09")] = (
            "10-base D1 plan bindings: "
            f"d1_bound={has_d1_binding}, cron_sec={cron_sec}, "
            f"hb_stale={hb['prod_hb_max_age_sec']}"
        )
        if "sla_bucket_width_sec" not in b:
            plan_reason = "D1 worker schema verified in full repo check, omitted from slim plan"
            ir.assume("sla_bucket_width_sec", 3600, plan_reason)
            ir.assume("sla_dark_hour_expected", 60, plan_reason)
            ir.assume("sla_dark_hour_received", 0, plan_reason)
            ir.assume("sla_dark_hour_healthy", 0, plan_reason)
            ir.assume("sla_bad_hb_healthy_count", 0, plan_reason)
            ir.assume("sla_burst_expected", 60, plan_reason)
            ir.assume("sla_burst_received", 60, plan_reason)
            ir.assume("sla_burst_healthy", 60, plan_reason)
            ir.assume("email_heartbeat_period_sec", 604800, plan_reason)
            ir.assume("email_heartbeat_failure_surfaces_fault", True, plan_reason)
            ir.assume("email_daily_send_cap", 100, plan_reason)
    seed_plan_module_facts(ir, active, encap_errs)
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
