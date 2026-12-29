"""Stage 1 declarative extractor for decoupled R-022 topological monitoring."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from formal.model.extractors.watchdog_sources import (
    REPO_DEFAULTS,
    SOURCES_REL,
    load_watchdog_sources,
    summarize_watchdog_sources,
)
from formal.model.parsers import hcl_unquote, load_hcl_file, strict_yaml_load
from formal.model.probes.monitoring_probes import (
    probe_python_monitoring_modules,
    probe_watchdog_worker,
    probe_watchdog_worker_d1,
)
from lib.names import build_names_table, encode

__all__ = [
    "R022_DIRECT_SCALAR_KEYS",
    "bind_r022_monitoring_ir",
    "bind_r022_slim_plan_ir",
    "derive_watchdog_budget",
    "extract_monitoring_and_watchdog_facts",
    "parse_cron_interval_sec",
    "probe_python_monitoring_modules",
    "probe_watchdog_worker",
]

R022_DIRECT_SCALAR_KEYS: tuple[str, ...] = (
    "unmonitored_dag_root_count", "unmonitored_dag_terminal_count", "unmonitored_module_count",
    "vps_offline_triggers_home_prod_alert", "in_domain_monitor_unguarded_count",
    "p0_worst_case_detect_sec", "missing_or_stale_signal_evaluates_green",
    "single_status_surface_present", "sla_ledger_backdates_coalesce_window",
    "alert_channels_isolated_by_env_and_kind", "monitor_probe_debounce_count",
    "im_channel_alerts_only_on_real_fault", "monitor_suppresses_dag_child_cascades",
    "alert_fallback_channel_independent", "monitor_holds_prod_write_creds",
    "monitor_quota_tier_is_d1", "monitor_daily_writes", "monitor_daily_reads",
    "monitor_daily_invocations", "watchdog_cron_trigger_count", "watchdog_max_subrequests_per_run",
    "monitor_public_surface_leaks_raw_detail", "watchdog_workflow_writes_git_contents",
)

R022_D1_SCALAR_KEYS: tuple[str, ...] = (
    "monitor_uses_d1_backend", "monitor_kv_bound_to_worker", "d1_three_table_schema_complete",
    "watchdog_cron_interval_sec", "watchdog_hb_interval_sec", "watchdog_hb_miss_multiplier",
    "watchdog_hb_stale_sec", "sla_bucket_width_sec", "monitored_sla_source_count",
    "sla_dark_hour_expected", "sla_dark_hour_received", "sla_dark_hour_healthy",
    "sla_bad_hb_healthy_count", "sla_burst_expected", "sla_burst_received", "sla_burst_healthy",
    "d1_sla_hourly_row_bytes", "email_heartbeat_period_sec",
    "email_heartbeat_failure_surfaces_fault", "email_daily_send_cap",
    "schedule_table_tracks_report_cadences",
)

_SLIM_PLAN_ASSUMPTIONS: tuple[tuple[str, Any], ...] = (
    ("unmonitored_dag_root_count", 0), ("unmonitored_dag_terminal_count", 0),
    ("unmonitored_module_count", 0), ("vps_offline_triggers_home_prod_alert", False),
    ("in_domain_monitor_unguarded_count", 0), ("missing_or_stale_signal_evaluates_green", False),
    ("single_status_surface_present", True), ("sla_ledger_backdates_coalesce_window", False),
    ("alert_channels_isolated_by_env_and_kind", True), ("monitor_probe_debounce_count", 3),
    ("im_channel_alerts_only_on_real_fault", True), ("monitor_suppresses_dag_child_cascades", True),
    ("alert_fallback_channel_independent", True), ("monitor_holds_prod_write_creds", False),
    ("monitor_public_surface_leaks_raw_detail", False),
    ("watchdog_workflow_writes_git_contents", False),
)
_FORBIDDEN_WRITE_SECRET_TOKENS = (
    "CLOUDFLARE_API_TOKEN", "PROXMOX_API_TOKEN", "OP_SERVICE_ACCOUNT_TOKEN",
    "VAULT_ROOT_TOKEN", "DOKPLOY_API_KEY", "PRODUCTION_DEPLOY_KEY",
)
# The only accepted wiring from the heartbeat file to the Worker binding (python-hcl2 text).
_HB_LOCAL_EXPR = (
    '${jsonencode(jsondecode(file("${path.module}/../../' + SOURCES_REL.as_posix() + '")))}'
)
_HB_BINDING_EXPR = "${local.watchdog_heartbeats_json}"
# The only accepted wiring from the public routes to the outside watchdog (python-hcl2 text).
_ROUTE_TARGETS_EXPR = (
    "${jsonencode([for k, r in local.enabled_opt_in_routes : {name = k, "
    'environment = r.environment, url = "https://${r.hostname}${r.health_path}", '
    'statuses = [200], severity = r.environment == "production" ? "P0" : "P2", '
    'gated = r.access != "public"}])}'
)
_TOKEN = "cloudflare_zero_trust_access_service_token.watchdog"
_ROUTE_TARGET_BINDINGS = {
    "WATCHDOG_TARGETS_JSON": "${local.watchdog_route_targets_json}",
    "CF_ACCESS_CLIENT_ID": "${" + _TOKEN + ".client_id}",
    "CF_ACCESS_CLIENT_SECRET": "${" + _TOKEN + ".client_secret}",
    "CF_ACCESS_STAGING_CLIENT_ID": "${" + _TOKEN + "_staging.client_id}",
    "CF_ACCESS_STAGING_CLIENT_SECRET": "${" + _TOKEN + "_staging.client_secret}",
}
_CRON_STEP_MIN_RE = re.compile(r"^\*/(\d+)\s+\*\s+\*\s+\*\s+\*$")
_CRON_HOURLY_RE = re.compile(r"^\d+\s+\*\s+\*\s+\*\s+\*$")
_CRON_DAILY_RE = re.compile(r"^\d+\s+\d+\s+\*\s+\*\s+\*$")
# MOD-02 (L1 out-of-band rescue) is covered by R-022 [V-M1-01] as ASSUMED.
_IN_REPO_MODULES = frozenset({"MOD-01", "MOD-03", "MOD-04", "MOD-05", "MOD-06", "MOD-07", "MOD-08"})
_LIVE_FACT_KEYS = (
    "gh_prod_env_requires_owner_on_main", "repo_secrets_hold_prod_creds",
    "ruleset_requires_codeowner",
)

def parse_cron_interval_sec(cron_expr: str) -> int:
    expr = cron_expr.strip()
    m = _CRON_STEP_MIN_RE.match(expr)
    if m:
        return max(1, int(m.group(1))) * 60
    if _CRON_HOURLY_RE.match(expr):
        return 3600
    if _CRON_DAILY_RE.match(expr):
        return 86400
    return 0


def derive_watchdog_budget(
    *,
    cron_sec: int,
    prod_hb_max_age_sec: int,
    prod_hb_min_write_sec: int,
    prod_hb_changes: int,
    sched_hb_min_write_sec: int,
    sched_hb_changes: int,
    loop_sec: int = 60,
    debounce_k: int = 3,
    host_stale_sec: int = 300,
    wr_max_worker_age_sec: int = 0,
    wr_max_prod_hb_age_sec: int = 0,
    uses_d1: bool = False,
    hb_source_count: int = 2,
) -> tuple[int, int, int]:
    """Single source of truth for derived P0 detection latency and daily platform usage."""
    detect = max(
        (cron_sec + prod_hb_max_age_sec) if (cron_sec > 0 and prod_hb_max_age_sec > 0) else 0,
        loop_sec * debounce_k + host_stale_sec,
    )
    if (
        wr_max_worker_age_sec > cron_sec + prod_hb_max_age_sec
        or wr_max_prod_hb_age_sec > prod_hb_max_age_sec
    ):
        detect = max(detect, wr_max_worker_age_sec, wr_max_prod_hb_age_sec)
    if uses_d1:
        writes = (
            (86400 // max(1, loop_sec)) * max(1, hb_source_count)
            + (86400 // max(1, cron_sec)) * 2
            + 48
        )
    else:
        writes = (
            (86400 // max(1, cron_sec))
            + (86400 // max(1, prod_hb_min_write_sec or 300))
            + (86400 // max(1, sched_hb_min_write_sec or 43200))
            + (prod_hb_changes or 24)
            + (sched_hb_changes or 2)
            + 48
        )
    invocations = (86400 // max(1, cron_sec)) + (86400 // max(1, loop_sec)) + 24
    return detect, writes, invocations


def derive_watchdog_daily_reads(
    *,
    uses_d1: bool,
    cron_sec: int,
    loop_sec: int = 60,
    hb_source_count: int = 2,
) -> int:
    """Estimate daily indexed KV/D1 reads including one daily 365d hourly-bucket rollup."""
    srcs = max(1, hb_source_count)
    if uses_d1:
        return (86400 // max(1, loop_sec)) * 2 + (86400 // max(1, cron_sec)) * (srcs + 4) + (
            srcs * 8760
        )
    return (86400 // max(1, loop_sec)) + (86400 // max(1, cron_sec)) * (srcs + 2) + 24


def bind_r022_monitoring_ir(ir: Any, mon: dict[str, Any]) -> None:
    """Bind extracted R-022 monitoring IR scalars onto RepoIR."""
    for key in R022_DIRECT_SCALAR_KEYS:
        ir.scalar_bindings[key] = mon[key]
    ir.scalar_bindings["oob_deadman_chain_live_verified"] = bool(mon["static_chain_wired"])
    if mon["monitor_uses_d1_backend"] or mon["has_d1_binding"]:
        for key in R022_D1_SCALAR_KEYS:
            ir.scalar_bindings[key] = mon[key]
    else:
        ir.fail_context[("R-022", "V-M2-09")] = (
            "baseline KV watchdog awaits Slice 2 Cloudflare D1 3-table migration"
        )


def bind_r022_slim_plan_ir(
    ir: Any,
    *,
    wd_plan_ok: bool,
    uses_d1: bool,
    plan_detect_sec: int,
    plan_daily_writes: int,
    plan_daily_reads: int,
    plan_daily_invocations: int,
    cron_trigger_count: int,
    max_subrequests_per_run: int,
) -> None:
    """Assume out-of-plan R-022 signals in slim formal_root snapshots."""
    reason = "out-of-plan R-022 repo artifact omitted from formal snapshot"
    for sym, val in _SLIM_PLAN_ASSUMPTIONS:
        ir.assume(sym, val, reason)
    ir.scalar_bindings["oob_deadman_chain_live_verified"] = wd_plan_ok
    ir.scalar_bindings["monitor_quota_tier_is_d1"] = uses_d1
    ir.scalar_bindings["p0_worst_case_detect_sec"] = plan_detect_sec
    ir.scalar_bindings["monitor_daily_writes"] = plan_daily_writes
    ir.scalar_bindings["monitor_daily_reads"] = plan_daily_reads
    ir.scalar_bindings["monitor_daily_invocations"] = plan_daily_invocations
    ir.scalar_bindings["watchdog_cron_trigger_count"] = cron_trigger_count
    ir.scalar_bindings["watchdog_max_subrequests_per_run"] = max_subrequests_per_run


def _parse_watchdog_tf(
    tf_path: Path, sources_path: Path, errs: list[str], cfg_errs: list[str]
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "cron_sec": 0, "cron_trigger_count": 0,
        "uses_d1": False, "has_kv_binding": False, "has_d1_binding": False,
        "targets_home_health": False, "target_count": 0, "probes_public_routes": False,
        **summarize_watchdog_sources([], defaults=REPO_DEFAULTS, errs=cfg_errs),
    }
    if not tf_path.is_file():
        errs.append("missing stacks/10-base/watchdog.tf")
        return out
    try:
        ast = load_hcl_file(tf_path)
    except ValueError as exc:
        errs.append(f"stacks/10-base/watchdog.tf: {exc}")
        return out
    hb_bindings: list[Any] = []
    route_bindings: dict[str, Any] = {}
    for blk in ast.get("resource") or ():
        if not isinstance(blk, dict):
            continue
        unq = {hcl_unquote(str(k)): v for k, v in blk.items()}
        out["uses_d1"] = out["uses_d1"] or "cloudflare_d1_database" in unq
        for body in (unq.get("cloudflare_workers_cron_trigger") or {}).values():
            for sched in (body.get("schedules") if isinstance(body, dict) else ()) or ():
                if isinstance(sched, dict) and isinstance(sched.get("cron"), str):
                    out["cron_trigger_count"] += 1
                    out["cron_sec"] = max(
                        out["cron_sec"], parse_cron_interval_sec(hcl_unquote(sched["cron"]))
                    )
        for body in (unq.get("cloudflare_workers_script") or {}).values():
            for bind in (body.get("bindings") if isinstance(body, dict) else ()) or ():
                if not isinstance(bind, dict):
                    continue
                btype = hcl_unquote(str(bind.get("type") or ""))
                bname = hcl_unquote(str(bind.get("name") or ""))
                if btype == "kv_namespace" or bname == "WATCHDOG_STATE":
                    out["has_kv_binding"] = True
                if btype == "d1" and bname == "WATCHDOG_DB":
                    out["has_d1_binding"] = True
                if bname == "WATCHDOG_HEARTBEATS_JSON":
                    hb_bindings.append(bind.get("text"))
                if bname in _ROUTE_TARGET_BINDINGS:
                    route_bindings[bname] = bind.get("text")
                if bname == "WATCHDOG_TARGETS":
                    raw_t = str(bind.get("text") or "")
                    if "home_health" in raw_t:
                        out["targets_home_health"] = True
                    parts = [p.strip() for p in hcl_unquote(raw_t).split(",") if p.strip()]
                    out["target_count"] = max(out["target_count"], len(parts))
    hb_locals = [
        loc["watchdog_heartbeats_json"]
        for loc in ast.get("locals") or ()
        if "watchdog_heartbeats_json" in loc
    ]
    if hb_locals != [_HB_LOCAL_EXPR] or hb_bindings != [_HB_BINDING_EXPR]:
        cfg_errs.append(
            "stacks/10-base/watchdog.tf: WATCHDOG_HEARTBEATS_JSON must be "
            "local.watchdog_heartbeats_json, defined as jsonencode(jsondecode(file(...))) of "
            f"{SOURCES_REL.as_posix()}"
        )
    route_locals = [
        loc["watchdog_route_targets_json"]
        for loc in ast.get("locals") or ()
        if "watchdog_route_targets_json" in loc
    ]
    out["probes_public_routes"] = (
        route_locals == [_ROUTE_TARGETS_EXPR] and route_bindings == _ROUTE_TARGET_BINDINGS
    )
    out.update(
        summarize_watchdog_sources(
            load_watchdog_sources(sources_path, cfg_errs), defaults=REPO_DEFAULTS, errs=cfg_errs
        )
    )
    return out


def _watchdog_workflow_writes_git(root: Path) -> bool:
    wd_yml_path = root / ".github" / "workflows" / "watchdog.yml"
    if not wd_yml_path.is_file():
        return True
    data = strict_yaml_load(wd_yml_path.read_text(encoding="utf-8"), "watchdog.yml", [])
    if not isinstance(data, dict):
        return True
    perms = data.get("permissions")
    if not isinstance(perms, dict) or perms.get("contents") != "read":
        return True
    for job in (data.get("jobs") or {}).values():
        if not isinstance(job, dict) or "permissions" not in job:
            continue
        jp = job.get("permissions")
        if jp == "write-all" or (isinstance(jp, dict) and jp.get("contents") == "write"):
            return True
    return False


def _watchdog_workflow_scheduled(root: Path) -> bool:
    wd_yml_path = root / ".github" / "workflows" / "watchdog.yml"
    if not wd_yml_path.is_file():
        return False
    wd_raw = wd_yml_path.read_text(encoding="utf-8")
    wd_data = strict_yaml_load(wd_raw, "watchdog.yml", [])
    on_blk = (
        (wd_data.get("on") if "on" in wd_data else wd_data.get(True))
        if isinstance(wd_data, dict)
        else None
    )
    return all(
        (
            isinstance(on_blk, dict),
            bool(on_blk.get("schedule")) if isinstance(on_blk, dict) else False,
            "scripts/watchdog_report.py" in wd_raw,
        )
    )


def _mod01_governance_monitored(root: Path, tf: dict[str, Any]) -> bool:
    lf_path = root / "formal" / "pinned" / "live_facts.json"
    if not lf_path.is_file():
        return False
    try:
        doc = json.loads(lf_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    lf = doc.get("facts") if isinstance(doc, dict) and doc.get("schema_version") == 1 else None
    facts_ok = isinstance(lf, dict) and all(
        isinstance(lf.get(k), dict) and bool(str(lf[k].get("observed_on") or "").strip())
        for k in _LIVE_FACT_KEYS
    )
    return facts_ok and _watchdog_workflow_scheduled(root) and tf["sched_hb_min_write_sec"] > 0


def _platform_wires_expected_prod_apps(root: Path) -> bool:
    plat_tf = root / "stacks" / "20-platform" / "main.tf"
    otlp_compose = root / "services" / "otlp" / "compose.yaml"
    if not (plat_tf.is_file() and otlp_compose.is_file()):
        return False
    tf_txt = plat_tf.read_text(encoding="utf-8")
    comp = strict_yaml_load(otlp_compose.read_text(encoding="utf-8"), "otlp/compose.yaml", [])
    ab_env = (((comp or {}).get("services") or {}).get("alert-bridge") or {}).get("environment")
    return all(
        (
            "production.json" in tf_txt,
            "names.json" in tf_txt,
            "EXPECTED_PROD_APP_CONTAINERS" in tf_txt,
            isinstance(ab_env, dict) and "EXPECTED_PROD_APP_CONTAINERS" in ab_env,
        )
    )


def _check_monitor_write_creds(root: Path) -> bool:
    wd_yml = root / ".github" / "workflows" / "watchdog.yml"
    otlp_compose = root / "services" / "otlp" / "compose.yaml"
    if wd_yml.is_file():
        raw = wd_yml.read_text(encoding="utf-8")
        data = strict_yaml_load(raw, "watchdog.yml", [])
        txt = json.dumps(data) if isinstance(data, dict) else raw
        if any(tok in txt for tok in _FORBIDDEN_WRITE_SECRET_TOKENS):
            return True
    if otlp_compose.is_file():
        cdata = strict_yaml_load(otlp_compose.read_text(encoding="utf-8"), "otlp/compose.yaml", [])
        bridge = ((cdata or {}).get("services") or {}).get("alert-bridge") or {}
        if any(tok in json.dumps(bridge) for tok in _FORBIDDEN_WRITE_SECRET_TOKENS):
            return True
    return False


def _routes_with_a_host(facts: dict[str, Any]) -> set[str]:
    """Route keys that get a hostname, as stacks/10-base/locals.tf picks them."""
    names, machines = build_names_table(facts), facts.get("machines") or {}
    shared = {k for k, s in (names.get("shared") or {}).items() if s.get("public_label")}
    return shared | {
        k
        for k, inst in (names.get("instances") or {}).items()
        if inst.get("domain") and not (machines.get(inst.get("machine")) or {}).get("external")
    }


def _count_topology_gaps(
    root: Path,
    facts: dict[str, Any],
    production_path: Path,
    tf: dict[str, Any],
    py: dict[str, Any],
    errs: list[str],
) -> tuple[int, int, int, bool]:
    probe_names = set(py.get("probe_names") or ())
    expected_hosts = set(py.get("expected_hosts") or ())
    optional_hosts = set(py.get("optional_hosts") or ())
    fault_checks = py.get("fault_checks") or {}
    prod_apps_wired = _platform_wires_expected_prod_apps(root) and bool(
        fault_checks.get("app_down")
    )

    # In-repo DAG roots (MOD-02 L1 rescue roots are tracked by R-022 [V-M1-01] as ASSUMED).
    missing_roots = int(not tf["targets_home_health"]) + int("gateway-dns" not in probe_names)

    machines = facts.get("machines") or {}
    external_hosts = {
        n for n, s in machines.items() if isinstance(s, dict) and s.get("external")
    }
    instances = build_names_table(facts).get("instances") or {}
    prod_pin_apps: dict[str, Any] = {}
    if production_path.is_file():
        try:
            prod_pin_apps = dict(
                (json.loads(production_path.read_text(encoding="utf-8")).get("apps") or {})
            )
        except (OSError, json.JSONDecodeError) as exc:
            errs.append(f"production.json: {exc}")

    missing_terminals = 0
    for app_name in sorted(prod_pin_apps):
        inst = instances.get(f"{app_name}:production")
        if not isinstance(inst, dict):
            missing_terminals += 1
            continue
        host = inst.get("machine")
        if host in external_hosts:
            continue
        cname = encode(app_name, "production", None, "container", facts=facts)
        covered = (
            (prod_apps_wired and bool(cname) and inst.get("container") == cname)
            if host == "prod00"
            else (app_name in probe_names)
        )
        if not covered:
            missing_terminals += 1
    for shared_probe in ("openbao", "clickhouse-otlp", "signoz", "openpanel", "rustfs", "portal"):
        if shared_probe not in probe_names:
            missing_terminals += 1
    watched = _routes_with_a_host(facts) if tf["probes_public_routes"] else set()
    if tf["targets_home_health"]:
        watched.add("home_health")
    for route_key in facts.get("public_routes") or ():
        if str(route_key) not in probe_names | watched:
            missing_terminals += 1

    vps_triggers_home = bool(external_hosts & (expected_hosts | optional_hosts))
    mod_signals = {
        "MOD-01": _mod01_governance_monitored(root, tf),
        "MOD-03": "gateway-dns" in probe_names and "gateway00" in expected_hosts,
        "MOD-04": "openbao" in probe_names and "dokploy00" in expected_hosts,
        "MOD-05": (
            "clickhouse-otlp" in probe_names
            and "rustfs" in probe_names
            and "data00" in expected_hosts
        ),
        "MOD-06": "prod00" in expected_hosts and "ubuntu100" in expected_hosts and prod_apps_wired,
        "MOD-07": "ubuntu102" in (expected_hosts | optional_hosts)
        and bool(fault_checks.get("breaker") and fault_checks.get("retry_err")),
        "MOD-08": bool(
            fault_checks.get("daily_bkp")
            and fault_checks.get("weekly_bkp")
            and py.get("runner_emits_hb")
            and tf["cron_sec"] > 0
        ),
    }
    unmonitored_modules = len(_IN_REPO_MODULES - {m for m, ok in mod_signals.items() if ok})
    return missing_roots, missing_terminals, unmonitored_modules, vps_triggers_home


def _missing_or_stale_evaluates_green(py: dict[str, Any], js: dict[str, Any]) -> bool:
    return not (
        bool(py.get("healthy_clean")) and bool(py.get("missing_or_stale_ok"))
        and js.get("emptyTriState") == "UNKNOWN" and js.get("missingHbTriState") == "UNKNOWN"
        and js.get("okTriState") == "OK" and bool(js.get("faultOverUnknown"))
    )


def _single_status_ok(js: dict[str, Any]) -> bool:
    return (
        js.get("unauthStatus") == 401 and js.get("emptyTriState") == "UNKNOWN"
        and js.get("okTriState") == "OK" and bool(js.get("faultOverUnknown"))
    )


def _im_fault_only_ok(js: dict[str, Any]) -> bool:
    return (
        js.get("whWhileHealthy") == 0 and js.get("imWhileHealthy") == 0
        and js.get("whAfterFault") == 1 and js.get("imAfterFault") == 1
    )


def extract_monitoring_and_watchdog_facts(
    root: Path, facts: dict[str, Any], *, production_path: Path
) -> dict[str, Any]:
    """Extract vendor-neutral R-022 monitoring IR from ASTs, configs, and isolated probes."""
    worker_js = root / "services" / "watchdog" / "worker.js"
    runner_py = root / "services" / "otlp" / "alert_runner.py"
    watchdog_tf = root / "stacks" / "10-base" / "watchdog.tf"
    report_py = root / "scripts" / "watchdog_report.py"
    alerts_yaml = root / "services" / "homer" / "alerts.yaml"
    if not any(p.is_file() for p in (worker_js, runner_py, watchdog_tf, report_py)):
        return {"present": False}

    errs: list[str] = []
    cfg_errs: list[str] = []
    tf = _parse_watchdog_tf(watchdog_tf, root / SOURCES_REL, errs, cfg_errs)
    py = probe_python_monitoring_modules(runner_py, report_py, alerts_yaml)
    if not py.get("ok"):
        errs.append(str(py.get("error") or "python monitoring probe failed"))
    d1_mode = bool(tf["uses_d1"] or tf["has_d1_binding"])
    if d1_mode:
        d1 = probe_watchdog_worker_d1(
            worker_js,
            max_age_sec=tf["prod_hb_max_age_sec"] or 180,
            hb_interval_sec=tf["prod_hb_interval_sec"] or 60,
        )
        if not d1.get("ok"):
            errs.append(str(d1.get("error") or "D1 worker probe failed"))
        js = d1
    else:
        d1 = {}
        js = probe_watchdog_worker(worker_js, max_age_sec=tf["prod_hb_max_age_sec"] or 900)
        if not js.get("ok"):
            errs.append(str(js.get("error") or "worker.js probe failed"))

    missing_roots, missing_terminals, unmonitored_modules, vps_triggers_home = (
        _count_topology_gaps(root, facts, production_path, tf, py, errs)
    )
    unguarded_monitors = int(not py.get("runner_emits_hb") or tf["prod_hb_max_age_sec"] <= 0) + int(
        tf["sched_hb_min_write_sec"] <= 0
    )
    debounce_k = int(py.get("debounce_k") or 0)
    hb_src_count = int(tf["hb_source_count"] or 2)
    p0_detect_sec, daily_writes, daily_invocations = derive_watchdog_budget(
        cron_sec=int(tf["cron_sec"]),
        prod_hb_max_age_sec=int(tf["prod_hb_max_age_sec"]),
        prod_hb_min_write_sec=int(tf["prod_hb_min_write_sec"]),
        prod_hb_changes=int(tf["prod_hb_changes"]),
        sched_hb_min_write_sec=int(tf["sched_hb_min_write_sec"]),
        sched_hb_changes=int(tf["sched_hb_changes"]),
        loop_sec=int(py.get("loop_sec") or 60),
        debounce_k=debounce_k,
        host_stale_sec=int(py.get("host_stale_sec") or 300),
        wr_max_worker_age_sec=int(py.get("wr_max_worker_age_sec") or 0),
        wr_max_prod_hb_age_sec=int(py.get("wr_max_prod_hb_age_sec") or 0),
        uses_d1=bool(tf["uses_d1"]),
        hb_source_count=hb_src_count,
    )
    daily_reads = derive_watchdog_daily_reads(
        uses_d1=bool(tf["uses_d1"]),
        cron_sec=int(tf["cron_sec"]),
        loop_sec=int(py.get("loop_sec") or 60),
        hb_source_count=hb_src_count,
    )
    target_cnt = max(1, int(tf["target_count"] or (1 if tf["targets_home_health"] else 0)))
    if tf["probes_public_routes"]:
        target_cnt += len(facts.get("public_routes") or ())
    max_subrequests = target_cnt + 4
    static_chain_wired = all(
        (
            tf["cron_sec"] > 0,
            tf["prod_hb_max_age_sec"] > 0,
            unguarded_monitors == 0,
            bool(js.get("coalesceOk")),
            _watchdog_workflow_scheduled(root),
            not cfg_errs,  # errors alone are only message text; this clears the dead-man clause
        )
    )
    return {
        "present": True,
        "has_d1_binding": bool(tf["has_d1_binding"]),
        "unmonitored_dag_root_count": missing_roots,
        "unmonitored_dag_terminal_count": missing_terminals,
        "unmonitored_module_count": unmonitored_modules,
        "vps_offline_triggers_home_prod_alert": vps_triggers_home,
        "in_domain_monitor_unguarded_count": unguarded_monitors,
        "static_chain_wired": static_chain_wired,
        "p0_worst_case_detect_sec": p0_detect_sec,
        "missing_or_stale_signal_evaluates_green": _missing_or_stale_evaluates_green(py, js),
        "single_status_surface_present": _single_status_ok(js),
        "sla_ledger_backdates_coalesce_window": bool(js.get("backdated", True)),
        "alert_channels_isolated_by_env_and_kind": bool(py.get("runner_channels_ok"))
        and bool(py.get("report_channels_ok")),
        "monitor_probe_debounce_count": debounce_k,
        "im_channel_alerts_only_on_real_fault": _im_fault_only_ok(js),
        "monitor_suppresses_dag_child_cascades": bool(py.get("cascade_ok")),
        "alert_fallback_channel_independent": int(js.get("resendCalls") or 0) >= 1,
        "monitor_holds_prod_write_creds": _check_monitor_write_creds(root),
        "monitor_quota_tier_is_d1": bool(tf["uses_d1"]),
        "monitor_uses_d1_backend": bool(tf["uses_d1"] and tf["has_d1_binding"]),
        "monitor_kv_bound_to_worker": bool(tf["has_kv_binding"]),
        "d1_three_table_schema_complete": bool(d1.get("d1ThreeTablesOk")),
        "watchdog_cron_interval_sec": int(tf["cron_sec"]),
        "watchdog_hb_interval_sec": int(tf["prod_hb_interval_sec"]),
        "watchdog_hb_miss_multiplier": int(tf["prod_hb_miss_mult"]),
        "watchdog_hb_stale_sec": int(tf["prod_hb_max_age_sec"]),
        "sla_bucket_width_sec": int(d1.get("slaBucketSec") or 0),
        "monitored_sla_source_count": hb_src_count,
        "sla_dark_hour_expected": int(d1.get("slaDarkExpected") or 0),
        "sla_dark_hour_received": int(d1.get("slaDarkReceived", -1)),
        "sla_dark_hour_healthy": int(d1.get("slaDarkHealthy", -1)),
        "sla_bad_hb_healthy_count": int(d1.get("slaBadHealthy", -1)),
        "sla_burst_expected": int(d1.get("slaBurstExpected") or 0),
        "sla_burst_received": int(d1.get("slaBurstReceived") or 0),
        "sla_burst_healthy": int(d1.get("slaBurstHealthy") or 0),
        "d1_sla_hourly_row_bytes": int(d1.get("slaRowBytes") or 0),
        "watchdog_workflow_writes_git_contents": _watchdog_workflow_writes_git(root),
        "email_heartbeat_period_sec": int(d1.get("emailHbPeriodSec") or 0),
        "email_heartbeat_failure_surfaces_fault": bool(d1.get("emailHbFaultSurfaced")),
        "email_daily_send_cap": int(d1.get("emailDailyCapObserved") or 0),
        "schedule_table_tracks_report_cadences": bool(d1.get("schedulesTableOk")),
        "monitor_daily_writes": daily_writes,
        "monitor_daily_reads": daily_reads,
        "monitor_daily_invocations": daily_invocations,
        "watchdog_cron_trigger_count": int(tf["cron_trigger_count"]),
        "watchdog_max_subrequests_per_run": max_subrequests,
        "monitor_public_surface_leaks_raw_detail": bool(py.get("public_leaks", True)),
        "errors": cfg_errs + errs,
    }
