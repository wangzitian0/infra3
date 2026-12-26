"""Stage 1 behavioral and AST extractor for decoupled R-022 topological monitoring."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml

from lib.formal.parsers import hcl_unquote, load_hcl_file, strict_yaml_load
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
    "unmonitored_dag_root_count",
    "unmonitored_dag_terminal_count",
    "unmonitored_module_count",
    "vps_offline_triggers_home_prod_alert",
    "in_domain_monitor_unguarded_count",
    "p0_worst_case_detect_sec",
    "missing_or_stale_signal_evaluates_green",
    "single_status_surface_present",
    "sla_ledger_backdates_coalesce_window",
    "alert_channels_isolated_by_env_and_kind",
    "monitor_probe_debounce_count",
    "im_channel_alerts_only_on_real_fault",
    "monitor_suppresses_dag_child_cascades",
    "alert_fallback_channel_independent",
    "monitor_holds_prod_write_creds",
    "monitor_uses_d1_backend",
    "monitor_daily_writes",
    "monitor_daily_invocations",
    "monitor_public_surface_leaks_raw_detail",
)

_SLIM_PLAN_ASSUMPTIONS: tuple[tuple[str, Any], ...] = (
    ("unmonitored_dag_root_count", 0),
    ("unmonitored_dag_terminal_count", 0),
    ("unmonitored_module_count", 0),
    ("vps_offline_triggers_home_prod_alert", False),
    ("in_domain_monitor_unguarded_count", 0),
    ("missing_or_stale_signal_evaluates_green", False),
    ("single_status_surface_present", True),
    ("sla_ledger_backdates_coalesce_window", False),
    ("alert_channels_isolated_by_env_and_kind", True),
    ("monitor_probe_debounce_count", 3),
    ("im_channel_alerts_only_on_real_fault", True),
    ("monitor_suppresses_dag_child_cascades", True),
    ("alert_fallback_channel_independent", True),
    ("monitor_holds_prod_write_creds", False),
    ("monitor_public_surface_leaks_raw_detail", False),
)

_PY_PROBE_CACHE: dict[tuple[Any, ...], dict[str, Any]] = {}
_JS_PROBE_CACHE: dict[tuple[Any, ...], dict[str, Any]] = {}
_FORBIDDEN_WRITE_SECRET_TOKENS = (
    "CLOUDFLARE_API_TOKEN",
    "PROXMOX_API_TOKEN",
    "OP_SERVICE_ACCOUNT_TOKEN",
    "VAULT_ROOT_TOKEN",
    "DOKPLOY_API_KEY",
    "PRODUCTION_DEPLOY_KEY",
)
_CRON_STEP_MIN_RE = re.compile(r"^\*/(\d+)\s+\*\s+\*\s+\*\s+\*$")
_CRON_HOURLY_RE = re.compile(r"^\d+\s+\*\s+\*\s+\*\s+\*$")
_CRON_DAILY_RE = re.compile(r"^\d+\s+\d+\s+\*\s+\*\s+\*$")
# MOD-02 (L1 out-of-band rescue) is covered by R-022 [V-M1-01] as ASSUMED.
_IN_REPO_MODULES = frozenset({"MOD-01", "MOD-03", "MOD-04", "MOD-05", "MOD-06", "MOD-07", "MOD-08"})
_LIVE_FACT_KEYS = (
    "gh_prod_env_requires_owner_on_main",
    "repo_secrets_hold_prod_creds",
    "ruleset_requires_codeowner",
)

_PY_ISOLATED_HARNESS = r"""
import json, pathlib, sys, tempfile, types

sp = types.ModuleType("scripts")
lm = types.ModuleType("scripts.availability_ledger")
lm.compute_ledger = lambda *_a, **_k: {
    "trailing_365d_availability_pct": 100.0,
    "trailing_365d_downtime_hours": 0.0,
    "annual_budget_hours": 43.8,
}
sp.availability_ledger = lm
sys.modules["scripts"], sys.modules["scripts.availability_ledger"] = sp, lm

job = json.load(sys.stdin)
alerts, now = job["alerts"], job["now"]
ar = {"__name__": "alert_runner", "__file__": "/nonexistent/services/otlp/alert_runner.py"}
exec(compile(job["alert_runner_src"], "alert_runner.py", "exec"), ar)
ev, th = ar["evaluate_host_faults"], ar["DEFAULT_THRESHOLDS"]
eh, oh = tuple(ar["DEFAULT_EXPECTED_HOSTS"]), tuple(ar["DEFAULT_OPTIONAL_HOSTS"])
apps = ("canary-app",)

def snap(h, **kw):
    d = {"generated_at_unix": now - 10, "disk_pct": 25, "oom_count": 0, "arp_conflicts": 0,
         "unhealthy_containers": [], "running_containers": list(apps) if h == "prod00" else [],
         "daily_backup_age_hours": None if h in ("ubuntu100", "gateway00") else 4,
         "weekly_backup_age_hours": 24 if h == "ubuntu100" else None,
         "open_breakers": 0, "retry_errors": 0, "cf_rescue_ok": True, "ts_rescue_ok": True}
    d.update(kw)
    return d

base = {h: snap(h) for h in eh}
chk = lambda s, e=eh, o=oh: ev(
    s, th, now_ts=now, expected_hosts=e, optional_hosts=o, expected_prod_app_containers=apps
)
miss_cases = [
    {**base, "prod00": snap("prod00", generated_at_unix=now - 901)},
    {**base, "prod00": {"generated_at_unix": now}},
    {**base, "prod00": snap("prod00", daily_backup_age_hours=None, weekly_backup_age_hours=None)},
    *[{**base, "prod00": {k: v for k, v in snap("prod00").items() if k != f}} for f in (
        "disk_pct", "oom_count", "arp_conflicts", "unhealthy_containers", "running_containers")],
    *[{**base, "prod00": snap("prod00", **{f: "bad"})} for f in (
        "cf_rescue_ok", "ts_rescue_ok", "open_breakers", "retry_errors")],
]
missing_ok = (
    all(bool(chk(c)) for c in miss_cases)
    and bool(chk({"pve_host": snap("pve_host", cf_rescue_ok=None, ts_rescue_ok=None)},
                 ("pve_host",), ()))
    and bool(chk({"ubuntu102": snap("ubuntu102", open_breakers=None, retry_errors=None)},
                 (), ("ubuntu102",)))
)
hf = lambda h, fid, **kw: any(f.get("id") == fid for f in chk({**base, h: snap(h, **kw)}))
fault_checks = {
    "daily_bkp": hf("prod00", "host:prod00:backup",
                    daily_backup_age_hours=int(alerts["DAILY_BACKUP_STALE_ALERT_HOURS"]) + 1),
    "weekly_bkp": hf("ubuntu100", "host:ubuntu100:backup",
                     weekly_backup_age_hours=int(alerts["WEEKLY_BACKUP_STALE_ALERT_HOURS"]) + 1),
    "breaker": hf("ubuntu100", "host:ubuntu100:breaker", open_breakers=1),
    "retry_err": hf("ubuntu100", "host:ubuntu100:breaker",
                    retry_errors=int(alerts["ERROR_PAGE_THRESHOLD"])),
    "app_down": hf("prod00", "app:canary-app:down", running_containers=[]),
}

specs = ar["build_probe_specs"](
    {"INTERNAL_DOMAIN": "in.example.invalid", "OTLP_CLICKHOUSE_PASSWORD": "x"}
)
rg, fg = ar["evaluate_probes_with_deps"](
    specs, runner=lambda s: (s["name"] != "gateway-dns", "down")
)
bg = {r["name"]: r for r in rg}
rc, fc = ar["evaluate_probes_with_deps"](
    specs, runner=lambda s: (s["name"] != "clickhouse-otlp", "down")
)
bc = {r["name"]: r for r in rc}
cascade_ok = (
    "gateway-dns" in fg and bg.get("openbao", {}).get("suppressed") is True
    and bg.get("rustfs", {}).get("suppressed") is True
    and "clickhouse-otlp" in fc and bc.get("signoz", {}).get("suppressed") is True
)

chats, hb_posts = set(), []
ar["_get_tenant_token"] = lambda _c: "tok"
ar["_http_req"] = lambda _u, method="GET", headers=None, body=None, timeout=8.0: (
    chats.add(json.loads(body.decode())["receive_id"]), (200, '{"code":0}'))[1]
fcfg = {"FEISHU_APP_ID": "a", "FEISHU_APP_SECRET": "b",
        "FEISHU_PUSH_CHAT_ID": "chat_prod", "FEISHU_STAGING_CHAT_ID": "chat_staging"}
ar["deliver_card"](fcfg, {"msg": "p"}, env_name="production")
ar["deliver_card"](fcfg, {"msg": "s"}, env_name="staging")
with tempfile.TemporaryDirectory() as td:
    ar["load_env_file"] = lambda _p: {
        "HEARTBEAT_URL": "https://wd.example.invalid/hb", "HEARTBEAT_TOKEN": "t"
    }
    ar["build_probe_specs"] = lambda _c: []
    ar["fetch_host_snapshots"] = lambda *_a, **_k: base
    ar["_http_req"] = lambda u, method="GET", headers=None, body=None, timeout=8.0: (
        hb_posts.append((headers or {}, json.loads(body.decode()))) if method == "POST" else None,
        (200, '{"ok":true}'))[1]
    ar["run_cycle"](state_file=pathlib.Path(td) / "s.json", ledger_file=pathlib.Path(td) / "l.json")
hb_ok = (len(hb_posts) == 1 and hb_posts[0][0].get("Authorization") == "Bearer t"
         and hb_posts[0][1].get("schema") == 2 and hb_posts[0][1].get("environment") == "production"
         and hb_posts[0][1].get("name") == "platform-alerting-probes")

wr = {"__name__": "watchdog_report", "__file__": "/nonexistent/scripts/watchdog_report.py"}
exec(compile(job["watchdog_report_src"], "watchdog_report.py", "exec"), wr)
issues, rchats = [], set()
def wr_http(url, method="GET", headers=None, body=None, timeout=15.0):
    if method == "POST" and "/issues" in url:
        issues.append(str((body or {}).get("body", ""))); return 201, {"number": 1}
    if "/issues" in url: return 200, []
    if "tenant_access_token" in url: return 200, {"code": 0, "tenant_access_token": "tok"}
    if "/im/v1/messages" in url:
        rchats.add(str((body or {}).get("receive_id"))); return 200, {"code": 0}
    return 200, {}
wr["_http_json"] = wr_http
wr["sync_fallback_issue"](
    ["prod_alert_pipeline_unhealthy(http://bao.in.example.invalid:8200 tok_x)"],
    repo="o/r", token="t",
)
wr["send_feishu_report"](
    {"feishu_app_id": "a", "feishu_app_secret": "b", "feishu_reports_chat_id": "chat_rep"},
    {"ok": True},
)
pub_leaks = (not issues) or any(
    t in b for b in issues for t in ("bao.in.example.invalid", "tok_x", "http://")
)

print(json.dumps({
    "healthy_clean": len(chk(base)) == 0, "missing_or_stale_ok": missing_ok,
    "fault_checks": fault_checks, "probe_names": [s["name"] for s in specs],
    "expected_hosts": list(eh), "optional_hosts": list(oh),
    "cascade_ok": cascade_ok, "runner_channels_ok": chats == {"chat_prod", "chat_staging"},
    "report_channels_ok": rchats == {"chat_rep"}, "runner_emits_hb": hb_ok,
    "public_leaks": pub_leaks, "debounce_k": int(ar["FAILURE_THRESHOLD"]),
    "loop_sec": int(ar["LOOP_INTERVAL_SEC"]), "host_stale_sec": int(ar["HOST_STALE_SEC"]),
    "wr_max_worker_age_sec": int(wr["MAX_WORKER_AGE_SEC"]),
    "wr_max_prod_hb_age_sec": int(wr["MAX_PROD_HB_AGE_SEC"]),
}))
"""


def _file_sig(path: Path) -> tuple[str, int, int]:
    if not path.is_file():
        return (str(path), -1, -1)
    st = path.stat()
    return (str(path), st.st_mtime_ns, st.st_size)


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


def bind_r022_monitoring_ir(ir: Any, mon: dict[str, Any]) -> None:
    """Bind extracted R-022 monitoring IR scalars onto RepoIR."""
    for key in R022_DIRECT_SCALAR_KEYS:
        ir.scalar_bindings[key] = mon[key]
    ir.scalar_bindings["oob_deadman_chain_live_verified"] = bool(mon["static_chain_wired"])


def bind_r022_slim_plan_ir(
    ir: Any,
    *,
    wd_plan_ok: bool,
    uses_d1: bool,
    plan_detect_sec: int,
    plan_daily_writes: int,
    plan_daily_invocations: int,
) -> None:
    """Assume out-of-plan R-022 signals in slim formal_root snapshots."""
    reason = "out-of-plan R-022 repo artifact omitted from formal snapshot"
    for sym, val in _SLIM_PLAN_ASSUMPTIONS:
        ir.assume(sym, val, reason)
    ir.scalar_bindings["oob_deadman_chain_live_verified"] = wd_plan_ok
    ir.scalar_bindings["monitor_uses_d1_backend"] = uses_d1
    ir.scalar_bindings["p0_worst_case_detect_sec"] = plan_detect_sec
    ir.scalar_bindings["monitor_daily_writes"] = plan_daily_writes
    ir.scalar_bindings["monitor_daily_invocations"] = plan_daily_invocations


def probe_python_monitoring_modules(
    alert_runner_py: Path, watchdog_report_py: Path, alerts_yaml: Path
) -> dict[str, Any]:
    """Run alert_runner.py and watchdog_report.py in an isolated Python -I subprocess."""
    key = (_file_sig(alert_runner_py), _file_sig(watchdog_report_py), _file_sig(alerts_yaml))
    if key in _PY_PROBE_CACHE:
        return _PY_PROBE_CACHE[key]
    try:
        job = {
            "alert_runner_src": alert_runner_py.read_text(encoding="utf-8"),
            "watchdog_report_src": watchdog_report_py.read_text(encoding="utf-8"),
            "alerts": yaml.safe_load(alerts_yaml.read_text(encoding="utf-8")),
            "now": 1_700_000_000,
        }
        with tempfile.TemporaryDirectory() as empty:
            done = subprocess.run(
                [sys.executable, "-I", "-c", _PY_ISOLATED_HARNESS],
                input=json.dumps(job),
                capture_output=True,
                text=True,
                check=True,
                timeout=20,
                cwd=empty,
            )
        out = json.loads(done.stdout)
        if not isinstance(out, dict):
            raise ValueError("probe did not return dict")
    except Exception as exc:
        return {"ok": False, "error": f"monitoring python probe failed: {exc!r}"}
    out["ok"] = True
    _PY_PROBE_CACHE[key] = out
    return out


def probe_watchdog_worker(worker_js: Path, *, max_age_sec: int = 900) -> dict[str, Any]:
    """Run services/watchdog/worker.js in an isolated Node ESM subprocess."""
    node_bin = shutil.which("node")
    if node_bin is None:
        return {"ok": False, "error": "node runtime missing for worker.js behavioral probe"}
    key = (_file_sig(worker_js), max_age_sec)
    if key in _JS_PROBE_CACHE:
        return _JS_PROBE_CACHE[key]
    url = json.dumps(worker_js.resolve().as_uri())
    harness = f"""
import worker from {url};
const kv = new Map(), calls = [];
let st = 200, fCode = 0;
globalThis.fetch = async (u) => {{
  const s = String(u); calls.push(s);
  if (s.includes("health.example.invalid")) return new Response("ok", {{ status: st }});
  if (s.includes("hooks.example.invalid")) return new Response('{{"code":0}}', {{ status: 200 }});
  if (s.includes("tenant_access_token"))
    return new Response('{{"code":0,"tenant_access_token":"t"}}', {{ status: 200 }});
  if (s.includes("/im/v1/messages"))
    return new Response(JSON.stringify({{ code: fCode }}), {{ status: 200 }});
  if (s.includes("api.resend.com/emails")) return new Response('{{"id":"e1"}}', {{ status: 200 }});
  return new Response("no", {{ status: 500 }});
}};
const env = {{
  WATCHDOG_TARGETS: "https://health.example.invalid/",
  WATCHDOG_HEARTBEATS_JSON: JSON.stringify([{{
    environment: "production", name: "platform-alerting-probes", maxAgeSeconds: {int(max_age_sec)},
    minWriteIntervalSeconds: 300, statusChangeWritesPerDay: 24, severity: "P0",
  }}]),
  HEARTBEAT_TOKEN: "hb", WATCHDOG_STATUS_TOKEN: "st",
  ALERT_WEBHOOK_URL: "https://hooks.example.invalid/alert",
  FEISHU_APP_ID: "a", FEISHU_APP_SECRET: "s", FEISHU_CHAT_ID: "c",
  RESEND_API_KEY: "re",
  ALERT_EMAIL_TO: ["a", "example.invalid"].join("@"),
  ALERT_EMAIL_FROM: ["b", "example.invalid"].join("@"),
  WATCHDOG_STATE: {{
    async get(k) {{ return kv.get(k) ?? null; }},
    async put(k, v) {{ kv.set(k, v); }}, async delete(k) {{ kv.delete(k); }},
  }},
}};
const cron = async () => {{
  const w = [];
  await worker.scheduled({{}}, env, {{ waitUntil: (p) => w.push(p) }});
  await Promise.all(w);
}};
const gs = async (t = "st") => {{
  const req = new Request("https://w.example/status", {{
    headers: {{ Authorization: `Bearer ${{t}}` }},
  }});
  const r = await worker.fetch(req, env);
  return {{ status: r.status, body: await r.json() }};
}};
const unauthStatus = (await gs("bad")).status, emptyTriState = (await gs()).body?.tri_state ?? null;
const hbReq = () => worker.fetch(new Request("https://w.example/heartbeat", {{
  method: "POST", headers: {{ Authorization: "Bearer hb", "Content-Type": "application/json" }},
  body: JSON.stringify({{ schema: 2, environment: "production", name: "platform-alerting-probes",
    ok: true, failing_public_routes: [], last_delivery_ok_at: Math.floor(Date.now() / 1000) }}),
}}), env).then((r) => r.json());
const hb1 = await hbReq(), hb2 = await hbReq();
await cron();
const whWhileHealthy = calls.filter((u) => u.includes("hooks.example.invalid")).length;
const imWhileHealthy = calls.filter((u) => u.includes("/im/v1/messages")).length;
const okTriState = (await gs()).body?.tri_state ?? null;
kv.delete("hb:production:platform-alerting-probes");
const missingHbTriState = (await gs()).body?.tri_state ?? null;
const sv = JSON.parse(kv.get("watchdog:state") || "{{}}");
kv.set("watchdog:state", JSON.stringify({{
  ...sv, active_alerts: {{ "x:down": {{ severity: "P0" }} }},
}}));
const faultOverUnknown = (await gs()).body?.tri_state === "FAULT";
kv.set("watchdog:state", JSON.stringify(sv));
const oldTs = Date.now() - 240000;
kv.set("hb:production:platform-alerting-probes", JSON.stringify({{
  schema: 2, environment: "production", name: "platform-alerting-probes", ok: true,
  failing_public_routes: [], last_delivery_ok_at: Math.floor(oldTs / 1000),
  ts_ms: oldTs, write_day: new Date().toISOString().slice(0, 10), change_writes: 0,
}}));
st = 503; const t0 = Date.now(); await cron();
const whAfterFault = calls.filter((u) => u.includes("hooks.example.invalid")).length;
const imAfterFault = calls.filter((u) => u.includes("/im/v1/messages")).length;
const outReq = new Request("https://w.example/outages", {{
  headers: {{ Authorization: "Bearer st" }},
}});
const out = await (await worker.fetch(outReq, env)).json();
const fs0 = out.outages?.[0]?.start ?? 0;
fCode = 19001; kv.delete("watchdog:state"); kv.delete("failing_urls"); await cron();
console.log(JSON.stringify({{
  unauthStatus, emptyTriState, okTriState, missingHbTriState, faultOverUnknown,
  coalesceOk: hb1.stored === true && hb2.stored === false && hb2.reason === "budget_coalesced",
  whWhileHealthy, imWhileHealthy, whAfterFault, imAfterFault,
  backdated: fs0 > 0 && fs0 < t0 - 5000,
  resendCalls: calls.filter((u) => u.includes("api.resend.com/emails")).length,
}}));
"""
    try:
        done = subprocess.run(
            [node_bin, "--input-type=module", "-e", harness],
            capture_output=True,
            text=True,
            check=True,
            timeout=20,
        )
        out = json.loads(done.stdout.strip())
        if not isinstance(out, dict):
            raise ValueError("worker probe did not return dict")
    except Exception as exc:
        return {"ok": False, "error": f"worker.js behavioral probe failed: {exc!r}"}
    out["ok"] = True
    _JS_PROBE_CACHE[key] = out
    return out


def _parse_watchdog_tf(tf_path: Path, errs: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "cron_sec": 0, "uses_d1": False, "targets_home_health": False,
        "prod_hb_max_age_sec": 0, "prod_hb_min_write_sec": 0, "prod_hb_changes": 0,
        "sched_hb_min_write_sec": 0, "sched_hb_changes": 0,
    }
    if not tf_path.is_file():
        errs.append("missing stacks/10-base/watchdog.tf")
        return out
    try:
        ast = load_hcl_file(tf_path)
    except ValueError as exc:
        errs.append(f"stacks/10-base/watchdog.tf: {exc}")
        return out
    for blk in ast.get("resource") or ():
        if not isinstance(blk, dict):
            continue
        unq = {hcl_unquote(str(k)): v for k, v in blk.items()}
        out["uses_d1"] = out["uses_d1"] or "cloudflare_d1_database" in unq
        for body in (unq.get("cloudflare_workers_cron_trigger") or {}).values():
            for sched in (body.get("schedules") if isinstance(body, dict) else ()) or ():
                if isinstance(sched, dict) and isinstance(sched.get("cron"), str):
                    out["cron_sec"] = max(
                        out["cron_sec"], parse_cron_interval_sec(hcl_unquote(sched["cron"]))
                    )
        for body in (unq.get("cloudflare_workers_script") or {}).values():
            for bind in (body.get("bindings") if isinstance(body, dict) else ()) or ():
                if (
                    isinstance(bind, dict)
                    and hcl_unquote(str(bind.get("name") or "")) == "WATCHDOG_TARGETS"
                ):
                    if "home_health" in str(bind.get("text") or ""):
                        out["targets_home_health"] = True
    for loc_blk in ast.get("locals") or ():
        hb_raw = loc_blk.get("watchdog_heartbeats_json") if isinstance(loc_blk, dict) else None
        m_list = (
            re.search(r"jsonencode\s*\(\s*(\[[\s\S]*?\])\s*\)", hb_raw)
            if isinstance(hb_raw, str)
            else None
        )
        if not m_list:
            continue
        for obj_m in re.finditer(r"\{([^{}]+)\}", m_list.group(1)):
            name_m = re.search(r'\bname\s*=\s*"([^"]+)"', obj_m.group(1))
            if not name_m:
                continue
            vals = {
                k: int(v)
                for k, v in re.findall(
                    r"\b(maxAgeSeconds|minWriteIntervalSeconds|statusChangeWritesPerDay)\s*=\s*(\d+)",
                    obj_m.group(1),
                )
            }
            if name_m.group(1) == "platform-alerting-probes":
                out["prod_hb_max_age_sec"] = vals.get("maxAgeSeconds", 0)
                out["prod_hb_min_write_sec"] = vals.get("minWriteIntervalSeconds", 0)
                out["prod_hb_changes"] = vals.get("statusChangeWritesPerDay", 0)
            elif name_m.group(1) == "ops-checks-scheduler":
                out["sched_hb_min_write_sec"] = vals.get("minWriteIntervalSeconds", 0)
                out["sched_hb_changes"] = vals.get("statusChangeWritesPerDay", 0)
    return out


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
    lf_path = root / "laws" / "live_facts.json"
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
    for route_key in facts.get("public_routes") or ():
        rkey = str(route_key)
        if rkey not in probe_names and not (rkey == "home_health" and tf["targets_home_health"]):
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
    return not all(
        (
            bool(py.get("healthy_clean")),
            bool(py.get("missing_or_stale_ok")),
            js.get("emptyTriState") == "UNKNOWN",
            js.get("missingHbTriState") == "UNKNOWN",
            js.get("okTriState") == "OK",
            bool(js.get("faultOverUnknown")),
        )
    )


def _single_status_ok(js: dict[str, Any]) -> bool:
    return all(
        (
            js.get("unauthStatus") == 401,
            js.get("emptyTriState") == "UNKNOWN",
            js.get("okTriState") == "OK",
            bool(js.get("faultOverUnknown")),
        )
    )


def _im_fault_only_ok(js: dict[str, Any]) -> bool:
    return all(
        (
            js.get("whWhileHealthy") == 0,
            js.get("imWhileHealthy") == 0,
            js.get("whAfterFault") == 1,
            js.get("imAfterFault") == 1,
        )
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
    tf = _parse_watchdog_tf(watchdog_tf, errs)
    py = probe_python_monitoring_modules(runner_py, report_py, alerts_yaml)
    if not py.get("ok"):
        errs.append(str(py.get("error") or "python monitoring probe failed"))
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
    )
    static_chain_wired = all(
        (
            tf["cron_sec"] > 0,
            tf["prod_hb_max_age_sec"] > 0,
            unguarded_monitors == 0,
            bool(js.get("coalesceOk")),
            _watchdog_workflow_scheduled(root),
        )
    )
    return {
        "present": True,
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
        "monitor_uses_d1_backend": bool(tf["uses_d1"]),
        "monitor_daily_writes": daily_writes,
        "monitor_daily_invocations": daily_invocations,
        "monitor_public_surface_leaks_raw_detail": bool(py.get("public_leaks", True)),
        "errors": errs,
    }
