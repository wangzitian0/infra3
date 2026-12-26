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

__all__ = [
    "extract_monitoring_and_watchdog_facts",
    "probe_python_monitoring_modules",
    "probe_watchdog_worker",
]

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
_EXPECTED_MODULES = frozenset(f"MOD-0{i}" for i in range(1, 9))

_PY_ISOLATED_HARNESS = r"""
import json, sys, types, urllib.parse

scripts_pkg = types.ModuleType("scripts")
ledger_mod = types.ModuleType("scripts.availability_ledger")
ledger_mod.compute_ledger = lambda *_a, **_k: {
    "trailing_365d_availability_pct": 100.0,
    "trailing_365d_downtime_hours": 0.0,
    "annual_budget_hours": 43.8,
}
scripts_pkg.availability_ledger = ledger_mod
sys.modules["scripts"] = scripts_pkg
sys.modules["scripts.availability_ledger"] = ledger_mod

job = json.load(sys.stdin)
alerts_cfg = job["alerts"]
now = job["now"]

ar_ns = {"__name__": "alert_runner", "__file__": "/nonexistent/services/otlp/alert_runner.py"}
exec(compile(job["alert_runner_src"], "alert_runner.py", "exec"), ar_ns)

eval_fn = ar_ns["evaluate_host_faults"]
thresh = ar_ns["DEFAULT_THRESHOLDS"]
exp_hosts = tuple(ar_ns["DEFAULT_EXPECTED_HOSTS"])
opt_hosts = tuple(ar_ns["DEFAULT_OPTIONAL_HOSTS"])
exp_apps = tuple(ar_ns["DEFAULT_EXPECTED_PROD_APP_CONTAINERS"])

def make_snap(host, over=None):
    base = {
        "generated_at_unix": now - 10,
        "disk_pct": 25,
        "oom_count": 0,
        "arp_conflicts": 0,
        "unhealthy_containers": [],
        "running_containers": list(exp_apps) if host == "prod00" else [],
        "daily_backup_age_hours": 4 if host != "ubuntu100" else None,
        "weekly_backup_age_hours": 24 if host == "ubuntu100" else None,
        "open_breakers": 0,
        "retry_errors": 0,
        "cf_rescue_ok": True,
        "ts_rescue_ok": True,
    }
    if over:
        base.update(over)
    return base

healthy_snaps = {h: make_snap(h) for h in exp_hosts}
healthy_faults = eval_fn(
    healthy_snaps, thresh, now_ts=now, expected_hosts=exp_hosts, optional_hosts=opt_hosts
)

missing_or_stale_ok = True
stale_snaps = {**healthy_snaps, "prod00": make_snap("prod00", {"generated_at_unix": now - 901})}
if not eval_fn(stale_snaps, thresh, now_ts=now, expected_hosts=exp_hosts, optional_hosts=opt_hosts):
    missing_or_stale_ok = False
only_ts = {**healthy_snaps, "prod00": {"generated_at_unix": now}}
if not eval_fn(only_ts, thresh, now_ts=now, expected_hosts=exp_hosts, optional_hosts=opt_hosts):
    missing_or_stale_ok = False
for field_name in (
    "disk_pct",
    "oom_count",
    "arp_conflicts",
    "unhealthy_containers",
    "running_containers",
):
    bad = make_snap("prod00")
    bad.pop(field_name, None)
    if not eval_fn({**healthy_snaps, "prod00": bad}, thresh, now_ts=now, expected_hosts=exp_hosts):
        missing_or_stale_ok = False
for mal_field in ("cf_rescue_ok", "ts_rescue_ok", "open_breakers", "retry_errors"):
    mal = make_snap("prod00", {mal_field: "bad"})
    if not eval_fn({**healthy_snaps, "prod00": mal}, thresh, now_ts=now, expected_hosts=exp_hosts):
        missing_or_stale_ok = False
pve_null = make_snap("pve_host", {"cf_rescue_ok": None, "ts_rescue_ok": None})
if not eval_fn({"pve_host": pve_null}, thresh, now_ts=now, expected_hosts=("pve_host",)):
    missing_or_stale_ok = False
u102_null = make_snap("ubuntu102", {"open_breakers": None, "retry_errors": None})
if not eval_fn(
    {"ubuntu102": u102_null}, thresh, now_ts=now, expected_hosts=(), optional_hosts=("ubuntu102",)
):
    missing_or_stale_ok = False
no_bkp = make_snap("prod00", {"daily_backup_age_hours": None, "weekly_backup_age_hours": None})
if not eval_fn({**healthy_snaps, "prod00": no_bkp}, thresh, now_ts=now, expected_hosts=exp_hosts):
    missing_or_stale_ok = False

def has_fault(host, over, expected_id):
    snaps = {**healthy_snaps, host: make_snap(host, over)}
    got = eval_fn(snaps, thresh, now_ts=now, expected_hosts=exp_hosts)
    return any(f.get("id") == expected_id for f in got)

w_pct = int(alerts_cfg["STORAGE_WARN_PCT"])
d_stale = int(alerts_cfg["DAILY_BACKUP_STALE_ALERT_HOURS"]) + 1
w_stale = int(alerts_cfg["WEEKLY_BACKUP_STALE_ALERT_HOURS"]) + 1
err_thr = int(alerts_cfg["ERROR_PAGE_THRESHOLD"])
fault_checks = {
    "disk": has_fault("data00", {"disk_pct": w_pct}, "host:data00:disk"),
    "oom": has_fault("data00", {"oom_count": 2}, "host:data00:oom"),
    "daily_bkp": has_fault("prod00", {"daily_backup_age_hours": d_stale}, "host:prod00:backup"),
    "weekly_bkp": has_fault(
        "ubuntu100", {"weekly_backup_age_hours": w_stale}, "host:ubuntu100:backup"
    ),
    "arp": has_fault("data00", {"arp_conflicts": 1}, "host:data00:arp"),
    "breaker": has_fault("ubuntu100", {"open_breakers": 1}, "host:ubuntu100:breaker"),
    "retry_err": has_fault("ubuntu100", {"retry_errors": err_thr}, "host:ubuntu100:breaker"),
    "cf_rescue": has_fault("prod00", {"cf_rescue_ok": False}, "host:prod00:rescue_door"),
    "ts_rescue": has_fault("prod00", {"ts_rescue_ok": False}, "host:prod00:rescue_door"),
    "app_down": has_fault("prod00", {"running_containers": []}, "app:canary-app-production:down"),
}

specs = ar_ns["build_probe_specs"](
    {"INTERNAL_DOMAIN": "in.example.invalid", "OTLP_CLICKHOUSE_PASSWORD": "x"}
)
probe_names = [s["name"] for s in specs]
res_gw, failed_gw = ar_ns["evaluate_probes_with_deps"](
    specs, runner=lambda s: (s["name"] != "gateway-dns", "down")
)
by_gw = {r["name"]: r for r in res_gw}
cascade_gw_ok = (
    "gateway-dns" in failed_gw
    and by_gw.get("openbao", {}).get("suppressed") is True
    and by_gw.get("rustfs", {}).get("suppressed") is True
)
res_ch, failed_ch = ar_ns["evaluate_probes_with_deps"](
    specs, runner=lambda s: (s["name"] != "clickhouse-otlp", "down")
)
by_ch = {r["name"]: r for r in res_ch}
cascade_ch_ok = "clickhouse-otlp" in failed_ch and by_ch.get("signoz", {}).get("suppressed") is True

# Channel isolation probe on deliver_card
seen_chats = {}
ar_ns["_get_tenant_token"] = lambda _cfg: "tok"
def fake_http(url, method="GET", headers=None, body=None, timeout=8.0):
    data = json.loads(body.decode("utf-8"))
    seen_chats[url + ":" + data["receive_id"]] = data["receive_id"]
    return 200, json.dumps({"code": 0})
ar_ns["_http_req"] = fake_http
fake_cfg = {
    "FEISHU_APP_ID": "a",
    "FEISHU_APP_SECRET": "b",
    "FEISHU_PUSH_CHAT_ID": "chat_prod",
    "FEISHU_STAGING_CHAT_ID": "chat_staging",
}
ar_ns["deliver_card"](fake_cfg, {"msg": "p"}, env_name="production")
ar_ns["deliver_card"](fake_cfg, {"msg": "s"}, env_name="staging")
chats_sent = set(seen_chats.values())
runner_channels_ok = chats_sent == {"chat_prod", "chat_staging"}

# Behavioral heartbeat emission probe via run_cycle() (not substring scan)
hb_posted = []
def fake_hb_http(url, method="GET", headers=None, body=None, timeout=8.0):
    if url == "https://wd.example.invalid/heartbeat" and method == "POST":
        hb_posted.append((headers or {}, json.loads(body.decode("utf-8"))))
    return 200, json.dumps({"ok": True})
import pathlib, tempfile
with tempfile.TemporaryDirectory() as td:
    td_p = pathlib.Path(td)
    ar_ns["load_env_file"] = lambda _p: {
        "HEARTBEAT_URL": "https://wd.example.invalid/heartbeat",
        "HEARTBEAT_TOKEN": "hb-tok",
    }
    ar_ns["build_probe_specs"] = lambda _cfg: []
    ar_ns["fetch_host_snapshots"] = lambda *_a, **_k: healthy_snaps
    ar_ns["_http_req"] = fake_hb_http
    ar_ns["run_cycle"](state_file=td_p / "state.json", ledger_file=td_p / "ledger.json")
runner_emits_hb = (
    len(hb_posted) == 1
    and hb_posted[0][0].get("Authorization") == "Bearer hb-tok"
    and hb_posted[0][1].get("schema") == 2
    and hb_posted[0][1].get("environment") == "production"
    and hb_posted[0][1].get("name") == "platform-alerting-probes"
)

# watchdog_report.py probe: reports chat distinct + public issue sanitization
wr_ns = {"__name__": "watchdog_report", "__file__": "/nonexistent/scripts/watchdog_report.py"}
exec(compile(job["watchdog_report_src"], "watchdog_report.py", "exec"), wr_ns)
posted_issues = []
def fake_wr_http(url, method="GET", headers=None, body=None, timeout=15.0):
    if method == "GET" and "/issues" in url:
        return 200, []
    if method == "POST" and "/issues" in url:
        posted_issues.append(body or {})
        return 201, {"number": 1}
    if "tenant_access_token" in url:
        return 200, {"code": 0, "tenant_access_token": "tok"}
    if "/im/v1/messages" in url:
        posted_issues.append({"report_chat": (body or {}).get("receive_id")})
        return 200, {"code": 0}
    return 200, {}
wr_ns["_http_json"] = fake_wr_http
wr_ns["sync_fallback_issue"](
    ["prod_alert_pipeline_unhealthy(http://bao.in.example.invalid:8200 secret_token_123)"],
    repo="o/r",
    token="t",
)
wr_ns["send_feishu_report"](
    {"feishu_app_id": "a", "feishu_app_secret": "b", "feishu_reports_chat_id": "chat_reports"},
    {"ok": True},
)
issue_bodies = [str(p.get("body", "")) for p in posted_issues if "body" in p]
report_chats = {str(p.get("report_chat")) for p in posted_issues if "report_chat" in p}
public_leaks = (not issue_bodies) or any(
    tok in b for b in issue_bodies for tok in ("bao.in.example.invalid", "secret_token_123", "http://")
)

print(json.dumps({
    "healthy_clean": len(healthy_faults) == 0,
    "missing_or_stale_ok": missing_or_stale_ok,
    "fault_checks": fault_checks,
    "probe_names": probe_names,
    "expected_hosts": list(exp_hosts),
    "optional_hosts": list(opt_hosts),
    "expected_prod_apps": list(exp_apps),
    "cascade_ok": cascade_gw_ok and cascade_ch_ok,
    "runner_channels_ok": runner_channels_ok,
    "report_channels_ok": report_chats == {"chat_reports"},
    "runner_emits_hb": runner_emits_hb,
    "public_leaks": public_leaks,
    "debounce_k": int(ar_ns["FAILURE_THRESHOLD"]),
    "loop_sec": int(ar_ns["LOOP_INTERVAL_SEC"]),
    "host_stale_sec": int(ar_ns["HOST_STALE_SEC"]),
    "wr_max_worker_age_sec": int(wr_ns["MAX_WORKER_AGE_SEC"]),
    "wr_max_prod_hb_age_sec": int(wr_ns["MAX_PROD_HB_AGE_SEC"]),
}))
"""


def _file_sig(path: Path) -> tuple[str, int, int]:
    if not path.is_file():
        return (str(path), -1, -1)
    st = path.stat()
    return (str(path), st.st_mtime_ns, st.st_size)


def probe_python_monitoring_modules(
    alert_runner_py: Path,
    watchdog_report_py: Path,
    alerts_yaml: Path,
) -> dict[str, Any]:
    """Run alert_runner.py and watchdog_report.py in an isolated Python -I subprocess."""
    key = (_file_sig(alert_runner_py), _file_sig(watchdog_report_py), _file_sig(alerts_yaml))
    if key in _PY_PROBE_CACHE:
        return _PY_PROBE_CACHE[key]
    try:
        alerts_data = yaml.safe_load(alerts_yaml.read_text(encoding="utf-8"))
        job = {
            "alert_runner_src": alert_runner_py.read_text(encoding="utf-8"),
            "watchdog_report_src": watchdog_report_py.read_text(encoding="utf-8"),
            "alerts": alerts_data,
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
    worker_url = worker_js.resolve().as_uri()
    harness = f"""
import worker from {json.dumps(worker_url)};

const kv = new Map();
const calls = [];
let targetStatus = 200;
let feishuCode = 0;

globalThis.fetch = async (url, opts = {{}}) => {{
  const s = String(url);
  calls.push({{ url: s, method: opts.method || "GET", body: opts.body || "" }});
  if (s.includes("health.example.invalid")) {{
    return new Response("ok", {{ status: targetStatus }});
  }}
  if (s.includes("hooks.example.invalid/alert")) {{
    return new Response(JSON.stringify({{ code: 0 }}), {{ status: 200 }});
  }}
  if (s.includes("tenant_access_token")) {{
    return new Response(
      JSON.stringify({{ code: 0, tenant_access_token: "tok" }}),
      {{ status: 200 }},
    );
  }}
  if (s.includes("/im/v1/messages")) {{
    return new Response(JSON.stringify({{ code: feishuCode }}), {{ status: 200 }});
  }}
  if (s.includes("api.resend.com/emails")) {{
    return new Response(JSON.stringify({{ id: "e1" }}), {{ status: 200 }});
  }}
  return new Response("not_mocked", {{ status: 500 }});
}};

const baseEnv = {{
  WATCHDOG_TARGETS: "https://health.example.invalid/",
  WATCHDOG_HEARTBEATS_JSON: JSON.stringify([
    {{
      environment: "production",
      name: "platform-alerting-probes",
      maxAgeSeconds: {int(max_age_sec)},
      minWriteIntervalSeconds: 300,
      statusChangeWritesPerDay: 24,
      severity: "P0",
    }},
  ]),
  HEARTBEAT_TOKEN: "hb-tok",
  WATCHDOG_STATUS_TOKEN: "st-tok",
  RESEND_API_KEY: "re_x",
  ALERT_EMAIL_TO: ["ops", "example.invalid"].join("@"),
  ALERT_EMAIL_FROM: ["wd", "example.invalid"].join("@"),
  WATCHDOG_STATE: {{
    async get(k) {{ return kv.get(k) ?? null; }},
    async put(k, v) {{ kv.set(k, v); }},
    async delete(k) {{ kv.delete(k); }},
  }},
}};
const env = {{
  ...baseEnv,
  ALERT_WEBHOOK_URL: "https://hooks.example.invalid/alert",
  FEISHU_APP_ID: "cli_x",
  FEISHU_APP_SECRET: "sec_x",
  FEISHU_CHAT_ID: "chat_prod",
}};

async function runCron(e = env) {{
  const waited = [];
  await worker.scheduled({{}}, e, {{ waitUntil: (p) => waited.push(p) }});
  await Promise.all(waited);
}}
const getStatus = async (tok = "st-tok") => {{
  const r = await worker.fetch(new Request("https://w.example/status", {{
    headers: {{ Authorization: `Bearer ${{tok}}` }},
  }}), env);
  return {{ status: r.status, body: await r.json() }};
}};

const unauthStatus = (await getStatus("bad")).status;
const emptyStatus = await getStatus();

// Scenario 1: healthy target + fresh hb -> zero webhook & zero IM alerts, tri_state OK, coalesced
const hbPost = (payload) => worker.fetch(new Request("https://w.example/heartbeat", {{
  method: "POST",
  headers: {{ Authorization: "Bearer hb-tok", "Content-Type": "application/json" }},
  body: JSON.stringify(payload),
}}), env);
const hbPayload = {{
  schema: 2, environment: "production", name: "platform-alerting-probes",
  ok: true, failing_public_routes: [],
  last_delivery_ok_at: Math.floor(Date.now() / 1000), detail: "ok",
}};
const hb1 = await (await hbPost(hbPayload)).json();
const hb2 = await (await hbPost(hbPayload)).json();
const coalesceOk = hb1.stored === true && hb2.stored === false && hb2.reason === "budget_coalesced";
await runCron();
const whWhileHealthy = calls.filter((c) => c.url.includes("hooks.example.invalid/alert")).length;
const imWhileHealthy = calls.filter((c) => c.url.includes("/im/v1/messages")).length;
const okStatus = await getStatus();

// Scenario 2: stale/missing hb -> tri_state UNKNOWN; with active_alerts -> FAULT wins
kv.delete("hb:production:platform-alerting-probes");
const missingHbStatus = await getStatus();
const savedSt = JSON.parse(kv.get("watchdog:state") || "{{}}");
kv.set("watchdog:state", JSON.stringify({{
  ...savedSt,
  active_alerts: {{ "x:down": {{ severity: "P0" }} }},
}}));
const faultOverUnknown = (await getStatus()).body?.tri_state === "FAULT";
kv.set("watchdog:state", JSON.stringify(savedSt));

// Scenario 3: fault with older coalesced hb ts_ms -> 1 webhook + 1 IM alert, NO outage backdating
const olderTs = Date.now() - 240000;
kv.set("hb:production:platform-alerting-probes", JSON.stringify({{
  schema: 2, environment: "production", name: "platform-alerting-probes",
  ok: true, failing_public_routes: [], last_delivery_ok_at: Math.floor(olderTs / 1000),
  detail: "ok", ts_ms: olderTs, write_day: new Date().toISOString().slice(0, 10), change_writes: 0,
}}));
targetStatus = 503;
const beforeFaultMs = Date.now();
await runCron();
const whAfterFault = calls.filter((c) => c.url.includes("hooks.example.invalid/alert")).length;
const imAfterFault = calls.filter((c) => c.url.includes("/im/v1/messages")).length;
const outagesRes = await (await worker.fetch(new Request("https://w.example/outages", {{
  headers: {{ Authorization: "Bearer st-tok" }},
}}), env)).json();
const firstStart = outagesRes.outages?.[0]?.start ?? 0;
const backdated = firstStart > 0 && firstStart < beforeFaultMs - 5000;

// Scenario 4: primary Feishu failure triggers Resend fallback
feishuCode = 19001;
kv.delete("watchdog:state");
kv.delete("failing_urls");
await runCron();
const resendCalls = calls.filter((c) => c.url.includes("api.resend.com/emails")).length;

console.log(JSON.stringify({{
  unauthStatus,
  emptyTriState: emptyStatus.body?.tri_state ?? null,
  okTriState: okStatus.body?.tri_state ?? null,
  missingHbTriState: missingHbStatus.body?.tri_state ?? null,
  faultOverUnknown,
  coalesceOk,
  whWhileHealthy,
  imWhileHealthy,
  whAfterFault,
  imAfterFault,
  backdated,
  resendCalls,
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


def _parse_cron_interval_sec(cron_expr: str) -> int:
    expr = cron_expr.strip()
    m = _CRON_STEP_MIN_RE.match(expr)
    if m:
        return max(1, int(m.group(1))) * 60
    if _CRON_HOURLY_RE.match(expr):
        return 3600
    if _CRON_DAILY_RE.match(expr):
        return 86400
    return 0


def _parse_watchdog_tf(tf_path: Path, errs: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "cron_sec": 0,
        "uses_d1": False,
        "targets_home_health": False,
        "prod_hb_max_age_sec": 0,
        "prod_hb_min_write_sec": 0,
        "prod_hb_changes": 0,
        "sched_hb_min_write_sec": 0,
        "sched_hb_changes": 0,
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
        unq_blk = {hcl_unquote(str(k)): v for k, v in blk.items()}
        if "cloudflare_d1_database" in unq_blk:
            out["uses_d1"] = True
        for _name, body in (unq_blk.get("cloudflare_workers_cron_trigger") or {}).items():
            if not isinstance(body, dict):
                continue
            for sched in body.get("schedules") or ():
                if isinstance(sched, dict) and isinstance(sched.get("cron"), str):
                    sec = _parse_cron_interval_sec(hcl_unquote(sched["cron"]))
                    if sec > 0:
                        out["cron_sec"] = max(out["cron_sec"], sec)
        for _name, body in (unq_blk.get("cloudflare_workers_script") or {}).items():
            if not isinstance(body, dict):
                continue
            for bind in body.get("bindings") or ():
                if not isinstance(bind, dict):
                    continue
                if hcl_unquote(str(bind.get("name") or "")) == "WATCHDOG_TARGETS":
                    if "home_health" in str(bind.get("text") or ""):
                        out["targets_home_health"] = True

    for loc_blk in ast.get("locals") or ():
        if not isinstance(loc_blk, dict):
            continue
        hb_raw = loc_blk.get("watchdog_heartbeats_json")
        if not isinstance(hb_raw, str):
            continue
        m_list = re.search(r"jsonencode\s*\(\s*(\[[\s\S]*?\])\s*\)", hb_raw)
        if not m_list:
            continue
        for obj_m in re.finditer(r"\{([^{}]+)\}", m_list.group(1)):
            obj_txt = obj_m.group(1)
            name_m = re.search(r'\bname\s*=\s*"([^"]+)"', obj_txt)
            if not name_m:
                continue
            hb_name = name_m.group(1)
            vals = {
                k: int(v)
                for k, v in re.findall(
                    r"\b(maxAgeSeconds|minWriteIntervalSeconds|statusChangeWritesPerDay)\s*=\s*(\d+)",
                    obj_txt,
                )
            }
            if hb_name == "platform-alerting-probes":
                out["prod_hb_max_age_sec"] = vals.get("maxAgeSeconds", 0)
                out["prod_hb_min_write_sec"] = vals.get("minWriteIntervalSeconds", 0)
                out["prod_hb_changes"] = vals.get("statusChangeWritesPerDay", 0)
            elif hb_name == "ops-checks-scheduler":
                out["sched_hb_min_write_sec"] = vals.get("minWriteIntervalSeconds", 0)
                out["sched_hb_changes"] = vals.get("statusChangeWritesPerDay", 0)
    return out


def _check_monitor_write_creds(root: Path) -> bool:
    """Return True if watchdog workflow or alert-bridge holds production write secrets."""
    wd_yml = root / ".github" / "workflows" / "watchdog.yml"
    otlp_compose = root / "services" / "otlp" / "compose.yaml"
    errs: list[str] = []
    if wd_yml.is_file():
        data = strict_yaml_load(wd_yml.read_text(encoding="utf-8"), "watchdog.yml", errs)
        txt = json.dumps(data) if isinstance(data, dict) else wd_yml.read_text(encoding="utf-8")
        if any(tok in txt for tok in _FORBIDDEN_WRITE_SECRET_TOKENS):
            return True
    if otlp_compose.is_file():
        cdata = strict_yaml_load(
            otlp_compose.read_text(encoding="utf-8"), "otlp/compose.yaml", errs
        )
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
    """Compute DAG root/terminal/module gaps and VPS isolation flag."""
    probe_names = set(py.get("probe_names") or ())
    expected_hosts = set(py.get("expected_hosts") or ())
    optional_hosts = set(py.get("optional_hosts") or ())
    expected_prod_apps = set(py.get("expected_prod_apps") or ())
    fault_checks = py.get("fault_checks") or {}

    # 1. DAG roots (L1 rescue doors, home_health edge, gateway00 DNS root)
    missing_roots = 0
    if not tf["targets_home_health"]:
        missing_roots += 1
    if "gateway-dns" not in probe_names:
        missing_roots += 1
    if not (fault_checks.get("cf_rescue") and fault_checks.get("ts_rescue")):
        missing_roots += 1

    # 2. DAG terminals (active production.json non-external apps, shared services, public_routes)
    machines = facts.get("machines") or {}
    external_hosts = {
        name for name, spec in machines.items() if isinstance(spec, dict) and spec.get("external")
    }
    apps_cfg = facts.get("apps") or {}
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
        spec = apps_cfg.get(app_name) or {}
        host = (spec.get("at") or {}).get("production")
        if host in external_hosts:
            continue
        expected_cname = f"{app_name}-app-production"
        if expected_cname not in expected_prod_apps and app_name not in probe_names:
            missing_terminals += 1
    for shared_probe in ("openbao", "clickhouse-otlp", "signoz", "openpanel", "rustfs", "portal"):
        if shared_probe not in probe_names:
            missing_terminals += 1
    for route_key in facts.get("public_routes") or ():
        rkey = str(route_key)
        if rkey not in probe_names and not (rkey == "home_health" and tf["targets_home_health"]):
            missing_terminals += 1

    # 3. VPS isolation (external: true machines/apps must not page as home prod faults)
    external_app_cnames = {
        f"{an}-app-production"
        for an, spec in apps_cfg.items()
        if isinstance(spec, dict) and (spec.get("at") or {}).get("production") in external_hosts
    }
    vps_triggers_home = bool(
        (external_hosts & (expected_hosts | optional_hosts))
        or (external_app_cnames & expected_prod_apps)
    )

    # 4. Module coverage across MOD-01..MOD-08
    live_probe_py = root / "scripts" / "probe_live_facts.py"
    mod_signals = {
        "MOD-01": live_probe_py.is_file(),
        "MOD-02": bool(fault_checks.get("cf_rescue") and fault_checks.get("ts_rescue")),
        "MOD-03": "gateway-dns" in probe_names,
        "MOD-04": "openbao" in probe_names and "dokploy00" in expected_hosts,
        "MOD-05": (
            "clickhouse-otlp" in probe_names
            and "rustfs" in probe_names
            and "data00" in expected_hosts
        ),
        "MOD-06": (
            "prod00" in expected_hosts
            and "ubuntu100" in expected_hosts
            and bool(expected_prod_apps)
        ),
        "MOD-07": "ubuntu102" in (expected_hosts | optional_hosts)
        and bool(fault_checks.get("breaker") and fault_checks.get("retry_err")),
        "MOD-08": bool(
            fault_checks.get("daily_bkp")
            and fault_checks.get("weekly_bkp")
            and py.get("runner_emits_hb")
            and tf["cron_sec"] > 0
        ),
    }
    unmonitored_modules = len(_EXPECTED_MODULES - {m for m, ok in mod_signals.items() if ok})
    return missing_roots, missing_terminals, unmonitored_modules, vps_triggers_home


def _derive_latency_and_quotas(
    tf: dict[str, Any],
    py: dict[str, Any],
) -> tuple[int, int, int, int]:
    """Derive debounce count, worst-case P0 detection latency, and daily platform usage."""
    cron_sec = int(tf["cron_sec"])
    prod_hb_max_age_sec = int(tf["prod_hb_max_age_sec"])
    loop_sec = int(py.get("loop_sec") or 60)
    debounce_k = int(py.get("debounce_k") or 0)
    host_stale_sec = int(py.get("host_stale_sec") or 300)
    p0_detect_sec = max(
        (cron_sec + prod_hb_max_age_sec) if (cron_sec > 0 and prod_hb_max_age_sec > 0) else 0,
        loop_sec * debounce_k + host_stale_sec,
    )
    if (
        int(py.get("wr_max_worker_age_sec") or 0) > cron_sec + prod_hb_max_age_sec
        or int(py.get("wr_max_prod_hb_age_sec") or 0) > prod_hb_max_age_sec
    ):
        p0_detect_sec = max(
            p0_detect_sec,
            int(py.get("wr_max_worker_age_sec") or 0),
            int(py.get("wr_max_prod_hb_age_sec") or 0),
        )

    prod_hb_interval = max(1, int(tf["prod_hb_min_write_sec"] or 300))
    sched_hb_interval = max(1, int(tf["sched_hb_min_write_sec"] or 43200))
    daily_writes = (
        (86400 // max(1, cron_sec))
        + (86400 // prod_hb_interval)
        + (86400 // sched_hb_interval)
        + int(tf["prod_hb_changes"] or 24)
        + int(tf["sched_hb_changes"] or 2)
        + 48
    )
    daily_invocations = (86400 // max(1, cron_sec)) + (86400 // max(1, loop_sec)) + 24
    return debounce_k, p0_detect_sec, daily_writes, daily_invocations


def _missing_or_stale_evaluates_green(py: dict[str, Any], js: dict[str, Any]) -> bool:
    checks = (
        bool(py.get("healthy_clean")),
        bool(py.get("missing_or_stale_ok")),
        js.get("emptyTriState") == "UNKNOWN",
        js.get("missingHbTriState") == "UNKNOWN",
        js.get("okTriState") == "OK",
        bool(js.get("faultOverUnknown")),
    )
    return not all(checks)


def _single_status_ok(js: dict[str, Any]) -> bool:
    checks = (
        js.get("unauthStatus") == 401,
        js.get("emptyTriState") == "UNKNOWN",
        js.get("okTriState") == "OK",
        bool(js.get("faultOverUnknown")),
    )
    return all(checks)


def _im_fault_only_ok(js: dict[str, Any]) -> bool:
    checks = (
        js.get("whWhileHealthy") == 0,
        js.get("imWhileHealthy") == 0,
        js.get("whAfterFault") == 1,
        js.get("imAfterFault") == 1,
    )
    return all(checks)


def _watchdog_workflow_scheduled(root: Path) -> bool:
    wd_yml_path = root / ".github" / "workflows" / "watchdog.yml"
    if not wd_yml_path.is_file():
        return False
    wd_errs: list[str] = []
    wd_raw = wd_yml_path.read_text(encoding="utf-8")
    wd_data = strict_yaml_load(wd_raw, "watchdog.yml", wd_errs)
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


def extract_monitoring_and_watchdog_facts(
    root: Path,
    facts: dict[str, Any],
    *,
    production_path: Path,
) -> dict[str, Any]:
    """Extract vendor-neutral R-022 monitoring IR from ASTs, configs, and isolated probes."""
    worker_js = root / "services" / "watchdog" / "worker.js"
    runner_py = root / "services" / "otlp" / "alert_runner.py"
    watchdog_tf = root / "stacks" / "10-base" / "watchdog.tf"
    report_py = root / "scripts" / "watchdog_report.py"
    alerts_yaml = root / "services" / "homer" / "alerts.yaml"
    targets = (worker_js, runner_py, watchdog_tf, report_py)
    if not any(p.is_file() for p in targets):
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
    debounce_k, p0_detect_sec, daily_writes, daily_invocations = _derive_latency_and_quotas(tf, py)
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
