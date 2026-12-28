"""SHA-256-cached black-box probes for alert_runner, watchdog_report, and worker.js."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "probe_python_monitoring_modules",
    "probe_watchdog_worker",
    "probe_watchdog_worker_d1",
]

_PY_PROBE_CACHE: dict[tuple[str, ...], dict[str, Any]] = {}
_JS_PROBE_CACHE: dict[tuple[str, ...], dict[str, Any]] = {}
_D1_PROBE_CACHE: dict[tuple[str, ...], dict[str, Any]] = {}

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
    {"INTERNAL_DOMAIN": "in.example.invalid", "OTLP_CLICKHOUSE_PASSWORD": "x",
     "PUBLIC_ROUTE_PROBES": job["public_route_probes"]}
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


def _file_digest(path: Path) -> str:
    if not path.is_file():
        return ""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def probe_python_monitoring_modules(
    alert_runner_py: Path,
    watchdog_report_py: Path,
    alerts_yaml: Path,
    public_route_probes: str = "",
) -> dict[str, Any]:
    """Run alert_runner.py and watchdog_report.py in an isolated Python -I subprocess."""
    key = (
        _file_digest(alert_runner_py),
        _file_digest(watchdog_report_py),
        _file_digest(alerts_yaml),
        public_route_probes,
    )
    if key in _PY_PROBE_CACHE:
        return _PY_PROBE_CACHE[key]
    try:
        job = {
            "alert_runner_src": alert_runner_py.read_text(encoding="utf-8"),
            "watchdog_report_src": watchdog_report_py.read_text(encoding="utf-8"),
            "alerts": yaml.safe_load(alerts_yaml.read_text(encoding="utf-8")),
            "public_route_probes": public_route_probes,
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
    key = (_file_digest(worker_js), max_age_sec)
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


def probe_watchdog_worker_d1(
    worker_js: Path, *, max_age_sec: int = 180, hb_interval_sec: int = 60
) -> dict[str, Any]:
    """Run D1 3-table Watchdog Worker against an in-memory node:sqlite D1 binding."""
    node_bin = shutil.which("node")
    if node_bin is None:
        return {"ok": False, "error": "node runtime missing for D1 worker behavioral probe"}
    key = (_file_digest(worker_js), str(max_age_sec), str(hb_interval_sec))
    if key in _D1_PROBE_CACHE:
        return _D1_PROBE_CACHE[key]
    url = json.dumps(worker_js.resolve().as_uri())
    harness = f"""
import {{ DatabaseSync }} from "node:sqlite";
import worker from {url};

const db = new DatabaseSync(":memory:");
const wrap = (sql, params = []) => ({{
  bind(...args) {{ return wrap(sql, args); }},
  async run() {{
    const st = db.prepare(sql);
    const info = st.run(...params);
    return {{ success: true, meta: {{ changes: Number(info.changes || 0) }} }};
  }},
  async first() {{ return db.prepare(sql).get(...params) ?? null; }},
  async all() {{ return {{ results: db.prepare(sql).all(...params) }}; }},
}});
const WATCHDOG_DB = {{
  prepare(sql) {{ return wrap(sql); }},
  async batch(stmts) {{ return Promise.all(stmts.map((s) => s.run())); }},
  async exec(sql) {{ db.exec(sql); }},
}};

let nowMs = 1760000400000;
Date.now = () => nowMs;
let targetStatus = 200;
let resendStatus = 200;
let resendCalls = 0;
let whCalls = 0;
let imCalls = 0;
globalThis.fetch = async (u) => {{
  const s = String(u);
  if (s.includes("health.example.invalid")) return new Response("ok", {{ status: targetStatus }});
  if (s.includes("hooks.example.invalid")) {{
    whCalls += 1;
    return new Response('{{"code":0}}', {{ status: 200 }});
  }}
  if (s.includes("api.resend.com/emails")) {{
    resendCalls += 1;
    return new Response(
      resendStatus === 200 ? '{{"id":"e1"}}' : '{{"error":"fail"}}',
      {{ status: resendStatus }},
    );
  }}
  if (s.includes("tenant_access_token"))
    return new Response('{{"code":0,"tenant_access_token":"t"}}', {{ status: 200 }});
  if (s.includes("/im/v1/messages")) {{
    imCalls += 1;
    return new Response('{{"code":0}}', {{ status: 200 }});
  }}
  return new Response("ok", {{ status: 200 }});
}};

const env = {{
  WATCHDOG_DB,
  WATCHDOG_TARGETS: "https://health.example.invalid/",
  WATCHDOG_HEARTBEATS_JSON: JSON.stringify([{{
    environment: "production", name: "platform-alerting-probes",
    intervalSeconds: {int(hb_interval_sec)}, missMultiplier: 3,
    maxAgeSeconds: {int(max_age_sec)}, severity: "P0",
  }}]),
  HEARTBEAT_TOKEN: "hb", WATCHDOG_STATUS_TOKEN: "st",
  ALERT_WEBHOOK_URL: "https://hooks.example.invalid/alert",
  FEISHU_APP_ID: "a", FEISHU_APP_SECRET: "s", FEISHU_CHAT_ID: "c",
  RESEND_API_KEY: "re",
  ALERT_EMAIL_TO: ["a", "example.invalid"].join("@"),
  ALERT_EMAIL_FROM: ["b", "example.invalid"].join("@"),
}};

const cron = async () => {{
  const w = [];
  await worker.scheduled({{}}, env, {{ waitUntil: (p) => w.push(p) }});
  await Promise.all(w);
}};
const postHb = (ok) => worker.fetch(new Request("https://w.example/heartbeat", {{
  method: "POST",
  headers: {{ Authorization: "Bearer hb", "Content-Type": "application/json" }},
  body: JSON.stringify({{
    schema: 2, environment: "production", name: "platform-alerting-probes",
    ok, failing_public_routes: [], last_delivery_ok_at: Math.floor(nowMs / 1000),
  }}),
}}), env);
const getStatus = async (tok = "st") => {{
  const r = await worker.fetch(new Request("https://w.example/status", {{
    headers: {{ Authorization: `Bearer ${{tok}}` }},
  }}), env);
  return {{ status: r.status, body: await r.json() }};
}};

await cron();
const unauthStatus = (await getStatus("wrong")).status;
const emptyTriState = (await getStatus()).body?.tri_state ?? null;
const tbls = db.prepare(
  "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
).all().map((r) => r.name);
const hasPk = (t) => db.prepare(`PRAGMA table_info(${{t}})`).all().some((c) => c.pk > 0);
const d1ThreeTablesOk = (
  JSON.stringify(tbls) === JSON.stringify(["heartbeats", "schedules", "sla_hourly"])
  && tbls.every(hasPk)
);
const darkRow = tbls.includes("sla_hourly")
  ? db.prepare("SELECT expected, received, healthy FROM sla_hourly LIMIT 1").get()
  : null;
const slaDarkExpected = darkRow ? Number(darkRow.expected) : 0;
const slaDarkReceived = darkRow ? Number(darkRow.received) : -1;
const slaDarkHealthy = darkRow ? Number(darkRow.healthy) : -1;

await postHb(false);
const afterBad = tbls.includes("sla_hourly")
  ? db.prepare("SELECT expected, received, healthy FROM sla_hourly LIMIT 1").get()
  : null;
const slaBadHealthy = afterBad ? Number(afterBad.healthy) : -1;

for (let i = 0; i < (darkRow ? darkRow.expected + 5 : 65); i++) await postHb(true);
const afterBurst = tbls.includes("sla_hourly")
  ? db.prepare("SELECT expected, received, healthy FROM sla_hourly LIMIT 1").get()
  : null;
const slaBurstExpected = afterBurst ? Number(afterBurst.expected) : 0;
const slaBurstReceived = afterBurst ? Number(afterBurst.received) : 0;
const slaBurstHealthy = afterBurst ? Number(afterBurst.healthy) : 0;
const hbRowCount = tbls.includes("heartbeats")
  ? db.prepare("SELECT COUNT(*) AS n FROM heartbeats").get().n
  : 0;
const coalesceOk = hbRowCount === 1;

// Healthy cron must emit zero alerts and report OK tri_state.
whCalls = 0;
imCalls = 0;
await cron();
const whWhileHealthy = whCalls;
const imWhileHealthy = imCalls;
const okTriState = (await getStatus()).body?.tri_state ?? null;

// Deleting heartbeat row must evaluate to UNKNOWN (never green).
if (tbls.includes("heartbeats")) db.prepare("DELETE FROM heartbeats").run();
const missingHbTriState = (await getStatus()).body?.tri_state ?? null;

// Faulty target must alert once and report FAULT over UNKNOWN without backdating.
const tFault = nowMs;
targetStatus = 503;
await cron();
const whAfterFault = whCalls;
const imAfterFault = imCalls;
const faultSt = (await getStatus()).body;
const faultOverUnknown = faultSt?.tri_state === "FAULT";
const outReq = new Request("https://w.example/outages", {{
  headers: {{ Authorization: "Bearer st" }},
}});
const outResp = await worker.fetch(outReq, env);
const outBody = outResp.ok ? await outResp.json() : {{ outages: [] }};
const fs0 = outBody?.outages?.[0]?.start ?? 0;
const backdated = fs0 > 0 && fs0 < tFault - 1000;
targetStatus = 200;
await postHb(true);
await cron();

let slaRowBytes = 0;
if (tbls.includes("sla_hourly")) {{
  const sampleRow = db.prepare("SELECT * FROM sla_hourly LIMIT 1").get();
  if (sampleRow) {{
    const cols = Object.keys(sampleRow);
    const sz = () => (
      Number(db.prepare("PRAGMA page_count").get().page_count)
      * Number(db.prepare("PRAGMA page_size").get().page_size)
    );
    const b0 = sz();
    const ph = cols.map(() => "?").join(", ");
    const ins = db.prepare(
      `INSERT OR REPLACE INTO sla_hourly (${{cols.join(", ")}}) VALUES (${{ph}})`
    );
    db.exec("BEGIN");
    for (let i = 0; i < 1000; i++) {{
      ins.run(...cols.map((c) => (c === "hour_bucket" ? -1 - i : sampleRow[c])));
    }}
    db.exec("COMMIT");
    slaRowBytes = Math.ceil((sz() - b0) / 1000);
    db.prepare("DELETE FROM sla_hourly WHERE hour_bucket < 0").run();
  }}
}}
const countSla = () => (
  tbls.includes("sla_hourly") ? db.prepare("SELECT COUNT(*) AS n FROM sla_hourly").get().n : 0
);
const c0 = countSla();
nowMs += 3599000;
await cron();
const cSame = countSla();
nowMs += 1000;
await cron();
const cNext = countSla();
const slaBucketSec = (cSame === c0 && cNext > c0) ? 3600 : 0;

const schedRows = tbls.includes("schedules")
  ? db.prepare("SELECT name, period_sec, last_sent_sec FROM schedules").all()
  : [];
const schedNames = new Set(schedRows.map((r) => r.name));
const reqScheds = ["daily_report", "weekly_report", "monthly_report", "weekly_email_heartbeat"];
const schedulesTableOk = reqScheds.every((n) => schedNames.has(n));
const emailRow = schedRows.find((r) => r.name === "weekly_email_heartbeat");
const emailHbPeriodSec = emailRow ? Number(emailRow.period_sec) : 0;

// Test Resend failure surfaces FAULT on /status.
resendCalls = 0;
resendStatus = 500;
if (emailRow) {{
  db.prepare("UPDATE schedules SET last_sent_sec = ? WHERE name = 'weekly_email_heartbeat'")
    .run(Math.floor(nowMs / 1000) - emailHbPeriodSec - 1);
}}
await cron();
const stAfterEmailFail = (await getStatus()).body;
const emailHbFaultSurfaced = (resendCalls >= 1 && stAfterEmailFail?.tri_state === "FAULT");

// Measure daily Resend cap enforcement under repeated forced due cycles in one UTC day.
resendCalls = 0;
resendStatus = 200;
for (let i = 0; i < 105; i++) {{
  if (emailRow) {{
    db.prepare("UPDATE schedules SET last_sent_sec = ? WHERE name = 'weekly_email_heartbeat'")
      .run(Math.floor(nowMs / 1000) - emailHbPeriodSec - 1);
  }}
  await cron();
}}
const emailDailyCapObserved = resendCalls;

console.log(JSON.stringify({{
  d1ThreeTablesOk,
  slaBucketSec,
  slaDarkExpected,
  slaDarkReceived,
  slaDarkHealthy,
  slaBadHealthy,
  slaBurstExpected,
  slaBurstReceived,
  slaBurstHealthy,
  slaRowBytes,
  schedulesTableOk,
  emailHbPeriodSec,
  emailHbFaultSurfaced,
  emailDailyCapObserved,
  unauthStatus,
  emptyTriState,
  okTriState,
  missingHbTriState,
  faultOverUnknown,
  coalesceOk,
  whWhileHealthy,
  imWhileHealthy,
  whAfterFault,
  imAfterFault,
  backdated,
  resendCalls: emailHbFaultSurfaced ? 1 : resendCalls,
}}));
"""
    try:
        done = subprocess.run(
            [node_bin, "--input-type=module", "-e", harness],
            capture_output=True,
            text=True,
            check=True,
            timeout=25,
        )
        out = json.loads(done.stdout.strip().splitlines()[-1])
        if not isinstance(out, dict):
            raise ValueError("D1 worker probe did not return dict")
    except Exception as exc:
        return {"ok": False, "error": f"D1 worker behavioral probe failed: {exc!r}"}
    out["ok"] = True
    _D1_PROBE_CACHE[key] = out
    return out
