"""SHA-256-cached black-box probes for alert_runner, watchdog_report, and worker.js."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from lib.ssot import load_yaml_text

__all__ = [
    "probe_python_monitoring_modules",
    "probe_watchdog_worker_d1",
]

_THIS_FILE_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
_CACHE_SCHEMA_VERSION = 1
_PY_PROBE_CACHE: dict[tuple[str, ...], dict[str, Any]] = {}
_D1_PROBE_CACHE: dict[tuple[str, ...], dict[str, Any]] = {}


def _bin_identity(exe: str) -> tuple[str, int, int]:
    real = os.path.realpath(exe)
    try:
        st = os.stat(real)
        return (real, st.st_mtime_ns, st.st_size)
    except OSError:
        return (real, 0, 0)


def _disk_cache_path(namespace: str, key_obj: Any) -> Path | None:
    raw_dir = os.environ.get("INFRA3_PROBE_CACHE_DIR", "").strip()
    if not raw_dir:
        return None
    payload = json.dumps(
        {"v": _CACHE_SCHEMA_VERSION, "ns": namespace, "key": key_obj},
        sort_keys=True,
    ).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    return Path(raw_dir) / f"{namespace}_{digest}.json"


def _disk_cache_get(namespace: str, key_obj: Any) -> dict[str, Any] | None:
    path = _disk_cache_path(namespace, key_obj)
    if path is None or not path.is_file():
        return None
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        val = doc.get("value") if isinstance(doc, dict) else None
        if (
            isinstance(doc, dict)
            and doc.get("v") == _CACHE_SCHEMA_VERSION
            and doc.get("ns") == namespace
            and isinstance(val, dict)
            and val.get("ok") is True
        ):
            return val
    except (OSError, json.JSONDecodeError, ValueError, KeyError, TypeError):
        return None
    return None


def _disk_cache_put(namespace: str, key_obj: Any, value: dict[str, Any]) -> None:
    if value.get("ok") is not True:
        return
    path = _disk_cache_path(namespace, key_obj)
    if path is None:
        return
    tmp_name = ""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            "w", dir=path.parent, suffix=".tmp", delete=False, encoding="utf-8"
        ) as fh:
            tmp_name = fh.name
            json.dump({"v": _CACHE_SCHEMA_VERSION, "ns": namespace, "value": value}, fh)
            fh.flush()
        os.replace(tmp_name, path)
    except OSError:
        if tmp_name:
            # Best-effort cleanup of an uncommitted cache temp file.
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)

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
    d = {"generated_at_unix": now - 10, "disk_pct": 25, "oom_count": 0,
         "unhealthy_containers": [], "running_containers": list(apps) if h == "prod00" else [],
         "daily_backup_age_hours": None if h in ("ubuntu100", "gateway00") else 4,
         "weekly_backup_age_hours": 24 if h == "ubuntu100" else None,
         "cf_rescue_ok": True, "ts_rescue_ok": True}
    d.update(kw)
    return d

eh_base = {h: snap(h) for h in eh}
base = {**eh_base, **{h: snap(h) for h in oh}}
chk = lambda s, e=eh, o=oh: ev(
    s, th, now_ts=now, expected_hosts=e, optional_hosts=o, expected_prod_app_containers=apps
)
miss_cases = [
    {**base, "prod00": snap("prod00", generated_at_unix=now - 901)},
    {**base, "prod00": {"generated_at_unix": now}},
    {**base, "prod00": snap("prod00", daily_backup_age_hours=None, weekly_backup_age_hours=None)},
    *[{**base, "prod00": {k: v for k, v in snap("prod00").items() if k != f}} for f in (
        "disk_pct", "oom_count", "unhealthy_containers", "running_containers")],
    *[{**base, "prod00": snap("prod00", **{f: "bad"})} for f in (
        "cf_rescue_ok", "ts_rescue_ok")],
]
missing_ok = (
    all(bool(chk(c)) for c in miss_cases)
    and any(
        f.get("id") == "host:ubuntu102:stale"
        and f.get("status") == "UNKNOWN"
        and f.get("page") is False
        for f in chk(eh_base)
    )
    and any(
        f.get("id") == "host:ubuntu102:stale"
        and f.get("status") == "UNKNOWN"
        and f.get("page") is False
        for f in chk({**eh_base, "ubuntu102": snap("ubuntu102", generated_at_unix=now - 901)})
    )
    and bool(chk({"pve_host": snap("pve_host", cf_rescue_ok=None, ts_rescue_ok=None)},
                 ("pve_host",), ()))
    and bool(chk({"ubuntu102": {k: v for k, v in snap("ubuntu102").items() if k != "disk_pct"}},
                 (), ("ubuntu102",)))
    and any(
        f.get("id") == "host:ubuntu102:incomplete"
        for f in chk(
            {"ubuntu102": {k: v for k, v in snap("ubuntu102").items() if k != "oom_count"}},
            (),
            ("ubuntu102",),
        )
    )
)
hf = lambda h, fid, **kw: any(f.get("id") == fid for f in chk({**base, h: snap(h, **kw)}))
fault_checks = {
    "daily_bkp": hf("prod00", "host:prod00:backup",
                    daily_backup_age_hours=int(alerts["DAILY_BACKUP_STALE_ALERT_HOURS"]) + 1),
    "weekly_bkp": hf("ubuntu100", "host:ubuntu100:backup",
                     weekly_backup_age_hours=int(alerts["WEEKLY_BACKUP_STALE_ALERT_HOURS"]) + 1),
    "u102_disk": hf("ubuntu102", "host:ubuntu102:disk",
                    disk_pct=int(alerts["STORAGE_WARN_PCT"])),
    "u102_unit": hf("ubuntu102", "host:ubuntu102:containers",
                    unhealthy_containers=["systemd:infra3-bot-otlp-heartbeat.service"]),
    "oom": (
        hf("prod00", "host:prod00:oom", oom_count=1)
        and hf("ubuntu102", "host:ubuntu102:oom", oom_count=1)
        and not hf("prod00", "host:prod00:oom", oom_count=0)
    ),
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
    and ar["evaluate_host_faults"]({}, th, now_ts=now, expected_hosts=eh, clickhouse_ok=False) == []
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
missing_ok = missing_ok and bool(wr["assess_watchdog_health"]({
    "ok": True, "age_sec": 10, "tri_state": "UNKNOWN",
    "heartbeats": {
        "production:platform-alerting-probes": {"ok": None, "tri_state": "UNKNOWN", "age_sec": 10}
    },
    "active_alerts": {},
}))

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
    alert_runner_py: Path, watchdog_report_py: Path, alerts_yaml: Path
) -> dict[str, Any]:
    """Run alert_runner.py and watchdog_report.py in an isolated Python -I subprocess."""
    key = (
        _file_digest(alert_runner_py),
        _file_digest(watchdog_report_py),
        _file_digest(alerts_yaml),
    )
    if key in _PY_PROBE_CACHE:
        return _PY_PROBE_CACHE[key]
    disk_key = (_THIS_FILE_SHA256, *key, _bin_identity(sys.executable))
    cached = _disk_cache_get("monitoring_py", disk_key)
    if cached is not None:
        _PY_PROBE_CACHE[key] = cached
        return cached
    try:
        job = {
            "alert_runner_src": alert_runner_py.read_text(encoding="utf-8"),
            "watchdog_report_src": watchdog_report_py.read_text(encoding="utf-8"),
            "alerts": load_yaml_text(alerts_yaml.read_text(encoding="utf-8")),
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
    _disk_cache_put("monitoring_py", disk_key, out)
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
    disk_key = (_THIS_FILE_SHA256, *key, _bin_identity(node_bin))
    cached = _disk_cache_get("watchdog_d1", disk_key)
    if cached is not None:
        _D1_PROBE_CACHE[key] = cached
        return cached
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
let feishuCode = 0;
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
    return new Response(JSON.stringify({{ code: feishuCode }}), {{ status: 200 }});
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

// Faulty target must alert once and report FAULT without backdating to an older heartbeat.
if (tbls.includes("heartbeats")) {{
  const oldSec = Math.floor(nowMs / 1000) - {int(max_age_sec)} - 60;
  db.prepare(
    "INSERT INTO heartbeats (" +
      "source, environment, name, schema_ver, interval_sec, miss_limit, max_age_sec, " +
      "last_seen_sec, last_ok, last_delivery_ok_at, detail, routes_json" +
    ") VALUES ('production:platform-alerting-probes', 'production', 'platform-alerting-probes', " +
    "2, {int(hb_interval_sec)}, 3, {int(max_age_sec)}, ?, 1, ?, 'ok', '[]')"
  ).run(oldSec, oldSec);
}}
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
const schedEnv = {{
  ...env,
  WATCHDOG_HEARTBEATS_JSON: JSON.stringify([
    ...JSON.parse(env.WATCHDOG_HEARTBEATS_JSON),
    {{ environment: "production", name: "ops-checks-scheduler", maxAgeSeconds: 93600,
       severity: "P0" }},
  ]),
}};
await worker.fetch(new Request("https://w.example/heartbeat", {{
  method: "POST",
  headers: {{ Authorization: "Bearer hb", "Content-Type": "application/json" }},
  body: JSON.stringify({{
    schema: 2, environment: "production", name: "ops-checks-scheduler",
    ok: true, report_mode: "daily", detail: "daily_report_sent",
  }}),
}}), schedEnv);
const stWithRollups = (await getStatus()).body;
const dailySchedOk = Number(stWithRollups?.schedules?.daily_report?.last_sent_sec || 0) > 0;
const rollupExp = Number(
  stWithRollups?.sla_rollups?.["production:platform-alerting-probes"]?.hours_7d?.expected || 0
);
const schedulesTableOk =
  reqScheds.every((n) => schedNames.has(n)) && dailySchedOk && rollupExp >= 60;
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

// Measure daily Resend cap enforcement on a fresh UTC day under 105 forced due cycles.
nowMs += 86400 * 1000;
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

// Verify Feishu rejection independently triggers Resend fallback (not aliased to email heartbeat).
nowMs += 86400 * 1000;
feishuCode = 19001;
resendCalls = 0;
resendStatus = 200;
targetStatus = 503;
if (tbls.includes("heartbeats")) db.prepare("DELETE FROM heartbeats").run();
if (tbls.includes("schedules")) {{
  db.prepare("UPDATE schedules SET meta_json = '{{}}' WHERE name = 'watchdog_cron'").run();
  db.prepare("UPDATE schedules SET last_sent_sec = ? WHERE name = 'weekly_email_heartbeat'")
    .run(Math.floor(nowMs / 1000));
}}
await cron();
const resendFallbackCalls = resendCalls;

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
  resendCalls: resendFallbackCalls,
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
    _disk_cache_put("watchdog_d1", disk_key, out)
    return out
