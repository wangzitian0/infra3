"""Behavioral tests for Wave 4 backups, runtime guards, L4 guardian, alerts, and SLA ledger."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def test_runtime_guards_storage_prune_status(tmp_path: Path) -> None:
    guard = SCRIPTS / "runtime_guards.sh"
    no_containers = tmp_path / "docker-state.json"
    no_containers.write_text(json.dumps({"containers": {}}), encoding="utf-8")
    docker_log = tmp_path / "docker.log"
    bin_dir = _make_stub_docker(tmp_path, no_containers, docker_log)
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}

    ok_res = subprocess.run(
        ["bash", str(guard), "--check-storage", "--mock-pct", "74"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "STATUS=OK pct=74" in ok_res.stdout
    assert not docker_log.exists()

    prune_res = subprocess.run(
        ["bash", str(guard), "--check-storage", "--mock-pct", "86"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "STATUS=PRUNE pct=86" in prune_res.stdout
    assert "image prune -a -f --filter until=72h" in docker_log.read_text(encoding="utf-8")


def _make_stub_docker(tmp_path: Path, state_file: Path, log_file: Path) -> Path:
    """Create a stub docker binary mimicking upstream Go text/template inspect formatting."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    stub = bin_dir / "docker"
    stub.write_text(
        f"""#!/usr/bin/env python3
import json, re, sys
from pathlib import Path

state_path = Path({str(state_file)!r})
log_path = Path({str(log_file)!r})
args = sys.argv[1:]
with log_path.open("a", encoding="utf-8") as lf:
    lf.write(" ".join(args) + "\\n")

state = json.loads(state_path.read_text(encoding="utf-8"))
containers = state["containers"]
cmd = args[0] if args else ""

if cmd == "info":
    sys.exit(0)
if cmd == "image":
    sys.exit(0)
if cmd == "ps":
    all_flag = "-a" in args
    fmt = args[args.index("--format") + 1] if "--format" in args else ""
    for cid, c in containers.items():
        if not all_flag and c["status"] != "running":
            continue
        if fmt == "{{{{.ID}}}}":
            print(cid)
        elif fmt == "{{{{.Names}}}}":
            print(c["name"])
    sys.exit(0)
if cmd in ("stop", "start"):
    target = args[1]
    for c in containers.values():
        if c["name"] == target:
            c["status"] = "exited" if cmd == "stop" else "running"
    state_path.write_text(json.dumps(state), encoding="utf-8")
    sys.exit(0)
if cmd == "inspect":
    fmt = args[args.index("--format") + 1]
    ids = [a for a in args[1:] if a != "--format" and a != fmt]
    # Upstream docker inspect uses Go text/template directly:
    # raw \\t outside {{{{...}}}} stays literal "\\t", while {{{{"\\t"}}}} emits ASCII 0x09.
    for cid in ids:
        c = containers[cid]
        rendered = fmt
        rendered = rendered.replace('{{{{"\\\\t"}}}}', "\\t")
        rendered = rendered.replace("{{{{.Name}}}}", "/" + c["name"])
        rendered = rendered.replace("{{{{.State.Status}}}}", c["status"])
        rendered = rendered.replace("{{{{.HostConfig.RestartPolicy.Name}}}}", c["policy"])
        rendered = rendered.replace("{{{{.State.OOMKilled}}}}", "true" if c["oom"] else "false")
        print(rendered)
    sys.exit(0)
sys.exit(0)
""",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    journal_stub = bin_dir / "journalctl"
    if not journal_stub.exists():
        journal_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        journal_stub.chmod(0o755)
    return bin_dir


def test_runtime_guards_snapshot_export_and_no_container_lifecycle_interference(
    tmp_path: Path,
) -> None:
    guard = SCRIPTS / "runtime_guards.sh"
    state_file = tmp_path / "docker_state.json"
    log_file = tmp_path / "docker.log"
    snap_file = tmp_path / "snapshot.json"
    bkp_status = tmp_path / "backup-status.json"
    bkp_payload = {"last_success_unix": int(time.time()) - 7200, "archive": "/srv/backups/m.json"}
    bkp_status.write_text(json.dumps(bkp_payload), encoding="utf-8")
    state_file.write_text(
        json.dumps(
            {
                "containers": {
                    "c1": {
                        "name": "infra3-production-rustfs",
                        "status": "exited",
                        "policy": "unless-stopped",
                        "oom": False,
                    },
                    "c2": {
                        "name": "infra3-production-canary-worker",
                        "status": "exited",
                        "policy": "always",
                        "oom": True,
                    },
                    "c3": {
                        "name": "truealpha-crawler",
                        "status": "running",
                        "policy": "unless-stopped",
                        "oom": False,
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    bin_dir = _make_stub_docker(tmp_path, state_file, log_file)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}

    r_prune = subprocess.run(
        [
            "bash",
            str(guard),
            "--check-storage",
            "--mock-pct",
            "90",
            "--snapshot-out",
            str(snap_file),
            "--backup-status-file",
            str(bkp_status),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "STATUS=PRUNE pct=90" in r_prune.stdout
    assert "SNAPSHOT_OK" in r_prune.stdout
    docker_calls = log_file.read_text(encoding="utf-8")
    assert "start " not in docker_calls
    assert "stop " not in docker_calls
    snap = json.loads(snap_file.read_text(encoding="utf-8"))
    assert snap["disk_pct"] == 90
    assert snap["oom_count"] == 1
    assert snap["daily_backup_age_hours"] == 2
    # Retired fields must stay absent; unmeasured fields must remain null.
    for retired in ("arp_conflicts", "open_breakers", "retry_errors"):
        assert retired not in snap
    for unmeasured in ("weekly_backup_age_hours", "cf_rescue_ok", "ts_rescue_ok"):
        assert snap[unmeasured] is None

    # Central alert_runner consumes the exported snapshot directly and flags DISK_WARN.
    sys.path.insert(0, str(ROOT / "services" / "otlp"))
    import alert_runner

    faults = alert_runner.evaluate_host_faults(
        {"data00": snap},
        alert_runner.DEFAULT_THRESHOLDS,
        now_ts=int(snap["generated_at_unix"]),
        expected_hosts=("data00",),
    )
    assert any(f["id"] == "host:data00:disk" for f in faults)


def test_central_alert_runner_missing_metrics_unknown_and_fault_codes() -> None:
    alerts_cfg = yaml.safe_load((ROOT / "services/homer/alerts.yaml").read_text(encoding="utf-8"))
    sys.path.insert(0, str(ROOT / "services" / "otlp"))
    import alert_runner

    now = int(time.time())
    prod_base = {
        "generated_at_unix": now,
        "disk_pct": 40,
        "oom_count": 0,
        "daily_backup_age_hours": 10,
        "unhealthy_containers": [],
        "running_containers": ["canary-app"],
        "cf_rescue_ok": True,
        "ts_rescue_ok": True,
    }
    u100_base = {
        "generated_at_unix": now,
        "disk_pct": 40,
        "oom_count": 0,
        "weekly_backup_age_hours": 24,
        "unhealthy_containers": [],
    }
    # Stale snapshot emits stale fault.
    stale_faults = alert_runner.evaluate_host_faults(
        {"prod00": {**prod_base, "generated_at_unix": now - 999}},
        alerts_cfg,
        now_ts=now,
        expected_hosts=("prod00",),
    )
    assert any(
        f["id"] == "host:prod00:stale" and f.get("status") == "UNKNOWN" for f in stale_faults
    )

    expected_apps = ("canary-app",)
    # Omitting ANY required metric must evaluate to UNKNOWN (never silent GREEN, #117).
    for key in (
        "disk_pct",
        "oom_count",
        "daily_backup_age_hours",
        "unhealthy_containers",
        "running_containers",
    ):
        partial = dict(prod_base)
        partial.pop(key)
        f_list = alert_runner.evaluate_host_faults(
            {"prod00": partial},
            alerts_cfg,
            now_ts=now,
            expected_hosts=("prod00",),
            expected_prod_app_containers=expected_apps,
        )
        assert any(
            f["id"] == "host:prod00:incomplete" and f.get("status") == "UNKNOWN" for f in f_list
        ), key
    u100_partial = dict(u100_base)
    u100_partial.pop("weekly_backup_age_hours")
    u100_faults = alert_runner.evaluate_host_faults(
        {"ubuntu100": u100_partial}, alerts_cfg, now_ts=now, expected_hosts=("ubuntu100",)
    )
    assert any(
        f["id"] == "host:ubuntu100:incomplete" and f.get("status") == "UNKNOWN"
        for f in u100_faults
    )

    # Healthy complete snapshots emit zero faults.
    assert (
        alert_runner.evaluate_host_faults(
            {"prod00": prod_base, "ubuntu100": u100_base},
            alerts_cfg,
            now_ts=now,
            expected_hosts=("prod00", "ubuntu100"),
        )
        == []
    )
    # Malformed non-int/non-list/non-bool fields stay cleanly UNKNOWN without false green.
    for mal_over in (
        {"disk_pct": "bad", "unhealthy_containers": "abc"},
        {"cf_rescue_ok": "bad"},
        {"ts_rescue_ok": "bad"},
    ):
        mal_faults = alert_runner.evaluate_host_faults(
            {"prod00": {**prod_base, **mal_over}},
            alerts_cfg,
            now_ts=now,
            expected_hosts=("prod00",),
        )
        assert [f["id"] for f in mal_faults] == ["host:prod00:incomplete"]
        assert mal_faults[0]["status"] == "UNKNOWN"

    # pve_host requires rescue-door booleans.
    pve_null = alert_runner.evaluate_host_faults(
        {"pve_host": {**prod_base, "cf_rescue_ok": None, "ts_rescue_ok": None}},
        alerts_cfg,
        now_ts=now,
        expected_hosts=("pve_host",),
    )
    assert any(f["id"] == "host:pve_host:incomplete" for f in pve_null)

    # Rescue door down on staging host routes to staging (no cross-env leak).
    u100_rescue = alert_runner.evaluate_host_faults(
        {"ubuntu100": {**u100_base, "cf_rescue_ok": False}},
        alerts_cfg,
        now_ts=now,
        expected_hosts=("ubuntu100",),
    )
    assert any(
        f["id"] == "host:ubuntu100:rescue_door" and f["env"] == "staging" for f in u100_rescue
    )

    # Each fault condition maps to its expected alert ID.
    cases = [
        ("host:prod00:disk", {"disk_pct": alerts_cfg["STORAGE_WARN_PCT"]}),
        ("host:prod00:oom", {"oom_count": 1}),
        ("host:prod00:backup", {"daily_backup_age_hours": 49}),
        ("host:prod00:backup", {"weekly_backup_age_hours": 193}),
        ("host:prod00:containers", {"unhealthy_containers": ["bad-c"]}),
        ("host:prod00:rescue_door", {"cf_rescue_ok": False}),
        ("host:prod00:rescue_door", {"ts_rescue_ok": False}),
        ("app:canary-app:down", {"running_containers": []}),
    ]
    for fid, override in cases:
        res = alert_runner.evaluate_host_faults(
            {"prod00": {**prod_base, **override}},
            alerts_cfg,
            now_ts=now,
            expected_hosts=("prod00",),
            expected_prod_app_containers=expected_apps,
        )
        assert any(f["id"] == fid for f in res), fid


def test_availability_ledger_and_backup_roundtrip(tmp_path: Path) -> None:
    inc = tmp_path / "incidents.jsonl"
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    inc.write_text(json.dumps({"timestamp": now_iso, "duration_minutes": 60}) + "\n")
    res = subprocess.run(
        [sys.executable, str(SCRIPTS / "availability_ledger.py"), "--incidents", str(inc)],
        capture_output=True,
        text=True,
        check=True,
    )
    ledger = json.loads(res.stdout)
    assert ledger["annual_budget_hours"] == 43.8
    assert ledger["trailing_365d_downtime_hours"] == 1.0
    assert ledger["remaining_budget_hours"] == 42.8
    assert ledger["within_budget"] is True

    # Unmounted destination fails closed with --require-mountpoint.
    env = {**os.environ, "BACKUP_PASSPHRASE": "unit-test-passphrase-only"}
    bkp = SCRIPTS / "backup_and_verify.sh"
    unmounted = tmp_path / "not_a_mount"
    unmounted.mkdir()
    r_fail = subprocess.run(
        ["bash", str(bkp), "backup", "--dest", str(unmounted), "--require-mountpoint"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_fail.returncode != 0
    assert "not a mountpoint" in r_fail.stderr

    # Encrypted directory backup + SHA-256 restore verification roundtrip.
    src = tmp_path / "data"
    src.mkdir()
    (src / "sample.txt").write_text("hello-worm", encoding="utf-8")
    r_ok = subprocess.run(
        ["bash", str(bkp), "backup", "--dest", str(unmounted), "--data-dir", str(src)],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    archive = next(
        line.split("file=", 1)[1] for line in r_ok.stdout.splitlines() if "BACKUP_OK" in line
    )
    r_ver = subprocess.run(
        ["bash", str(bkp), "restore-verify", "--archive", archive],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "RESTORE_VERIFY_OK" in r_ver.stdout
    assert (unmounted / "restic-repo" / "config").is_file()
    r_wrong_pw = subprocess.run(
        ["bash", str(bkp), "restore-verify", "--archive", archive],
        env={**os.environ, "BACKUP_PASSPHRASE": "wrong-passphrase-must-fail"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_wrong_pw.returncode != 0

    # scheduled-run fails closed on unmounted destination and writes status JSON when ok.
    status_json = tmp_path / "status" / "backup-status.json"
    sched_fail_env = {
        **env,
        "BACKUP_DEST": str(unmounted),
        "BACKUP_DATA_DIR": str(src),
        "BACKUP_STATUS_FILE": str(status_json),
    }
    r_sched_fail = subprocess.run(
        ["bash", str(bkp), "scheduled-run"],
        env=sched_fail_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_sched_fail.returncode != 0
    assert "not a mountpoint" in r_sched_fail.stderr
    assert not status_json.exists()

    sched_dest = tmp_path / "scheduled_out"
    sched_ok_env = {
        **sched_fail_env,
        "BACKUP_DEST": str(sched_dest),
        "BACKUP_REQUIRE_MOUNTPOINT": "0",
    }
    r_sched_ok = subprocess.run(
        ["bash", str(bkp), "scheduled-run"],
        env=sched_ok_env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "RESTORE_VERIFY_OK" in r_sched_ok.stdout
    assert "SCHEDULED_BACKUP_OK" in r_sched_ok.stdout
    st_payload = json.loads(status_json.read_text(encoding="utf-8"))
    assert Path(st_payload["archive"]).is_file()
    assert isinstance(st_payload["last_success_unix"], int)


def test_cloudflare_watchdog_worker_scheduled_and_fault_only_webhook() -> None:
    node_bin = shutil.which("node")
    assert node_bin is not None, "node runtime required for Watchdog Worker behavioral test"
    worker_url = (ROOT / "services" / "watchdog" / "worker.js").as_uri()
    harness = f"""
import worker from {json.dumps(worker_url)};
import {{ createD1Shim }} from {json.dumps((ROOT / "tests" / "helpers" / "d1_shim.mjs").as_uri())};

const webhookCalls = [];
const seenProbeOpts = [];
let statusMap = {{}};
let webhookCode = 0;
globalThis.fetch = async (url, opts = {{}}) => {{
  if (url === "https://hooks.example/alert") {{
    webhookCalls.push(JSON.parse(opts.body));
    return new Response(JSON.stringify({{ code: webhookCode }}), {{ status: 200 }});
  }}
  seenProbeOpts.push({{ url, headers: opts.headers || {{}}, redirect: opts.redirect }});
  const code = statusMap[url];
  if (code === "THROW") throw new Error("wan_down");
  return new Response("probe", {{ status: code }});
}};

const shim = createD1Shim();
const env = {{
  WATCHDOG_TARGETS: "https://a.example/health, https://b.example/access",
  ALERT_WEBHOOK_URL: "https://hooks.example/alert",
  WATCHDOG_AUTH_TOKEN: "auth-tok",
  CF_ACCESS_CLIENT_ID: "cid-watchdog",
  WATCHDOG_RETRY_MS: "0",
  CF_ACCESS_CLIENT_SECRET: "csec-watchdog",
  WATCHDOG_DB: shim.d1,
}};

// 0. Unauthenticated "/" and unknown paths fail closed (401 / 404).
const unauthRoot = await worker.fetch(new Request("https://watchdog.example/"), env);
const badPath = await worker.fetch(new Request("https://watchdog.example/nope"), env);

// 1. Healthy 200 on all targets returns 200 and sends ZERO webhooks.
statusMap = {{ "https://a.example/health": 200, "https://b.example/access": 200 }};
const okResp = await worker.fetch(new Request("https://watchdog.example/", {{
  headers: {{ Authorization: "Bearer auth-tok" }},
}}), env);
const okBody = await okResp.json();

// 2. Access 302/403 or network throw via scheduled() Cron is now treated as RED failure!
statusMap = {{ "https://a.example/health": "THROW", "https://b.example/access": 302 }};
let waited = [];
await worker.scheduled({{}}, env, {{ waitUntil: (p) => waited.push(p) }});
await Promise.all(waited);

// 3. Repeated identical outage on next Cron tick sends 0 duplicate webhooks via WATCHDOG_DB D1.
waited = [];
await worker.scheduled({{}}, env, {{ waitUntil: (p) => waited.push(p) }});
await Promise.all(waited);

// 4. Direct HTTP fetch() still reports 503 with both failing endpoints.
const failResp = await worker.fetch(new Request("https://watchdog.example/", {{
  headers: {{ Authorization: "Bearer auth-tok" }},
}}), env);
const failBody = await failResp.json();

// 5. Recovery closes the open outage edge in schedules.watchdog_cron.meta_json.outages.
const openMeta = shim.readCronMeta();
openMeta.outages[0].start = Date.now() - 6 * 60000;
shim.db.prepare("UPDATE schedules SET meta_json = ? WHERE name = 'watchdog_cron'")
  .run(JSON.stringify(openMeta));
statusMap = {{ "https://a.example/health": 200, "https://b.example/access": 200 }};
waited = [];
await worker.scheduled({{}}, env, {{ waitUntil: (p) => waited.push(p) }});
await Promise.all(waited);
const closedOutage = shim.readCronMeta().outages[0];
const incidentMinutes = Math.round((closedOutage.end - closedOutage.start) / 60000);

// 6. A message that Feishu rejects (HTTP 200, code != 0) is retried on the next tick.
statusMap = {{ "https://a.example/health": 530, "https://b.example/access": 200 }};
const sentBefore = webhookCalls.length;
webhookCode = 19001;
let keptAfterReject = null;
for (const code of [19001, 0, 0]) {{
  webhookCode = code;
  waited = [];
  await worker.scheduled({{}}, env, {{ waitUntil: (p) => waited.push(p) }});
  await Promise.allSettled(waited);
  keptAfterReject ??= (shim.readCronMeta().outages || []).some((o) => o.end === null);
}}
const sentAfterReject = webhookCalls.length - sentBefore;

// 7. A storage fault does not hold back alerts (even with healthy HTTP targets on cron).
const broken = async () => {{ throw new Error("d1_down"); }};
const brokenDb = {{
  prepare() {{ return {{ bind() {{ return this; }}, run: broken, first: broken, all: broken }}; }},
  batch: broken,
  exec: broken,
}};
const brokenEnv = {{ ...env, WATCHDOG_DB: brokenDb }};
const sentBeforeKvFault = webhookCalls.length;
waited = [];
await worker.scheduled({{}}, brokenEnv, {{ waitUntil: (p) => waited.push(p) }});
await Promise.allSettled(waited);
const sentWithBrokenKv = webhookCalls.length - sentBeforeKvFault;
statusMap = {{ "https://a.example/health": 200, "https://b.example/access": 200 }};
const brokenHbEnv = {{
  ...brokenEnv,
  WATCHDOG_HEARTBEATS_JSON: JSON.stringify([{{
    environment: "production", name: "platform-alerting-probes",
    intervalSeconds: 60, missMultiplier: 3, maxAgeSeconds: 180, severity: "P0",
  }}]),
}};
const sentBeforeBrokenHb = webhookCalls.length;
waited = [];
await worker.scheduled({{}}, brokenHbEnv, {{ waitUntil: (p) => waited.push(p) }});
await Promise.allSettled(waited);
const sentWithBrokenHb = webhookCalls.length - sentBeforeBrokenHb;

console.log(JSON.stringify({{
  unauthRootStatus: unauthRoot.status,
  badPathStatus: badPath.status,
  okStatus: okResp.status,
  okFailures: okBody.failures.length,
  probeRedirect: seenProbeOpts[0]?.redirect,
  probeHasAccessId: seenProbeOpts[0]?.headers?.["CF-Access-Client-Id"] === "cid-watchdog",
  failStatus: failResp.status,
  failCount: failBody.failures.length,
  scheduledPlusFetchWebhooks: sentBefore,
  firstWebhookType: webhookCalls[0]?.msg_type,
  firstFailureCount: webhookCalls[0]?.content?.text.split("\\n").length - 1,
  incidentMinutes,
  sentAfterReject,
  sentWithBrokenKv,
  sentWithBrokenHb,
  outageKeptAfterReject: keptAfterReject,
}}));
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
        check=True,
    )
    out = json.loads(proc.stdout.strip())
    assert out == {
        "unauthRootStatus": 401,
        "badPathStatus": 404,
        "okStatus": 200,
        "okFailures": 0,
        "probeRedirect": "manual",
        "probeHasAccessId": True,
        "failStatus": 503,
        "failCount": 2,
        "scheduledPlusFetchWebhooks": 1,
        "firstWebhookType": "text",
        "firstFailureCount": 2,
        "incidentMinutes": 6,
        "sentAfterReject": 2,
        "sentWithBrokenKv": 1,
        "sentWithBrokenHb": 1,
        "outageKeptAfterReject": True,
    }


def test_cloudflare_watchdog_worker_v2_heartbeat_and_fallbacks() -> None:
    node_bin = shutil.which("node")
    assert node_bin is not None, "node runtime required for Watchdog Worker behavioral test"
    worker_url = (ROOT / "services" / "watchdog" / "worker.js").as_uri()
    harness = f"""
import worker from {json.dumps(worker_url)};
import {{ createD1Shim }} from {json.dumps((ROOT / "tests" / "helpers" / "d1_shim.mjs").as_uri())};

const calls = [];
let feishuCode = 0;
globalThis.fetch = async (url, opts = {{}}) => {{
  const body = opts.body ? JSON.parse(opts.body) : null;
  calls.push({{ url, body, headers: opts.headers || {{}} }});
  if (url.includes("/tenant_access_token/internal")) {{
    return new Response(
      JSON.stringify({{ code: 0, tenant_access_token: "tok-1" }}),
      {{ status: 200 }},
    );
  }}
  if (url.includes("/open-apis/im/v1/messages")) {{
    return new Response(JSON.stringify({{ code: feishuCode }}), {{ status: 200 }});
  }}
  if (url === "https://api.resend.com/emails") {{
    return new Response(JSON.stringify({{ id: "em-1" }}), {{ status: 200 }});
  }}
  return new Response("ok", {{ status: 503 }});
}};

const shim = createD1Shim();
const env = {{
  WATCHDOG_TARGETS_JSON: JSON.stringify([
    {{
      name: "portal",
      environment: "production",
      url: "https://portal.example/",
      statuses: [200],
    }},
  ]),
  WATCHDOG_HEARTBEATS_JSON: JSON.stringify([
    {{
      environment: "production",
      name: "platform-alerting-probes",
      intervalSeconds: 60,
      missMultiplier: 3,
      maxAgeSeconds: 180,
      severity: "P0",
    }},
    {{
      environment: "production",
      name: "ops-checks-scheduler",
      maxAgeSeconds: 93600,
      severity: "P0",
    }},
  ]),
  HEARTBEAT_TOKEN: "hb-secret",
  WATCHDOG_STATUS_TOKEN: "st-secret",
  FEISHU_APP_ID: "cli_test",
  FEISHU_APP_SECRET: "sec_test",
  FEISHU_CHAT_ID: "oc_push",
  RESEND_API_KEY: "re_test",
  ALERT_EMAIL_TO: ["ops", "example.invalid"].join("@"),
  ALERT_EMAIL_FROM: ["watchdog", "example.invalid"].join("@"),
  WATCHDOG_DB: shim.d1,
}};

const postHb = (payload, tok = "hb-secret") =>
  worker.fetch(new Request("https://w.example/heartbeat", {{
    method: "POST",
    headers: {{ Authorization: `Bearer ${{tok}}`, "Content-Type": "application/json" }},
    body: JSON.stringify(payload),
  }}), env);

// Unknown heartbeat rejected 404 without writing D1; bad auth rejected 401.
const unauth = await postHb(
  {{ environment: "production", name: "platform-alerting-probes" }},
  "wrong",
);
const unknown = await postHb({{ environment: "production", name: "rogue" }});

// First v2 heartbeat stores; repeat updates the single PK row (no row explosion).
const nowSec = Math.floor(Date.now() / 1000);
const hb1 = await (await postHb({{
  schema: 2, environment: "production", name: "platform-alerting-probes",
  ok: true, failing_public_routes: ["portal"], last_delivery_ok_at: nowSec, detail: "ok",
}})).json();
const hb2 = await (await postHb({{
  schema: 2, environment: "production", name: "platform-alerting-probes",
  ok: true, failing_public_routes: ["portal"], last_delivery_ok_at: nowSec, detail: "ok",
}})).json();
const prodHbRows = shim.db.prepare(
  "SELECT COUNT(*) AS n FROM heartbeats WHERE source = 'production:platform-alerting-probes'"
).get().n;
await postHb({{
  schema: 2,
  environment: "production",
  name: "ops-checks-scheduler",
  ok: true,
  detail: "daily_sent",
}});

// Entrypoint failing but fresh v2 heartbeat proves in-band runner delivered "portal" -> suppressed!
let waited = [];
await worker.scheduled({{}}, env, {{ waitUntil: (p) => waited.push(p) }});
await Promise.all(waited);
const suppressedStatus = await (await worker.fetch(new Request("https://w.example/status", {{
  headers: {{ Authorization: "Bearer st-secret" }},
}}), env)).json();
const imAfterSuppressed = calls.filter((c) => c.url.includes("/im/v1/messages")).length;

// Fresh v2 ok=false for 2 consecutive runs triggers P1 pipeline alert via feishu_app card.
await postHb({{
  schema: 2, environment: "production", name: "platform-alerting-probes",
  ok: false, failing_public_routes: [], last_delivery_ok_at: nowSec - 7200, detail: "feishu_down",
}});
for (let i = 0; i < 2; i++) {{
  waited = [];
  await worker.scheduled({{}}, env, {{ waitUntil: (p) => waited.push(p) }});
  await Promise.all(waited);
}}
const imAfterPipeline = calls.filter((c) => c.url.includes("/im/v1/messages")).length;

// #159: schema: 1 or ok: null never clears active heartbeat-stale / heartbeat-unhealthy alerts.
const metaBeforeV1 = shim.readCronMeta();
metaBeforeV1.active_alerts = {{
  ...(metaBeforeV1.active_alerts || {{}}),
  "production:platform-alerting-probes:heartbeat-stale": {{ since_ms: Date.now(), severity: "P0" }},
  "production:platform-alerting-probes:heartbeat-unhealthy": {{
    since_ms: Date.now(), severity: "P1",
  }},
}};
shim.db.prepare("UPDATE schedules SET meta_json = ? WHERE name = 'watchdog_cron'")
  .run(JSON.stringify(metaBeforeV1));
await postHb({{ schema: 1, environment: "production", name: "platform-alerting-probes" }});
const afterV1 = shim.readCronMeta().active_alerts;
const v1KeptBoth =
  "production:platform-alerting-probes:heartbeat-stale" in afterV1 &&
  "production:platform-alerting-probes:heartbeat-unhealthy" in afterV1;
await postHb({{
  schema: 2, environment: "production", name: "platform-alerting-probes", ok: null,
}});
const afterNull = shim.readCronMeta().active_alerts;
const nullKeptBoth =
  "production:platform-alerting-probes:heartbeat-stale" in afterNull &&
  "production:platform-alerting-probes:heartbeat-unhealthy" in afterNull;
await postHb({{
  schema: 2, environment: "production", name: "platform-alerting-probes", ok: true,
}});
const afterV2Ok = shim.readCronMeta().active_alerts;
const v2OkClearedBoth =
  !("production:platform-alerting-probes:heartbeat-stale" in afterV2Ok) &&
  !("production:platform-alerting-probes:heartbeat-unhealthy" in afterV2Ok);

// When Feishu returns code != 0, Resend email fallback fires.
feishuCode = 19001;
shim.db.prepare("UPDATE schedules SET meta_json = '{{}}' WHERE name = 'watchdog_cron'").run();
shim.db.prepare("DELETE FROM heartbeats").run();
waited = [];
await worker.scheduled({{}}, env, {{ waitUntil: (p) => waited.push(p) }});
await Promise.all(waited);
const resendCount = calls.filter((c) => c.url === "https://api.resend.com/emails").length;

// /outages returns the recorded edge list without backdating to an older heartbeat ts_ms.
const outagesBody = await (await worker.fetch(new Request("https://w.example/outages", {{
  headers: {{ Authorization: "Bearer st-secret" }},
}}), env)).json();

// Check tri_state is exposed on /status.
const finalStatus = await (await worker.fetch(new Request("https://w.example/status", {{
  headers: {{ Authorization: "Bearer st-secret" }},
}}), env)).json();

console.log(JSON.stringify({{
  unauthStatus: unauth.status,
  unknownStatus: unknown.status,
  hb1Stored: hb1.stored,
  hb2Stored: hb2.stored,
  singleHbRow: prodHbRows === 1,
  v1KeptBoth,
  nullKeptBoth,
  v2OkClearedBoth,
  suppressedPortal: suppressedStatus.suppressed.includes("portal"),
  imAfterSuppressed,
  imAfterPipeline,
  resendCount,
  outagesCount: outagesBody.outages.length,
  hasTriState: ["OK", "FAULT", "UNKNOWN"].includes(finalStatus.tri_state),
}}));
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(proc.stdout.strip()) == {
        "unauthStatus": 401,
        "unknownStatus": 404,
        "hb1Stored": True,
        "hb2Stored": True,
        "singleHbRow": True,
        "v1KeptBoth": True,
        "nullKeptBoth": True,
        "v2OkClearedBoth": True,
        "suppressedPortal": True,
        "imAfterSuppressed": 0,
        "imAfterPipeline": 2,
        "resendCount": 1,
        "outagesCount": 1,
        "hasTriState": True,
    }


def test_runtime_guards_weekly_and_otlp_best_effort_push(tmp_path: Path) -> None:
    received: list[dict] = []

    class Collector(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Collector)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        snap = tmp_path / "snap.with.dots.json"
        bkp = tmp_path / "backup-status.json"
        bkp.write_text(json.dumps({"last_success_unix": int(time.time()) - 3600}), encoding="utf-8")
        subprocess.run(
            [
                "bash",
                str(SCRIPTS / "runtime_guards.sh"),
                "--snapshot-out",
                str(snap),
                "--mock-pct",
                "42",
                "--backup-status-file",
                str(bkp),
                "--weekly-backup",
                "--host-name",
                "ubuntu100",
                "--otlp-url",
                f"http://127.0.0.1:{server.server_port}/v1/logs",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        data = json.loads(snap.read_text(encoding="utf-8"))
        assert data["host"] == "ubuntu100"
        assert data["daily_backup_age_hours"] is None
        assert data["weekly_backup_age_hours"] == 1
        assert len(received) == 1
        body_str = received[0]["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["body"][
            "stringValue"
        ]
        assert json.loads(body_str)["host"] == "ubuntu100"
        assert not (tmp_path / "snap.with.dots.json.otlp.json").exists()
    finally:
        server.shutdown()


def test_central_alert_runner_deps_hosts_and_heartbeat(tmp_path: Path) -> None:
    sys.path.insert(0, str(ROOT / "services" / "otlp"))
    import alert_runner

    specs = [
        {"name": "clickhouse-otlp", "env": "production", "severity": "P0", "depends_on": None},
        {
            "name": "signoz",
            "env": "production",
            "severity": "P1",
            "depends_on": "clickhouse-otlp",
        },
        {"name": "openbao", "env": "production", "severity": "P0", "depends_on": None},
    ]
    results, failed = alert_runner.evaluate_probes_with_deps(
        specs, runner=lambda s: (s["name"] != "clickhouse-otlp", "down")
    )
    assert failed == {"clickhouse-otlp"}
    by_name = {r["name"]: r for r in results}
    assert by_name["signoz"]["suppressed"] is True
    assert by_name["openbao"]["ok"] is True

    now = int(time.time())
    faults = alert_runner.evaluate_host_faults(
        {
            "data00": {
                "generated_at_unix": now - 10,
                "disk_pct": 80,
                "oom_count": 2,
                "daily_backup_age_hours": 10,
                "unhealthy_containers": ["bad-c"],
            },
            "ubuntu100": {
                "generated_at_unix": now - 10,
                "disk_pct": 20,
                "oom_count": 0,
                "weekly_backup_age_hours": 24,
                "unhealthy_containers": [],
            },
        },
        alert_runner.DEFAULT_THRESHOLDS,
        now_ts=now,
        expected_hosts=("data00", "prod00", "dokploy00", "ubuntu100"),
    )
    ids = {f["id"] for f in faults}
    assert {"host:data00:disk", "host:data00:oom", "host:data00:containers"} <= ids
    assert "host:prod00:stale" in ids
    assert "host:dokploy00:stale" in ids
    assert not any(f["id"].startswith("host:ubuntu100:") for f in faults)
    assert "dokploy00" in alert_runner.DEFAULT_EXPECTED_HOSTS
    assert "ubuntu102" in alert_runner.DEFAULT_OPTIONAL_HOSTS

    # Optional ubuntu102 reports silent absence as non-paging UNKNOWN, and fresh failed units as P1.
    opt_absent = alert_runner.evaluate_host_faults(
        {},
        alert_runner.DEFAULT_THRESHOLDS,
        now_ts=now,
        expected_hosts=(),
        optional_hosts=("ubuntu102",),
    )
    assert len(opt_absent) == 1
    assert opt_absent[0]["id"] == "host:ubuntu102:stale"
    assert opt_absent[0]["status"] == "UNKNOWN"
    assert opt_absent[0]["page"] is False
    assert opt_absent[0]["severity"] == "INFO"
    opt_unit = alert_runner.evaluate_host_faults(
        {
            "ubuntu102": {
                "generated_at_unix": now - 5,
                "disk_pct": 20,
                "oom_count": 0,
                "daily_backup_age_hours": None,
                "weekly_backup_age_hours": None,
                "unhealthy_containers": ["systemd:infra3-bot-otlp-heartbeat.service"],
            }
        },
        alert_runner.DEFAULT_THRESHOLDS,
        now_ts=now,
        expected_hosts=(),
        optional_hosts=("ubuntu102",),
    )
    assert len(opt_unit) == 1
    assert opt_unit[0]["id"] == "host:ubuntu102:containers"
    assert opt_unit[0]["env"] == "staging"
    assert opt_unit[0]["severity"] == "P1"

    hb = alert_runner.build_heartbeat_payload(
        ok=True,
        detail="ok",
        last_delivery_ok_at=now,
        failing_public_routes=["portal"],
        ledger={"days": {}},
        hosts={},
    )
    assert hb["schema"] == 2
    assert len(json.dumps(hb)) < 4096


def test_watchdog_report_offline_merge_and_sla(tmp_path: Path) -> None:
    sys.path.insert(0, str(ROOT))
    from scripts import watchdog_report

    now_ms = int(time.time() * 1000)
    status_file = tmp_path / "status.json"
    outages_file = tmp_path / "outages.json"
    status_file.write_text(
        json.dumps(
            {
                "ok": True,
                "age_sec": 300,
                "active_alerts": {},
                "heartbeats": {
                    "production:platform-alerting-probes": {
                        "ok": True,
                        "age_sec": 120,
                        "detail": "ok",
                        "summary": {
                            "days_7d": {"total": 1000, "healthy": 999},
                            "days_30d": {"total": 4000, "healthy": 3995},
                            "hosts": {"data00": {"disk": 35, "bkp_h": 4, "age_s": 30}},
                        },
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    outages_file.write_text(
        json.dumps({"outages": [{"start": now_ms - 600_000, "end": now_ms - 300_000}]}),
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "watchdog_report.py"),
            "--mode",
            "daily",
            "--dry-run",
            "--status-file",
            str(status_file),
            "--outages-file",
            str(outages_file),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    parsed = json.loads(proc.stdout)
    assert parsed["problems"] == []
    assert parsed["ledger"]["incident_count"] == 1
    assert parsed["card"]["header"]["template"] == "green"
    assert "999/1000" in parsed["card"]["elements"][0]["text"]["content"]
    assert watchdog_report.assess_watchdog_health({"ok": False, "age_sec": 9999})
    sanitized = watchdog_report.sanitize_public_problems(
        [
            "prod_alert_pipeline_unhealthy(http://bao.example.invalid:8200 secret_xyz)",
            "active_alerts=['production:platform-alerting-probes:heartbeat-stale']",
        ]
    )
    assert sanitized == ["prod_alert_pipeline_unhealthy", "active_watchdog_alerts_present"]
    assert all("secret_xyz" not in s and "bao.example.invalid" not in s for s in sanitized)


def test_production_backup_needs_offsite_targets_and_never_deletes_in_r2(tmp_path: Path) -> None:
    src = tmp_path / "data"
    src.mkdir()
    (src / "a.txt").write_text("x", encoding="utf-8")
    log = tmp_path / "rclone.log"
    stub = tmp_path / "bin" / "rclone"
    stub.parent.mkdir()
    remote_config = tmp_path / "remote-config"
    stub.write_text(
        f'#!/bin/sh\necho "$@" >> {log}\n'
        f'if [ "$1" = copyto ] && [ -f {remote_config} ]; then cp {remote_config} "$3"; fi\n',
        encoding="utf-8",
    )
    stub.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{stub.parent}:{os.environ['PATH']}",
        "BACKUP_PASSPHRASE": "unit-test-passphrase-only",
        "BACKUP_DEST": str(tmp_path / "out"),
        "BACKUP_DATA_DIR": str(src),
        "BACKUP_REQUIRE_MOUNTPOINT": "0",
        "BACKUP_AUTO_DISCOVER_PG": "0",
        "BACKUP_STATUS_FILE": str(tmp_path / "status.json"),
        "BACKUP_REQUIRE_OFFSITE": "1",
        "BACKUP_R2_DEST": "r2:bucket/prod00",
    }
    cmd = ["bash", str(SCRIPTS / "backup_and_verify.sh"), "scheduled-run"]
    missing = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    assert missing.returncode != 0
    assert "BACKUP_DRIVE_DEST" in missing.stderr
    assert not (tmp_path / "status.json").exists()

    env["BACKUP_DRIVE_DEST"] = "drive:prod00"
    subprocess.run(cmd, env=env, capture_output=True, text=True, check=True)
    r2_calls = [c for c in log.read_text(encoding="utf-8").splitlines() if "r2:bucket" in c]
    assert [c.split()[0] for c in r2_calls] == ["copyto", "copy", "copy"]

    # A different repository offsite (the local one was lost and re-created): copy nothing.
    log.write_text("", encoding="utf-8")
    remote_config.write_text("config of the old repository", encoding="utf-8")
    other = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    assert other.returncode != 0
    assert "different restic repository" in other.stderr
    assert [c.split()[0] for c in log.read_text(encoding="utf-8").splitlines()] == ["copyto"]


def test_runtime_guards_clean_snapshot_and_backup_direct_offsite(tmp_path: Path) -> None:
    guard = SCRIPTS / "runtime_guards.sh"
    snap = tmp_path / "snap.json"
    subprocess.run(
        [
            "bash",
            str(guard),
            "--mock-pct",
            "12",
            "--no-backup",
            "--snapshot-out",
            str(snap),
            "--host-name",
            "ubuntu102",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    snap_data = json.loads(snap.read_text(encoding="utf-8"))
    for retired in ("arp_conflicts", "open_breakers", "retry_errors"):
        assert retired not in snap_data
    assert snap_data["disk_pct"] == 12
    assert snap_data["daily_backup_age_hours"] is None
    assert snap_data["weekly_backup_age_hours"] is None

    # Direct offsite streaming + metadata-only restore (OpenBao moved to Raft snapshots, #296).
    bkp = SCRIPTS / "backup_and_verify.sh"
    data_dir = tmp_path / "service_data"
    data_dir.mkdir()
    (data_dir / "payload.bin").write_bytes(b"payload")

    # Stub restic & rclone to prove zero local repo creation, zero R2 forget/prune,
    # and metadata-only --include flags during restore-verify.
    log = tmp_path / "direct.log"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    rclone_stub = bin_dir / "rclone"
    rclone_stub.write_text(
        f'#!/bin/sh\necho "rclone $@" >> {log}\n'
        'if [ "$1" = copyto ]; then exit 4; fi\n',
        encoding="utf-8",
    )
    rclone_stub.chmod(0o755)
    restic_stub = bin_dir / "restic"
    restic_stub.write_text(
        f"""#!/usr/bin/env python3
import os, pathlib, sys
args = sys.argv[1:]
repo = os.environ.get("RESTIC_REPOSITORY", "")
with open({str(log)!r}, "a", encoding="utf-8") as fh:
    fh.write(f"restic repo={{repo}} args={{' '.join(args)}}\\n")
if args[:2] == ["cat", "config"]:
    sys.exit(1)
if args and args[0] == "snapshots":
    print('[{{"id":"snap123"}}]')
if args and args[0] == "ls":
    print({str(data_dir / "payload.bin")!r})
if args and args[0] == "restore":
    tidx = args.index("--target") + 1
    target = pathlib.Path(args[tidx]) / "meta"
    target.mkdir(parents=True, exist_ok=True)
    (target / "created_at_utc.txt").write_text("2026-12-26T00:00:00Z\\n", encoding="utf-8")
""",
        encoding="utf-8",
    )
    restic_stub.chmod(0o755)

    dest = tmp_path / "manifest_only_dest"
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "BACKUP_PASSPHRASE": "unit-test-passphrase-only",
        "BACKUP_DEST": str(dest),
        "BACKUP_REQUIRE_MOUNTPOINT": "0",
        "BACKUP_AUTO_DISCOVER_PG": "0",
        "BACKUP_EPHEMERAL_PG_VERIFY": "0",
        "BACKUP_DIRECT_OFFSITE": "1",
        "BACKUP_METADATA_ONLY_RESTORE": "1",
        "BACKUP_DATA_DIR": str(data_dir),
        "BACKUP_EXPECTED_STORES": f"data:{data_dir},s3:s3:mybucket",
        "BACKUP_S3_SOURCE": "s3:mybucket",
        "BACKUP_R2_DEST": "r2:infra3-backups/data00",
        "BACKUP_DRIVE_DEST": "drive:infra3/data00",
        "BACKUP_STATUS_FILE": str(tmp_path / "bkp-status.json"),
    }
    res = subprocess.run(
        ["bash", str(bkp), "scheduled-run"], env=env, capture_output=True, text=True, check=True
    )
    assert "SCHEDULED_BACKUP_OK" in res.stdout
    assert not (dest / "restic-repo").exists()
    lines = log.read_text(encoding="utf-8").splitlines()
    assert any(
        "repo=rclone:r2:infra3-backups/data00/restic-repo args=backup --no-lock" in x
        and str(data_dir) in x
        for x in lines
    )
    assert any(
        "repo=rclone:r2:infra3-backups/data00/restic-repo args=check --no-lock" in x
        for x in lines
    )
    assert not any(
        "r2:infra3-backups" in x and ("forget" in x or "prune" in x) for x in lines
    )
    assert any(
        "repo=rclone:drive:infra3/data00/restic-repo args=backup --quiet" in x
        and str(data_dir) in x
        for x in lines
    )
    assert any(
        "repo=rclone:drive:infra3/data00/restic-repo args=forget --quiet" in x for x in lines
    )
    assert any("--read-data-subset=10%" in x for x in lines)
    assert any("args=ls --no-lock --quiet snap123" in x for x in lines)
    assert any(
        "rclone sync --backup-dir drive:infra3/data00/s3-archive-" in x
        and "-- s3:mybucket drive:infra3/data00/s3-objects" in x
        for x in lines
    )
    assert any(
        "rclone copy --immutable -- s3:mybucket r2:infra3-backups/data00/s3-objects" in x
        for x in lines
    )

    # Identical R2 and Drive destinations must fail closed.
    bad_env = {**env, "BACKUP_DRIVE_DEST": env["BACKUP_R2_DEST"]}
    r_same = subprocess.run(
        ["bash", str(bkp), "scheduled-run"], env=bad_env, capture_output=True, text=True
    )
    assert r_same.returncode != 0
    assert "must be distinct" in r_same.stderr

    # Invalid rustfs digest suffixes must still fail capability interval check.
    from formal.engine.priors import load_priors, version_in_capability_interval
    from formal.model.parsers import extract_rustfs_image_tags

    cap = load_priors()["component_capabilities"]["rustfs_strict_full_disk_safety"]
    valid = extract_rustfs_image_tags(
        "image: rustfs/rustfs:1.1.0@sha256:" + "a" * 64
    )
    assert [version_in_capability_interval(t, cap) for t in valid] == [True]
    for bad_img in (
        "image: rustfs/rustfs:1.1.0@sha256:not-a-valid-digest",
        "image: rustfs/rustfs:1.1.0@",
        "image: rustfs/rustfs:1.1.0@garbage",
    ):
        tags = extract_rustfs_image_tags(bad_img)
        assert [version_in_capability_interval(t, cap) for t in tags] == [False]


def test_watchdog_cold_start_scheduler_stale_clears_and_closes_issue(
    monkeypatch,
) -> None:
    import scripts.watchdog_report as wr

    status = {
        "ok": True,
        "age_sec": 60,
        "active_alerts": {"production:ops-checks-scheduler:heartbeat-stale": {"severity": "P0"}},
        "heartbeats": {
            "production:platform-alerting-probes": {"age_sec": 60, "ok": True, "summary": {}}
        },
    }
    assert wr.assess_watchdog_health(status) == [
        "active_alerts=['production:ops-checks-scheduler:heartbeat-stale']"
    ]
    assert (
        wr.assess_watchdog_health(
            status,
            ignore_alert_ids=frozenset({"production:ops-checks-scheduler:heartbeat-stale"}),
        )
        == []
    )
    monkeypatch.setenv(
        "WATCHDOG_REPORT_CONFIG_JSON",
        json.dumps(
            {"worker_base_url": "https://wd.invalid", "status_token": "s", "heartbeat_token": "h"}
        ),
    )
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    calls: list[tuple[str, str, dict | None]] = []
    sent_cards: list[dict] = []

    def fake_http(url, method="GET", headers=None, body=None, timeout=15.0):
        calls.append((method, url, body))
        if url.endswith("/status"):
            return 200, status
        if url.endswith("/outages"):
            return 200, {"outages": []}
        if url.endswith("/heartbeat"):
            return 200, {"ok": True, "stored": True}
        if "issues?state=open" in url:
            return 200, [{"number": 141, "title": wr.ISSUE_TITLE}]
        return 200, {}

    monkeypatch.setattr(wr, "_http_json", fake_http)
    monkeypatch.setattr(wr, "send_feishu_report", lambda _c, card: sent_cards.append(card))
    assert wr.main(["--mode", "daily"]) == 0
    assert sent_cards[0]["header"]["template"] == "red"
    assert any(
        m == "PATCH" and u.endswith("/issues/141") and b == {"state": "closed"}
        for m, u, b in calls
    )


def test_watchdog_governance_chapter_green_and_red_on_drift_or_403(monkeypatch) -> None:
    import scripts.watchdog_report as wr

    gov_cfg = {
        "governance": {
            "cf_watchdog_ro_token": "tok_test_ro",
            "cf_account_id": "acct_test",
            "owner_cf_watchdog_ro_token": "tok_owner_ro",
            "owner_cf_account_id": "acct_owner",
            "r2_state_prod_bucket": "b-state-prod",
            "r2_state_nonprod_bucket": "b-state-nonprod",
            "r2_backups_bucket": "b-backups",
            "r2_backups_s3_bucket": "b-backups-s3",
            "r2_backups_meta_bucket": "b-backups-meta",
            "r2_bot_bucket": "b-bot",
            "min_access_apps": 5,
        }
    }
    base_status = {
        "ok": True,
        "age_sec": 60,
        "active_alerts": {},
        "heartbeats": {
            "production:platform-alerting-probes": {"age_sec": 60, "ok": True, "summary": {}}
        },
    }
    base_ledger = {
        "trailing_365d_availability_pct": 100.0,
        "trailing_365d_downtime_hours": 0.0,
        "annual_budget_hours": 43.8,
    }

    def make_fake(
        *,
        checks: tuple[str, ...] = ("ci", "iac_gate"),
        bypass_on: bool = True,
        include_bypass_actors: bool = True,
        cf_status: int = 200,
        lock_on: bool = True,
        env_secrets: dict[str, list[str]] | None = None,
    ):
        def fake_http(url, method="GET", headers=None, body=None, timeout=15.0):
            del method, body, timeout
            if url.endswith("/rulesets"):
                return 200, [{"id": 1, "enforcement": "active"}]
            if url.endswith("/rulesets/1"):
                rs_body: dict[str, Any] = {
                    "enforcement": "active",
                    "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
                    "rules": [
                        {
                            "type": "pull_request",
                            "parameters": {"require_code_owner_review": True},
                        },
                        {
                            "type": "required_status_checks",
                            "parameters": {
                                "required_status_checks": [{"context": c} for c in checks]
                            },
                        },
                    ],
                }
                if include_bypass_actors:
                    rs_body["bypass_actors"] = (
                        [{"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"}]
                        if bypass_on
                        else []
                    )
                return 200, rs_body
            if url.endswith("/interaction-limits"):
                return 200, {"limit": "collaborators_only"}
            if url.endswith("/actions/permissions/fork-pr-contributor-approval"):
                return 200, {"approval_policy": "all_external_contributors"}
            if "/environments/" in url and "/secrets?" in url:
                ename = url.split("/environments/", 1)[1].split("/secrets?", 1)[0]
                names = (env_secrets or {}).get(ename, [])
                return 200, {"secrets": [{"name": n} for n in names]}
            if url.endswith("/deployment-branch-policies"):
                return 200, {"branch_policies": [{"type": "branch", "name": "main"}]}
            if url.endswith("/access/apps"):
                return cf_status, {"success": cf_status == 200, "result": [{}] * 11}
            if "/lock" in url:
                return cf_status, {
                    "success": cf_status == 200,
                    "result": {
                        "rules": [
                            {
                                "enabled": lock_on,
                                "condition": {"maxAgeSeconds": 65 * 86400},
                            }
                        ]
                    },
                }
            if "/objects?" in url:
                for pfx in ("expire-97d%2Fopenbao%2F", "keep%2Ftfstate%2F", "keep%2Fd1-ledger%2F"):
                    if f"prefix={pfx}" in url:
                        return cf_status, {
                            "success": cf_status == 200,
                            "result": [
                                {
                                    "key": f"{pfx.replace('%2F', '/')}latest.bin",
                                    "size": 512,
                                    "last_modified": datetime.now(UTC).strftime(
                                        "%Y-%m-%dT%H:%M:%SZ"
                                    ),
                                }
                            ],
                        }
                return cf_status, {"success": cf_status == 200, "result": []}
            if "/user/tokens?" in url:
                is_owner = (headers or {}).get("Authorization") == "Bearer tok_owner_ro"
                tok_specs = (
                    (
                        ("infra3-owner-prod00-w", "b-backups"),
                        ("infra3-owner-data00-w", "b-backups-s3"),
                        ("infra3-owner-dokploy00-w", "b-backups-meta"),
                        ("infra3-owner-watchdog-w", "b-backups-meta"),
                    )
                    if is_owner
                    else (
                        ("infra3-r2-state-nonprod", "b-state-nonprod"),
                        ("infra3-bot-memory-rw", "b-bot"),
                    )
                )
                return cf_status, {
                    "success": cf_status == 200,
                    "result": [
                        {
                            "name": name,
                            "status": "active",
                            "policies": [
                                {
                                    "resources": {f"com.cloudflare.edge.r2.bucket.{bucket}": "*"},
                                    "permission_groups": [
                                        {"name": "Workers R2 Storage Bucket Item Write"}
                                    ],
                                }
                            ],
                        }
                        for name, bucket in tok_specs
                    ],
                }
            return 404, {}

        return fake_http

    # 1. All healthy -> green card with 6/6 OK chapter.
    monkeypatch.setattr(wr, "_http_json", make_fake())
    monkeypatch.setattr(
        wr,
        "_check_gdrive_cold_freshness",
        lambda *_a, **_kw: ("gdrive_cold_backup_freshness", True, "3/3 fresh"),
    )
    glines, gprobs = wr.assess_governance(gov_cfg, repo="wangzitian0/infra3", gh_token="t")
    assert gprobs == []
    card_ok = wr.build_report_card("daily", base_status, base_ledger, gprobs, "ok", glines)
    assert card_ok["header"]["template"] == "green"
    body_ok = card_ok["elements"][0]["text"]["content"]
    assert "**Governance & Permissions:**" in body_ok
    assert "6/6 OK" in body_ok

    # 2. Cloudflare HTTP 403 -> cannot tell -> red card + sanitized closed enum code.
    monkeypatch.setattr(wr, "_http_json", make_fake(cf_status=403))
    glines_403, gprobs_403 = wr.assess_governance(gov_cfg, repo="wangzitian0/infra3", gh_token="t")
    card_403 = wr.build_report_card("daily", base_status, base_ledger, gprobs_403, "ok", glines_403)
    assert card_403["header"]["template"] == "red"
    safe_403 = wr.sanitize_public_problems(gprobs_403)
    assert safe_403 == ["governance_probe_unreachable_or_denied"]
    assert all("b-backups" not in c and "tok_test_ro" not in c for c in safe_403)

    # 3. Missing iac_gate, missing owner bypass & stale Drive subfolder -> drift -> red card.
    monkeypatch.setattr(
        wr, "_http_json", make_fake(checks=("ci",), bypass_on=False, lock_on=False)
    )
    monkeypatch.setattr(
        wr,
        "_check_gdrive_cold_freshness",
        lambda *_a, **_kw: ("gdrive_cold_backup_freshness", False, "stale:cloud/:72.0h"),
    )
    _, gprobs_drift = wr.assess_governance(gov_cfg, repo="wangzitian0/infra3", gh_token="t")
    assert any(p.startswith("governance_drift(gh_main_ruleset:") for p in gprobs_drift)
    assert any(
        p.startswith("governance_drift(gh_owner_bypass:missing_bypass") for p in gprobs_drift
    )
    assert any(
        p.startswith("governance_drift(gdrive_cold_backup_freshness:") for p in gprobs_drift
    )
    assert wr.sanitize_public_problems(gprobs_drift) == ["governance_policy_drift"]

    # 3b. With gh_admin_ro_token, rulesets use admin token and env secrets are audited.
    from formal.model.extractors.env_workflow import extract_wf_secret_refs
    from scripts.probe_live_facts import GH_ENVS

    wf_refs, _ = extract_wf_secret_refs(ROOT / ".github" / "workflows")
    synced_env = {k: sorted(v) for k, v in wf_refs.items() if k in GH_ENVS}
    adm_cfg = {"governance": {**gov_cfg["governance"], "gh_admin_ro_token": "tok_adm"}}
    seen_rs_auth: list[str | None] = []
    base_adm_fake = make_fake(env_secrets=synced_env)

    def tracking_adm_http(url, method="GET", headers=None, body=None, timeout=15.0):
        if "/rulesets" in url:
            seen_rs_auth.append((headers or {}).get("Authorization"))
        return base_adm_fake(url, method=method, headers=headers, body=body, timeout=timeout)

    monkeypatch.setattr(wr, "_http_json", tracking_adm_http)
    monkeypatch.setattr(
        wr,
        "_check_gdrive_cold_freshness",
        lambda *_a, **_kw: ("gdrive_cold_backup_freshness", True, "3/3 fresh"),
    )
    _, gprobs_adm_ok = wr.assess_governance(adm_cfg, repo="wangzitian0/infra3", gh_token="t")
    assert gprobs_adm_ok == []
    assert seen_rs_auth and all(h == "Bearer tok_adm" for h in seen_rs_auth)
    drifted_env = {**synced_env, "staging": []}
    monkeypatch.setattr(wr, "_http_json", make_fake(env_secrets=drifted_env))
    _, gprobs_env_drift = wr.assess_governance(adm_cfg, repo="wangzitian0/infra3", gh_token="t")
    assert any(p.startswith("governance_drift(gh_env_secrets_drift:") for p in gprobs_env_drift)

    # 3c. Cold-start post-heartbeat /status refresh clears transient worker_unhealthy_or_stale.
    orig_status = {
        "ok": True,
        "age_sec": 10,
        "tri_state": "UNKNOWN",
        "active_alerts": {},
        "heartbeats": {
            "production:platform-alerting-probes": {"ok": True, "tri_state": "OK", "age_sec": 10},
            "production:ops-checks-scheduler": {
                "ok": None,
                "tri_state": "UNKNOWN",
                "age_sec": None,
            },
        },
    }
    fresh_status = {
        **orig_status,
        "tri_state": "OK",
        "heartbeats": {
            **orig_status["heartbeats"],
            "production:ops-checks-scheduler": {"ok": True, "tri_state": "OK", "age_sec": 0},
        },
    }
    seen_issues: list[list[str]] = []

    def fake_report_http(url, method="GET", headers=None, body=None, timeout=15.0):
        del headers, body, timeout
        if url.endswith("/heartbeat") and method == "POST":
            return 200, {"ok": True}
        if url.endswith("/status"):
            use_orig = not seen_issues and method == "GET" and len(calls) == 1
            return 200, (orig_status if use_orig else fresh_status)
        if url.endswith("/outages"):
            return 200, {"outages": []}
        return 200, {"success": True, "result": []}

    calls: list[str] = []

    def counted_report_http(url, method="GET", headers=None, body=None, timeout=15.0):
        calls.append(url)
        return fake_report_http(url, method=method, headers=headers, body=body, timeout=timeout)

    with monkeypatch.context() as mp:
        mp.setattr(wr, "_http_json", counted_report_http)
        mp.setattr(wr, "send_feishu_report", lambda _c, _card: None)
        mp.setattr(wr, "assess_governance", lambda *_a, **_k: ([], []))
        mp.setattr(
            wr, "sync_fallback_issue", lambda probs, **_k: seen_issues.append(list(probs))
        )
        mp.setenv("WATCHDOG_REPORT_CONFIG_JSON", json.dumps({
            "worker_base_url": "https://wd.invalid", "status_token": "st", "heartbeat_token": "hb",
        }))
        assert wr.main(["--request-type", "report", "--mode", "daily"]) == 0
    assert seen_issues == [[]]

    # 4. Production repo missing governance block -> fail closed.
    _, gprobs_missing = wr.assess_governance({}, repo="wangzitian0/infra3", gh_token="t")
    assert gprobs_missing == ["governance_config_missing"]


def test_issue308_governance_missing_bypass_actors_and_report_check_names(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import scripts.watchdog_report as wr

    gov_cfg = {
        "worker_base_url": "https://wd.invalid",
        "status_token": "tok_st",
        "heartbeat_token": "tok_hb",
        "governance": {
            "cf_watchdog_ro_token": "tok_secret_ro",
            "cf_account_id": "acct_private",
            "owner_cf_watchdog_ro_token": "tok_owner_ro",
            "owner_cf_account_id": "acct_owner_private",
            "r2_state_prod_bucket": "b-state-prod",
            "r2_state_nonprod_bucket": "b-state-nonprod",
            "r2_backups_bucket": "b-backups-secret",
            "r2_backups_s3_bucket": "b-backups-secret-s3",
            "r2_backups_meta_bucket": "b-backups-secret-meta",
            "r2_bot_bucket": "b-bot",
            "min_access_apps": 5,
        },
    }
    fresh_status = {
        "ok": True,
        "age_sec": 10,
        "tri_state": "OK",
        "active_alerts": {},
        "heartbeats": {
            "production:platform-alerting-probes": {"ok": True, "tri_state": "OK", "age_sec": 10},
            "production:ops-checks-scheduler": {"ok": True, "tri_state": "OK", "age_sec": 0},
        },
    }

    # Ruleset without `bypass_actors` key must report cannot_tell, never missing_bypass.
    def fake_no_bypass_field(url, method="GET", headers=None, body=None, timeout=15.0):
        del method, body, timeout
        if url.endswith("/rulesets"):
            return 200, [{"id": 1, "enforcement": "active"}]
        if url.endswith("/rulesets/1"):
            return 200, {
                "enforcement": "active",
                "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
                "rules": [
                    {"type": "pull_request", "parameters": {"require_code_owner_review": True}},
                    {
                        "type": "required_status_checks",
                        "parameters": {
                            "required_status_checks": [{"context": "ci"}, {"context": "iac_gate"}]
                        },
                    },
                ],
            }
        if url.endswith("/deployment-branch-policies"):
            return 200, {"branch_policies": [{"type": "branch", "name": "main"}]}
        if url.endswith("/access/apps"):
            return 200, {"success": True, "result": [{}] * 5}
        if "/lock" in url:
            return 200, {
                "success": True,
                "result": {
                    "rules": [{"enabled": True, "condition": {"maxAgeSeconds": 65 * 86400}}]
                },
            }
        if "/objects?" in url:
            for pfx in ("expire-97d%2Fopenbao%2F", "keep%2Ftfstate%2F", "keep%2Fd1-ledger%2F"):
                if f"prefix={pfx}" in url:
                    return 200, {
                        "success": True,
                        "result": [
                            {
                                "key": f"{pfx.replace('%2F', '/')}latest.bin",
                                "size": 512,
                                "last_modified": datetime.now(UTC).strftime(
                                    "%Y-%m-%dT%H:%M:%SZ"
                                ),
                            }
                        ],
                    }
            return 200, {"success": True, "result": []}
        if "/user/tokens?" in url:
            is_owner = (headers or {}).get("Authorization") == "Bearer tok_owner_ro"
            tok_specs = (
                (
                    ("infra3-owner-prod00-w", "b-backups-secret"),
                    ("infra3-owner-data00-w", "b-backups-secret-s3"),
                    ("infra3-owner-dokploy00-w", "b-backups-secret-meta"),
                    ("infra3-owner-watchdog-w", "b-backups-secret-meta"),
                )
                if is_owner
                else (
                    ("infra3-r2-state-nonprod", "b-state-nonprod"),
                    ("infra3-bot-memory-rw", "b-bot"),
                )
            )
            return 200, {
                "success": True,
                "result": [
                    {
                        "name": name,
                        "status": "active",
                        "policies": [
                            {
                                "resources": {f"com.cloudflare.edge.r2.bucket.{bucket}": "*"},
                                "permission_groups": [
                                    {"name": "Workers R2 Storage Bucket Item Write"}
                                ],
                            }
                        ],
                    }
                    for name, bucket in tok_specs
                ],
            }
        return 404, {}

    monkeypatch.setattr(wr, "_http_json", fake_no_bypass_field)
    _, gprobs = wr.assess_governance(gov_cfg, repo="wangzitian0/infra3", gh_token="t")
    assert any(
        p == "governance_cannot_tell(gh_owner_bypass:cannot_tell:missing_bypass_actors)"
        for p in gprobs
    ), gprobs
    assert not any("missing_bypass)" in p for p in gprobs), gprobs

    # Report run prints failing check name; public issue keeps only closed codes and check names.
    posted_bodies: list[str] = []

    def fake_report_http(url, method="GET", headers=None, body=None, timeout=15.0):
        del timeout
        if url.endswith("/status"):
            return 200, fresh_status
        if url.endswith("/outages"):
            return 200, {"outages": []}
        if url.endswith("/heartbeat") and method == "POST":
            return 200, {"ok": True}
        if "/issues" in url and method == "GET":
            return 200, []
        if "/issues" in url and method == "POST":
            posted_bodies.append(str((body or {}).get("body", "")))
            return 201, {"number": 99}
        if "/b-backups-secret/lock" in url:
            return 200, {"success": True, "result": {"rules": []}}
        return fake_no_bypass_field(url, method=method, headers=headers, body=body)

    monkeypatch.setattr(wr, "_http_json", fake_report_http)
    monkeypatch.setattr(
        wr,
        "_check_gdrive_cold_freshness",
        lambda *_a, **_kw: ("gdrive_cold_backup_freshness", False, "stale:cloud/:72.0h"),
    )
    monkeypatch.setattr(wr, "send_feishu_report", lambda _c, _card: None)
    monkeypatch.setenv("WATCHDOG_REPORT_CONFIG_JSON", json.dumps(gov_cfg))
    monkeypatch.setenv("GITHUB_REPOSITORY", "wangzitian0/infra3")
    monkeypatch.setenv("GITHUB_TOKEN", "tok_gh_secret")
    assert wr.main(["--request-type", "report", "--mode", "daily"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert "gdrive_cold_backup_freshness" in out["failed_checks"]
    assert "gh_owner_bypass" in out["failed_checks"]
    assert set(out["codes"]) == {
        "governance_probe_unreachable_or_denied",
        "governance_policy_drift",
    }
    assert len(posted_bodies) == 1
    issue_body = posted_bodies[0]
    assert "`governance_probe_unreachable_or_denied`" in issue_body
    assert "`governance_policy_drift`" in issue_body
    assert "`gh_owner_bypass`" in issue_body
    assert "`gdrive_cold_backup_freshness`" in issue_body
    for forbidden in ("b-backups-secret", "tok_secret_ro", "tok_gh_secret", "acct_private"):
        assert forbidden not in issue_body


def test_cloudflare_watchdog_worker_multi_type_triggers() -> None:
    node_bin = shutil.which("node")
    assert node_bin is not None, "node runtime required for Watchdog Worker trigger test"
    worker_url = (ROOT / "services" / "watchdog" / "worker.js").as_uri()
    harness = f"""
import worker from {json.dumps(worker_url)};

let kvPuts = 0;
let sentCards = [];
let webhookTexts = [];
let targetStatus = {{ "https://a.example/": 200, "https://b.example/": 200 }};
globalThis.fetch = async (url, opts = {{}}) => {{
  const s = String(url);
  if (s.includes("/tenant_access_token/internal")) {{
    return new Response(
      JSON.stringify({{ code: 0, tenant_access_token: "tok-1" }}),
      {{ status: 200 }},
    );
  }}
  if (s.includes("/open-apis/im/v1/messages")) {{
    const body = JSON.parse(opts.body);
    sentCards.push(JSON.parse(body.content));
    return new Response(JSON.stringify({{ code: 0 }}), {{ status: 200 }});
  }}
  if (s === "https://hooks.example/alert") {{
    webhookTexts.push(JSON.parse(opts.body)?.content?.text || "");
    return new Response(JSON.stringify({{ code: 0 }}), {{ status: 200 }});
  }}
  if (s.includes("https://api.resend.com/emails")) {{
    return new Response(JSON.stringify({{ id: "e-1" }}), {{ status: 200 }});
  }}
  return new Response("ok", {{ status: targetStatus[s] ?? 500 }});
}};

import {{ createD1Shim }} from {json.dumps((ROOT / "tests" / "helpers" / "d1_shim.mjs").as_uri())};

const shim = createD1Shim();
const env = {{
  WATCHDOG_TARGETS_JSON: JSON.stringify([
    {{ name: "alpha", environment: "production", url: "https://a.example/", statuses: [200] }},
    {{ name: "beta", environment: "production", url: "https://b.example/", statuses: [200] }},
  ]),
  WATCHDOG_HEARTBEATS_JSON: JSON.stringify([
    {{
      environment: "production",
      name: "platform-alerting-probes",
      intervalSeconds: 60,
      missMultiplier: 3,
      maxAgeSeconds: 180,
      severity: "P0",
    }},
  ]),
  WATCHDOG_AUTH_TOKEN: "auth-tok",
  WATCHDOG_STATUS_TOKEN: "st-tok",
  WATCHDOG_RETRY_MS: "0",
  ALERT_WEBHOOK_URL: "https://hooks.example/alert",
  FEISHU_APP_ID: "cli_t",
  FEISHU_APP_SECRET: "sec_t",
  FEISHU_CHAT_ID: "oc_t",
  WATCHDOG_DB: shim.d1,
}};
const trig = (method, qs, body, tok = "auth-tok") =>
  worker.fetch(new Request(`https://w.example/trigger${{qs}}`, {{
    method,
    headers: {{
      Authorization: `Bearer ${{tok}}`,
      ...(body !== undefined ? {{ "Content-Type": "application/json" }} : {{}}),
    }},
    ...(body !== undefined
      ? {{ body: typeof body === "string" ? body : JSON.stringify(body) }}
      : {{}}),
  }}), env);

const unauth = (await trig("POST", "", {{ type: "status" }}, "wrong")).status;
const badJson = (await trig("POST", "", "{{bad")).status;
const badType = (await trig("POST", "", {{ type: "bogus" }})).status;
const runWithTarget = (await trig("POST", "", {{ type: "run", target: "alpha" }})).status;
const badTarget = (await trig("GET", "?type=probe&target=missing")).status;

// target-filtered probe checks only alpha and never writes D1 or sends alerts.
targetStatus["https://b.example/"] = 503;
const probeAlpha = await trig("GET", "?type=probe&target=alpha");
const probeAlphaBody = await probeAlpha.json();

// evaluate detects missing production heartbeat without writing D1 or sending alerts.
targetStatus["https://b.example/"] = 200;
const evalMissing = await trig("POST", "", {{ type: "evaluate" }});
const evalMissingBody = await evalMissing.json();

// notify_test delivers blue INFO card + webhook with zero D1 writes.
const ntResp = await trig("POST", "", {{ type: "notify_test" }});
const ntBody = await ntResp.json();
// Unconfigured email_heartbeat returns 503 with zero D1 writes.
const emailUnconf = await trig("POST", "", {{ type: "email_heartbeat" }});
const emailUnconfBody = await emailUnconf.json();
const kvAfterReadAndTest = shim.getWrites();

// Seed healthy heartbeat via /heartbeat and verify manual run coalesces healthy no-op writes.
const hbEnv = {{ ...env, HEARTBEAT_TOKEN: "hb-tok" }};
const seedHb = await worker.fetch(new Request("https://w.example/heartbeat", {{
  method: "POST",
  headers: {{ Authorization: "Bearer hb-tok", "Content-Type": "application/json" }},
  body: JSON.stringify({{
    schema: 2, environment: "production", name: "platform-alerting-probes",
    ok: true, failing_public_routes: [], detail: "ok",
  }}),
}}), hbEnv);
void seedHb;
const run1 = await trig("POST", "", {{ type: "run" }});
const putsAfterRun1 = shim.getWrites();
const run2 = await trig("POST", "", {{ type: "run" }});
const putsAfterRun2 = shim.getWrites();

// force_notify re-sends active fault even when already alerted.
targetStatus["https://a.example/"] = 503;
const runFault1 = await (await trig("POST", "", {{ type: "run" }})).json();
const runFault2 = await (await trig("POST", "", {{ type: "run" }})).json();
const runFaultForce = await (await trig("POST", "", {{ type: "run", force_notify: true }})).json();

const statusTrig = await (await trig("POST", "", {{ type: "status" }})).json();
const cronBeforeEmail = Number(statusTrig.schedules?.watchdog_cron?.last_sent_sec || 0);
const emailEnv = {{
  ...env,
  RESEND_API_KEY: "re_test",
  ALERT_EMAIL_TO: ["ops", "example.invalid"].join("@"),
  ALERT_EMAIL_FROM: ["wd", "example.invalid"].join("@"),
}};
const emailOkResp = await worker.fetch(new Request("https://w.example/trigger", {{
  method: "POST",
  headers: {{ Authorization: "Bearer auth-tok", "Content-Type": "application/json" }},
  body: JSON.stringify({{ type: "email_heartbeat" }}),
}}), emailEnv);
const emailOkBody = await emailOkResp.json();
const statusAfterEmail = await (await worker.fetch(new Request("https://w.example/status", {{
  headers: {{ Authorization: "Bearer st-tok" }},
}}), emailEnv)).json();
const emailSentAfter = Number(
  statusAfterEmail.schedules?.weekly_email_heartbeat?.last_sent_sec || 0
) > 0;
const cronUnchangedAfterEmail = Number(
  statusAfterEmail.schedules?.watchdog_cron?.last_sent_sec || 0
) === cronBeforeEmail;

console.log(JSON.stringify({{
  unauth, badJson, badType, runWithTarget, badTarget,
  probeAlphaStatus: probeAlpha.status,
  probeAlphaChecked: probeAlphaBody.checked,
  evalMissingStatus: evalMissing.status,
  evalMissingTri: evalMissingBody.tri_state,
  evalMissingHbFail: evalMissingBody.heartbeat_failures.length,
  ntStatus: ntResp.status,
  ntChannels: ntBody.channels,
  ntCardTemplate: sentCards[0]?.header?.template,
  emailUnconfStatus: emailUnconf.status,
  emailUnconfErr: emailUnconfBody.error,
  kvAfterReadAndTest,
  run1Status: run1.status,
  run2Status: run2.status,
  manualCoalesced: putsAfterRun2 === putsAfterRun1,
  runFault1Notified: runFault1.notified,
  runFault2Notified: runFault2.notified,
  runFaultForceNotified: runFaultForce.notified,
  statusTrigType: statusTrig.type,
  statusTrigTri: statusTrig.tri_state,
  emailOkStatus: emailOkResp.status,
  emailOkChannels: emailOkBody.channels,
  emailSentAfter,
  cronUnchangedAfterEmail,
  webhookCount: webhookTexts.length,
}}));
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
        check=True,
    )
    out = json.loads(proc.stdout.strip())
    assert out == {
        "unauth": 401,
        "badJson": 400,
        "badType": 400,
        "runWithTarget": 400,
        "badTarget": 404,
        "probeAlphaStatus": 200,
        "probeAlphaChecked": 1,
        "evalMissingStatus": 503,
        "evalMissingTri": "FAULT",
        "evalMissingHbFail": 1,
        "ntStatus": 200,
        "ntChannels": ["webhook", "feishu_app"],
        "ntCardTemplate": "blue",
        "emailUnconfStatus": 503,
        "emailUnconfErr": "email_channel_unconfigured",
        "kvAfterReadAndTest": 0,
        "run1Status": 200,
        "run2Status": 200,
        "manualCoalesced": True,
        "runFault1Notified": 1,
        "runFault2Notified": 0,
        "runFaultForceNotified": 1,
        "statusTrigType": "status",
        "statusTrigTri": "FAULT",
        "emailOkStatus": 200,
        "emailOkChannels": ["resend"],
        "emailSentAfter": True,
        "cronUnchangedAfterEmail": True,
        "webhookCount": 3,
    }


def test_watchdog_report_multi_type_requests_and_wildcard_token_rejection(
    monkeypatch, capsys, tmp_path: Path
) -> None:
    import scripts.watchdog_report as wr

    acct_hex = "0123456789abcdef0123456789abcdef"

    def make_tok_http(res_keys_map: dict[str, dict[str, str]]):
        def fake_http(url, method="GET", headers=None, body=None, timeout=15.0):
            del method, body, timeout
            if "/user/tokens?" in url:
                return 200, {
                    "success": True,
                    "result": [
                        {
                            "name": name,
                            "status": "active",
                            "policies": [
                                {
                                    "effect": "allow",
                                    "resources": rmap,
                                    "permission_groups": [
                                        {"name": "Workers R2 Storage Bucket Item Write"}
                                    ],
                                }
                            ],
                        }
                        for name, rmap in res_keys_map.items()
                    ],
                }
            return 200, {}

        return fake_http

    # Real Cloudflare `<32-hex>_default_<bucket>` resource keys pass strictly (.ai 2/2).
    ai_tok_http = make_tok_http(
        {
            "infra3-r2-state-nonprod": {
                f"com.cloudflare.edge.r2.bucket.{acct_hex}_default_b-nonprod": "*"
            },
            "infra3-bot-memory-rw": {
                f"com.cloudflare.edge.r2.bucket.{acct_hex}_default_b-bot": "*"
            },
        }
    )
    monkeypatch.setattr(wr, "_http_json", ai_tok_http)
    assert wr._check_cf_token_isolation(
        "b-prod",
        "b-nonprod",
        "b-bot",
        {"Authorization": "Bearer ai"},
    ) == (
        "cf_r2_token_isolation",
        True,
        "2/2 scoped",
    )

    # Wildcard `*` and `com.cloudflare.edge.r2.bucket.*` must fail closed.
    for bad_key in ("*", "com.cloudflare.edge.r2.bucket.*"):
        monkeypatch.setattr(
            wr,
            "_http_json",
            make_tok_http(
                {
                    "infra3-r2-state-nonprod": {bad_key: "*"},
                    "infra3-bot-memory-rw": {
                        f"com.cloudflare.edge.r2.bucket.{acct_hex}_default_b-bot": "*"
                    },
                }
            ),
        )
        _lbl, ok, detail = wr._check_cf_token_isolation("b-prod", "b-nonprod", "b-bot", {})
        assert ok is False
        assert "wildcard_or_unscoped:infra3-r2-state-nonprod" in detail

    # Multi-type request dispatch: governance, health, worker_run dry-run/force, notify_test.
    cfg = {
        "worker_base_url": "https://wd.invalid",
        "status_token": "st",
        "auth_token": "at",
        "governance": {
            "cf_watchdog_ro_token": "ro",
            "cf_account_id": acct_hex,
            "r2_state_prod_bucket": "b-prod",
            "r2_state_nonprod_bucket": "b-nonprod",
            "r2_backups_bucket": "b-bkp",
            "r2_bot_bucket": "b-bot",
        },
    }
    monkeypatch.setenv("WATCHDOG_REPORT_CONFIG_JSON", json.dumps(cfg))
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    monkeypatch.delenv("WATCHDOG_TRIGGER_JSON", raising=False)

    # 1. Governance fail-closed when missing governance block even without GITHUB_REPOSITORY.
    monkeypatch.setenv("WATCHDOG_REPORT_CONFIG_JSON", json.dumps({"worker_base_url": "u"}))
    assert wr.main(["--request-type", "governance", "--dry-run"]) == 0
    gov_miss = json.loads(capsys.readouterr().out)
    assert gov_miss["ok"] is False
    assert gov_miss["problems"] == ["governance_config_missing"]
    assert gov_miss["card"]["header"]["template"] == "red"

    # 2. Health request on offline files.
    st_f = tmp_path / "st.json"
    out_f = tmp_path / "out.json"
    st_f.write_text(
        json.dumps(
            {
                "ok": True,
                "age_sec": 30,
                "active_alerts": {},
                "heartbeats": {
                    "production:platform-alerting-probes": {"ok": True, "age_sec": 30}
                },
            }
        ),
        encoding="utf-8",
    )
    out_f.write_text(json.dumps({"outages": []}), encoding="utf-8")
    assert (
        wr.main(
            [
                "--request-type",
                "health",
                "--dry-run",
                "--status-file",
                str(st_f),
                "--outages-file",
                str(out_f),
            ]
        )
        == 0
    )
    health_out = json.loads(capsys.readouterr().out)
    assert health_out["request_type"] == "health"
    assert health_out["ok"] is True

    # 3. worker_run --dry-run downgrades to type="evaluate"; live --force-notify sends run.
    monkeypatch.setenv("WATCHDOG_REPORT_CONFIG_JSON", json.dumps(cfg))
    seen_triggers: list[tuple[str, dict | None]] = []

    def fake_trigger(url, method="GET", headers=None, body=None, timeout=15.0):
        del method, timeout
        assert headers and headers.get("Authorization") == "Bearer at"
        seen_triggers.append((url, body))
        return 200, {"ok": True, "type": (body or {}).get("type")}

    monkeypatch.setattr(wr, "_http_json", fake_trigger)
    assert wr.main(["--request-type", "worker_run", "--dry-run"]) == 0
    dry_run_out = json.loads(capsys.readouterr().out)
    assert dry_run_out["ok"] is True
    assert seen_triggers[-1] == ("https://wd.invalid/trigger", {"type": "evaluate"})

    assert wr.main(["--request-type", "worker_run", "--force-notify"]) == 0
    _ = capsys.readouterr()
    assert seen_triggers[-1] == (
        "https://wd.invalid/trigger",
        {"type": "run", "force_notify": True},
    )

    # 4. notify_test & email_heartbeat --dry-run skip HTTP delivery completely.
    before_nt = len(seen_triggers)
    assert wr.main(["--request-type", "notify_test", "--dry-run"]) == 0
    nt_out = json.loads(capsys.readouterr().out)
    assert nt_out["skipped_delivery"] is True
    assert wr.main(["--request-type", "email_heartbeat", "--dry-run"]) == 0
    eh_dry = json.loads(capsys.readouterr().out)
    assert eh_dry["skipped_delivery"] is True
    assert len(seen_triggers) == before_nt

    # 4b. live email_heartbeat & sanitized worker_response stdout (no raw failure URLs).
    assert wr.main(["--request-type", "email_heartbeat"]) == 0
    eh_live = json.loads(capsys.readouterr().out)
    assert eh_live["ok"] is True
    assert seen_triggers[-1] == ("https://wd.invalid/trigger", {"type": "email_heartbeat"})

    def fake_trigger_urls(url, method="GET", headers=None, body=None, timeout=15.0):
        del url, method, headers, body, timeout
        return 503, {
            "type": "evaluate",
            "tri_state": "FAULT",
            "checked": 2,
            "failures": [{"url": "https://secret-host.example/health"}],
            "target_failures": [{"url": "https://secret-host.example/health"}],
            "heartbeat_failures": [],
            "suppressed": ["other"],
        }

    monkeypatch.setattr(wr, "_http_json", fake_trigger_urls)
    assert wr.main(["--request-type", "worker_evaluate"]) == 1
    raw_eval = capsys.readouterr().out
    assert "secret-host.example" not in raw_eval
    eval_json = json.loads(raw_eval)
    assert eval_json["worker_response"]["failure_count"] == 1
    assert eval_json["worker_response"]["target_failure_count"] == 1
    assert eval_json["worker_response"]["suppressed_count"] == 1
    monkeypatch.setattr(wr, "_http_json", fake_trigger)

    # 5. WATCHDOG_TRIGGER_JSON valid & invalid payloads.
    monkeypatch.setenv(
        "WATCHDOG_TRIGGER_JSON", json.dumps({"request_type": "worker_probe", "target": "alpha"})
    )
    assert wr.main([]) == 0
    _ = capsys.readouterr()
    assert seen_triggers[-1] == (
        "https://wd.invalid/trigger",
        {"type": "probe", "target": "alpha"},
    )
    monkeypatch.setenv("WATCHDOG_TRIGGER_JSON", json.dumps({"request_type": "invalid_kind"}))
    assert wr.main([]) == 2
    _ = capsys.readouterr()


def test_runtime_guards_mountpoint_and_no_backup_mtime_false_green(tmp_path: Path) -> None:
    guard = ROOT / "scripts" / "runtime_guards.sh"
    snap = tmp_path / "snap.json"
    missing_bkp = tmp_path / "backup-status.json"
    no_containers = tmp_path / "docker-state.json"
    no_containers.write_text(json.dumps({"containers": {}}), encoding="utf-8")
    bin_dir = _make_stub_docker(tmp_path, no_containers, tmp_path / "docker.log")
    subprocess.run(
        [
            "bash", str(guard), "--mock-pct", "20", "--path", "/srv/rustfs",
            "--require-mountpoint", "--mock-unmounted",
            "--backup-status-file", str(missing_bkp),
            "--snapshot-out", str(snap),
        ],
        env={**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"},
        capture_output=True, text=True, check=True,
    )
    doc = json.loads(snap.read_text(encoding="utf-8"))
    assert "mount:/srv/rustfs:unmounted" in doc["unhealthy_containers"]
    assert doc["daily_backup_age_hours"] == 999
    assert doc["oom_count"] is None or isinstance(doc["oom_count"], int)
    for retired in ("arp_conflicts", "open_breakers", "retry_errors"):
        assert retired not in doc


def test_r023_arp_sysctl_extractor_rejects_arp_announce_zero(tmp_path: Path) -> None:
    import shutil

    from formal.model.extractors.breakers import extract_circuit_breaker_facts

    copy_root = tmp_path / "repo"
    for rel in (
        "scripts/runtime_guards.sh",
        "scripts/watchdog_report.py",
        "hosts/common/runtime_guards.yml",
        "hosts/common/tasks.yml",
        "services/otlp/alert_runner.py",
        "services/homer/alerts.yaml",
        "facts.yaml",
    ):
        dst = copy_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, dst)
    for cf in (ROOT / "services").glob("*/compose.yaml"):
        dst = copy_root / cf.relative_to(ROOT)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(cf, dst)
    for pb in (ROOT / "hosts").glob("*/playbook.yml"):
        dst = copy_root / pb.relative_to(ROOT)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(pb, dst)

    ok_res = extract_circuit_breaker_facts(copy_root)
    assert ok_res["present"] is True
    assert ok_res["storage_guard_ok"] is True
    assert ok_res["container_liveness_ok"] is True
    assert ok_res["arp_sysctl_ok"] is True

    tasks_copy = copy_root / "hosts" / "common" / "tasks.yml"
    orig_tasks = tasks_copy.read_text(encoding="utf-8")
    tasks_copy.write_text(
        orig_tasks.replace(
            "net.ipv4.conf.all.arp_announce = 2",
            "net.ipv4.conf.all.arp_announce = 0",
        ),
        encoding="utf-8",
    )
    assert extract_circuit_breaker_facts(copy_root)["arp_sysctl_ok"] is False

    # Disabling the ARP copy task with `when: false` must also fail.
    tasks_copy.write_text(
        orig_tasks.replace(
            "  when: not (infra3_converge_reloads_phase | default(false) | bool)\n"
            "  ansible.builtin.copy:\n"
            "    dest: /etc/sysctl.d/50-infra3-arp.conf",
            "  when: false\n"
            "  ansible.builtin.copy:\n"
            "    dest: /etc/sysctl.d/50-infra3-arp.conf",
        ),
        encoding="utf-8",
    )
    assert extract_circuit_breaker_facts(copy_root)["arp_sysctl_ok"] is False

    # Putting the sysctl path only in a shell comment must not satisfy reload-stamp tracking.
    tasks_copy.write_text(
        orig_tasks.replace(
            'check_and_run sysctl "sysctl --system" /etc/sysctl.d/50-infra3-arp.conf',
            '# /etc/sysctl.d/50-infra3-arp.conf\n      check_and_run sysctl "sysctl --system"',
        ),
        encoding="utf-8",
    )
    assert extract_circuit_breaker_facts(copy_root)["arp_sysctl_ok"] is False
    tasks_copy.write_text(orig_tasks, encoding="utf-8")

    # Dropping the non-reload-phase common/tasks.yml import on one host must fail.
    data_pb = copy_root / "hosts" / "data00" / "playbook.yml"
    orig_data_pb = data_pb.read_text(encoding="utf-8")
    data_pb.write_text(
        orig_data_pb.replace("ansible.builtin.import_tasks: ../common/tasks.yml", "debug: {}", 1),
        encoding="utf-8",
    )
    assert extract_circuit_breaker_facts(copy_root)["arp_sysctl_ok"] is False


def test_gateway00_guarded_without_backup_and_converge_reloads_wired() -> None:
    import services.otlp.alert_runner as ar

    assert "gateway00" in ar.DEFAULT_EXPECTED_HOSTS
    now = 1_000_000
    gw_snap = {
        "generated_at_unix": now, "disk_pct": 10, "oom_count": None,
        "unhealthy_containers": [],
        "daily_backup_age_hours": None, "weekly_backup_age_hours": None,
    }
    assert ar.evaluate_host_faults(
        {"gateway00": gw_snap}, ar.DEFAULT_THRESHOLDS,
        now_ts=now, expected_hosts=("gateway00",), optional_hosts=(),
    ) == []
    assert "/var/lib/infra3/cfg-stamps" in (
        ROOT / "hosts" / "common" / "tasks.yml"
    ).read_text(encoding="utf-8")
    for h in ("gateway00", "dokploy00", "data00", "prod00", "ubuntu100", "ubuntu102"):
        txt = (ROOT / "hosts" / h / "playbook.yml").read_text(encoding="utf-8")
        assert "../common/runtime_guards.yml" in txt
        assert "infra3_converge_reloads_phase: true" in txt


def test_issue159_watchdog_e2e_closure_and_ledger_clipping(tmp_path: Path, monkeypatch) -> None:
    import scripts.availability_ledger as al
    import scripts.watchdog_report as wr
    import services.otlp.alert_runner as ar

    # 1. Cross-month outage clips accurately into calendar December (744h) and trailing 365d.
    inc = tmp_path / "inc.jsonl"
    inc.write_text(
        json.dumps({"timestamp": "2026-11-30T23:00:00Z", "duration_minutes": 120}) + "\n",
        encoding="utf-8",
    )
    led = al.compute_ledger(
        ROOT / "formal/pinned/priors.yaml", inc, now=datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
    )
    assert led["current_month_downtime_hours"] == 1.0
    assert led["trailing_365d_downtime_hours"] == 2.0
    assert led["current_month_availability_pct"] == round(100.0 * (744.0 - 1.0) / 744.0, 4)

    # 2. watchdog_report rejects UNKNOWN tri_state, uses 180s SSOT, and renders D1 sla_rollups.
    assert wr.MAX_PROD_HB_AGE_SEC == 180
    assert wr.MAX_WORKER_AGE_SEC == 480
    unk_status = {
        "ok": True,
        "age_sec": 10,
        "tri_state": "UNKNOWN",
        "heartbeats": {
            "production:platform-alerting-probes": {
                "ok": None, "tri_state": "UNKNOWN", "age_sec": 10,
            }
        },
        "active_alerts": {},
    }
    probs = wr.assess_watchdog_health(unk_status)
    assert probs and "prod_probe_heartbeat_unknown" in wr.sanitize_public_problems(probs)
    card = wr.build_report_card(
        "daily",
        {
            **unk_status,
            "sla_rollups": {
                "production:platform-alerting-probes": {
                    "hours_7d": {"buckets": 2, "expected": 120, "received": 118, "healthy": 117},
                    "hours_30d": {"buckets": 4, "expected": 240, "received": 230, "healthy": 229},
                }
            },
        },
        led,
        [],
        "in sync",
    )
    assert "117/120" in card["elements"][0]["text"]["content"]
    assert "(D1 hourly)" in card["elements"][0]["text"]["content"]

    # 3. alert_runner short-circuits fetch_host_snapshots & suppresses host stale on CH outage.
    ch_calls = 0

    def fake_fetch(*_a, **_k):
        nonlocal ch_calls
        ch_calls += 1
        return {}

    monkeypatch.setattr(ar, "load_env_file", lambda _p: {})
    monkeypatch.setattr(
        ar, "build_probe_specs",
        lambda _c: [{"name": "clickhouse-otlp", "env": "production", "severity": "P0",
                     "kind": "http", "url": "http://x", "statuses": (200,),
                     "depends_on": None, "is_public": False}],
    )
    monkeypatch.setattr(ar, "run_probe", lambda _s: (False, "timeout"))
    monkeypatch.setattr(ar, "fetch_host_snapshots", fake_fetch)
    st_file = tmp_path / "runner_state.json"
    st_file.write_text(json.dumps({
        "items": {"host:prod00:disk": {"fails": 3, "passes": 0, "active": True, "paged": True}},
        "last_delivery_ok_at": None,
    }), encoding="utf-8")
    ar.run_cycle(state_file=st_file, ledger_file=tmp_path / "ledger.json")
    assert ch_calls == 0
    saved = json.loads(st_file.read_text(encoding="utf-8"))
    assert "host:prod00:stale" not in saved["items"]
    assert saved["items"]["host:prod00:disk"]["active"] is True

    # 4. worker.js /status exposes sla_rollups + schedules and falls back on webhook failure.
    node_bin = shutil.which("node")
    assert node_bin is not None
    worker_url = (ROOT / "services" / "watchdog" / "worker.js").as_uri()
    shim_url = (ROOT / "tests" / "helpers" / "d1_shim.mjs").as_uri()
    js_check = f"""
import worker from {json.dumps(worker_url)};
import {{ createD1Shim }} from {json.dumps(shim_url)};
const shim = createD1Shim();
let resend = 0;
globalThis.fetch = async (u) => {{
  const s = String(u);
  if (s.includes("hooks.example")) return new Response("err", {{ status: 500 }});
  if (s.includes("resend.com/emails")) {{ resend++; return new Response('{{"id":"e"}}'); }}
  return new Response("down", {{ status: 503 }});
}};
const env = {{
  WATCHDOG_DB: shim.d1,
  WATCHDOG_TARGETS: "https://t.example/",
  WATCHDOG_HEARTBEATS_JSON: JSON.stringify([
    {{ environment: "production", name: "platform-alerting-probes",
       intervalSeconds: 60, missMultiplier: 3, maxAgeSeconds: 180, severity: "P0" }},
    {{ environment: "production", name: "ops-checks-scheduler",
       maxAgeSeconds: 93600, severity: "P0" }},
  ]),
  HEARTBEAT_TOKEN: "hb", WATCHDOG_STATUS_TOKEN: "st",
  ALERT_WEBHOOK_URL: "https://hooks.example/",
  RESEND_API_KEY: "re", ALERT_EMAIL_TO: ["a", "example.invalid"].join("@"),
  ALERT_EMAIL_FROM: ["b", "example.invalid"].join("@"),
}};
const w = [];
await worker.scheduled({{}}, env, {{ waitUntil: (p) => w.push(p) }});
await Promise.all(w);
await worker.fetch(new Request("https://w.example/heartbeat", {{
  method: "POST",
  headers: {{ Authorization: "Bearer hb", "Content-Type": "application/json" }},
  body: JSON.stringify({{
    schema: 2, environment: "production", name: "ops-checks-scheduler",
    ok: true, report_mode: "weekly", detail: "weekly_report_sent",
  }}),
}}), env);
const st = await (await worker.fetch(new Request("https://w.example/status", {{
  headers: {{ Authorization: "Bearer st" }},
}}), env)).json();
console.log(JSON.stringify({{
  resend,
  weeklySent: Number(st.schedules?.weekly_report?.last_sent_sec || 0) > 0,
  exp7d: Number(
    st.sla_rollups?.["production:platform-alerting-probes"]?.hours_7d?.expected || 0
  ),
}}));
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", js_check],
        capture_output=True, text=True, check=True,
    )
    assert json.loads(proc.stdout.strip()) == {"resend": 1, "weeklySent": True, "exp7d": 60}


def test_issue160_single_and_ubuntu102_oom_alerts_and_podman_guard(tmp_path: Path) -> None:
    import services.otlp.alert_runner as ar

    now = 1_700_000_000
    assert "ubuntu102" not in ar.NO_DOCKER_HOSTS
    base_u102 = {
        "generated_at_unix": now - 5,
        "disk_pct": 20,
        "oom_count": 0,
        "daily_backup_age_hours": None,
        "weekly_backup_age_hours": None,
        "unhealthy_containers": [],
    }
    single_oom = ar.evaluate_host_faults(
        {"ubuntu102": {**base_u102, "oom_count": 1}},
        ar.DEFAULT_THRESHOLDS,
        now_ts=now,
        expected_hosts=(),
        optional_hosts=("ubuntu102",),
    )
    assert any(f["id"] == "host:ubuntu102:oom" and f["env"] == "staging" for f in single_oom)

    missing_oom = ar.evaluate_host_faults(
        {"ubuntu102": {**base_u102, "oom_count": None}},
        ar.DEFAULT_THRESHOLDS,
        now_ts=now,
        expected_hosts=(),
        optional_hosts=("ubuntu102",),
    )
    assert any(
        f["id"] == "host:ubuntu102:incomplete" and f["status"] == "UNKNOWN" for f in missing_oom
    )

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    for name, body in (
        ("docker", "#!/usr/bin/env bash\nexit 1\n"),
        (
            "podman",
            "#!/usr/bin/env bash\n"
            'if [ "$1" = "ps" ]; then echo c1; else echo true; fi\n',
        ),
        (
            "journalctl",
            "#!/usr/bin/env bash\n"
            'echo "Out of memory: Killed process 123 (chrome)"\n'
            'echo "oom-kill:constraint=CONSTRAINT_MEMCG"\n',
        ),
    ):
        p = fake_bin / name
        p.write_text(body, encoding="utf-8")
        p.chmod(0o755)
    snap = tmp_path / "snap.json"
    env = {**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}"}
    proc = subprocess.run(
        [
            "bash",
            str(ROOT / "scripts" / "runtime_guards.sh"),
            "--no-backup",
            "--mock-pct",
            "20",
            "--host-name",
            "ubuntu102",
            "--snapshot-out",
            str(snap),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "SNAPSHOT_OK" in proc.stdout
    assert json.loads(snap.read_text(encoding="utf-8"))["oom_count"] == 1

    # Failing journalctl must emit null (UNKNOWN), never fake-green 0.
    (fake_bin / "journalctl").write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
    snap_fail = tmp_path / "snap_fail.json"
    subprocess.run(
        [
            "bash",
            str(ROOT / "scripts" / "runtime_guards.sh"),
            "--no-backup",
            "--mock-pct",
            "20",
            "--host-name",
            "ubuntu102",
            "--snapshot-out",
            str(snap_fail),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(snap_fail.read_text(encoding="utf-8"))["oom_count"] is None


def test_issue307_oom_counted_once_after_docker_restart_and_on_podman(tmp_path: Path) -> None:
    import services.otlp.alert_runner as ar

    guard = SCRIPTS / "runtime_guards.sh"
    one_kill_journal = (
        "#!/usr/bin/env bash\n"
        'echo "oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=docker,task=tail"\n'
        'echo "Memory cgroup out of memory: Killed process 456 (tail) total-vm:40000kB"\n'
    )
    two_kills_journal = (
        one_kill_journal
        + 'echo "oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=docker,task=node"\n'
        + 'echo "Memory cgroup out of memory: Killed process 789 (node) total-vm:90000kB"\n'
    )

    # 1. Docker host after container restart (OOMKilled reset to false): 1 kill -> oom_count=1.
    d_state = tmp_path / "docker_state.json"
    d_log = tmp_path / "docker.log"
    d_state.write_text(
        json.dumps(
            {
                "containers": {
                    "c1": {
                        "name": "oomprobe",
                        "status": "running",
                        "policy": "on-failure",
                        "oom": False,
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    d_bin = _make_stub_docker(tmp_path, d_state, d_log)
    (d_bin / "journalctl").write_text(one_kill_journal, encoding="utf-8")
    (d_bin / "journalctl").chmod(0o755)
    d_snap = tmp_path / "docker_snap.json"
    d_env = {**os.environ, "PATH": f"{d_bin}:{os.environ['PATH']}"}
    subprocess.run(
        [
            "bash", str(guard), "--no-backup", "--mock-pct", "20",
            "--host-name", "ubuntu100", "--snapshot-out", str(d_snap),
        ],
        env=d_env, capture_output=True, text=True, check=True,
    )
    d_doc = json.loads(d_snap.read_text(encoding="utf-8"))
    assert d_doc["oom_count"] == 1
    faults = ar.evaluate_host_faults(
        {"ubuntu100": d_doc},
        ar.DEFAULT_THRESHOLDS,
        now_ts=int(d_doc["generated_at_unix"]),
        expected_hosts=("ubuntu100",),
    )
    assert any(f["id"] == "host:ubuntu100:oom" for f in faults)

    # 2. Rootless podman with OOMKilled=true and 1 kill's kernel lines -> 1; 2 kills -> 2.
    p_bin = tmp_path / "podman_case" / "bin"
    p_bin.mkdir(parents=True)
    for name, body in (
        ("docker", "#!/usr/bin/env bash\nexit 1\n"),
        ("podman", '#!/usr/bin/env bash\nif [ "$1" = "ps" ]; then echo c1; else echo true; fi\n'),
        ("journalctl", one_kill_journal),
    ):
        fp = p_bin / name
        fp.write_text(body, encoding="utf-8")
        fp.chmod(0o755)
    p_env = {**os.environ, "PATH": f"{p_bin}:{os.environ['PATH']}"}
    p_snap1 = tmp_path / "podman_snap1.json"
    subprocess.run(
        [
            "bash", str(guard), "--no-backup", "--mock-pct", "20",
            "--host-name", "ubuntu102", "--snapshot-out", str(p_snap1),
        ],
        env=p_env, capture_output=True, text=True, check=True,
    )
    assert json.loads(p_snap1.read_text(encoding="utf-8"))["oom_count"] == 1

    (p_bin / "journalctl").write_text(two_kills_journal, encoding="utf-8")
    p_snap2 = tmp_path / "podman_snap2.json"
    subprocess.run(
        [
            "bash", str(guard), "--no-backup", "--mock-pct", "20",
            "--host-name", "ubuntu102", "--snapshot-out", str(p_snap2),
        ],
        env=p_env, capture_output=True, text=True, check=True,
    )
    assert json.loads(p_snap2.read_text(encoding="utf-8"))["oom_count"] == 2

    # 3. Docker host with 2 kills' kernel lines and OOMKilled=false -> 2.
    (d_bin / "journalctl").write_text(two_kills_journal, encoding="utf-8")
    d_snap2 = tmp_path / "docker_snap2.json"
    subprocess.run(
        [
            "bash", str(guard), "--no-backup", "--mock-pct", "20",
            "--host-name", "ubuntu100", "--snapshot-out", str(d_snap2),
        ],
        env=d_env, capture_output=True, text=True, check=True,
    )
    assert json.loads(d_snap2.read_text(encoding="utf-8"))["oom_count"] == 2


def test_issue160_staging_reset_cleans_top_level_and_guards_teardown_deadline(
    tmp_path: Path,
) -> None:
    src = (ROOT / "scripts" / "staging_reset.sh").read_text(encoding="utf-8")
    srv_dir = tmp_path / "srv" / "infra3-staging" / "canary"
    sub_dir = srv_dir / "pg"
    hidden_dir = srv_dir / ".cache"
    sub_dir.mkdir(parents=True)
    hidden_dir.mkdir(parents=True)
    top_file = srv_dir / "app.db"
    nested_file = sub_dir / "PG_VERSION"
    hidden_file = hidden_dir / "stale"
    top_file.write_text("stale", encoding="utf-8")
    nested_file.write_text("16", encoding="utf-8")
    hidden_file.write_text("stale", encoding="utf-8")

    code_dir = tmp_path / "etc" / "dokploy" / "compose" / "canary" / "code"
    code_dir.mkdir(parents=True)
    (code_dir / "compose.yaml").write_text("services:\n  app:\n    image: x\n", encoding="utf-8")

    patched = (
        src.replace("/etc/dokploy/compose", str(tmp_path / "etc" / "dokploy" / "compose"))
        .replace("/srv/infra3-staging", str(tmp_path / "srv" / "infra3-staging"))
        .replace("/srv/rustfs-staging", str(tmp_path / "srv" / "rustfs-staging"))
    )
    script = tmp_path / "staging_reset_test.sh"
    script.write_text(patched, encoding="utf-8")
    script.chmod(0o755)

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    marker = tmp_path / "compose.log"
    for name, body in (
        ("hostname", "#!/usr/bin/env bash\necho ubuntu100\n"),
        ("sudo", '#!/usr/bin/env bash\nexec "$@"\n'),
        ("timeout", '#!/usr/bin/env bash\nshift\nexec "$@"\n'),
        ("docker", f'#!/usr/bin/env bash\necho "$*" >> "{marker}"\n'),
        (
            "date",
            '#!/usr/bin/env bash\n'
            'cfile="${FAKE_DATE_FILE}"\n'
            'n=$(cat "$cfile" 2>/dev/null || echo 0)\n'
            'echo $((n + 1)) > "$cfile"\n'
            'if [ "$n" -eq 0 ]; then echo 1000; '
            'elif [ "$n" -le 2 ] && [ -n "${FAKE_NOW_BEFORE_WIPE:-}" ]; then echo 1010; '
            'else echo "${FAKE_NOW_AFTER_START:-1010}"; fi\n',
        ),
    ):
        p = fake_bin / name
        p.write_text(body, encoding="utf-8")
        p.chmod(0o755)

    date_file = tmp_path / "date_count"
    env_ok = {
        **os.environ,
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "FAKE_DATE_FILE": str(date_file),
        "FAKE_NOW_AFTER_START": "1010",
    }
    subprocess.run(["bash", str(script)], env=env_ok, capture_output=True, text=True, check=True)
    assert not top_file.exists()
    assert not nested_file.exists()
    assert not hidden_file.exists()

    # Exhausted budget before teardown aborts BEFORE compose down or wiping state.
    top_file.write_text("keep-me", encoding="utf-8")
    nested_file.write_text("16", encoding="utf-8")
    hidden_file.write_text("keep-me", encoding="utf-8")
    marker.write_text("", encoding="utf-8")
    date_file.write_text("0", encoding="utf-8")
    env_late = {
        **env_ok,
        "FAKE_NOW_AFTER_START": "1290",  # 10s left <= 15s teardown reserve
    }
    res_late = subprocess.run(
        ["bash", str(script)], env=env_late, capture_output=True, text=True, check=False
    )
    assert res_late.returncode == 1
    assert "tearing down" in res_late.stderr
    assert marker.read_text(encoding="utf-8") == ""
    assert top_file.exists() and nested_file.exists() and hidden_file.exists()

    # Exhausted budget after teardown aborts BEFORE wiping bind-mounted state.
    date_file.write_text("0", encoding="utf-8")
    env_wipe_late = {
        **env_ok,
        "FAKE_NOW_BEFORE_WIPE": "1",
        "FAKE_NOW_AFTER_START": "1280",  # 20s left <= 30s wipe reserve
    }
    res_wipe = subprocess.run(
        ["bash", str(script)], env=env_wipe_late, capture_output=True, text=True, check=False
    )
    assert res_wipe.returncode == 1
    assert "clearing staging" in res_wipe.stderr
    assert top_file.exists() and nested_file.exists() and hidden_file.exists()
