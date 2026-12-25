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

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def test_runtime_guards_storage_halt_and_arp_conflicts(tmp_path: Path) -> None:
    guard = SCRIPTS / "runtime_guards.sh"
    halt_flag = tmp_path / "halt.flag"
    ok_res = subprocess.run(
        ["bash", str(guard), "--check-storage", "--mock-pct", "74", "--halt-flag", str(halt_flag)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "STATUS=OK" in ok_res.stdout
    assert not halt_flag.exists()

    halt_res = subprocess.run(
        ["bash", str(guard), "--check-storage", "--mock-pct", "86", "--halt-flag", str(halt_flag)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "STATUS=HALT" in halt_res.stdout
    assert halt_flag.is_file()

    neigh = tmp_path / "neigh.txt"
    neigh.write_text(
        "10.73.1.20 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n"
        "10.73.1.20 dev eth0 lladdr aa:bb:cc:dd:ee:02 STALE\n"
        "10.73.1.30 dev eth0 lladdr aa:bb:cc:dd:ee:03 REACHABLE\n",
        encoding="utf-8",
    )
    arp_res = subprocess.run(
        ["bash", str(guard), "--check-arp", "--neigh-file", str(neigh)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "ARP_CONFLICTS=1" in arp_res.stdout
    assert "CONFLICT ip=10.73.1.20" in arp_res.stderr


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
    return bin_dir


def test_runtime_guards_snapshot_export_and_no_container_lifecycle_interference(
    tmp_path: Path,
) -> None:
    guard = SCRIPTS / "runtime_guards.sh"
    state_file = tmp_path / "docker_state.json"
    log_file = tmp_path / "docker.log"
    halt_flag = tmp_path / "halt.flag"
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

    r_halt = subprocess.run(
        [
            "bash",
            str(guard),
            "--check-storage",
            "--mock-pct",
            "90",
            "--halt-flag",
            str(halt_flag),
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
    assert "STATUS=HALT pct=90" in r_halt.stdout
    assert "SNAPSHOT_OK" in r_halt.stdout
    assert halt_flag.is_file()
    docker_calls = log_file.read_text(encoding="utf-8")
    assert "start " not in docker_calls
    assert "stop " not in docker_calls
    snap = json.loads(snap_file.read_text(encoding="utf-8"))
    assert snap["disk_pct"] == 90
    assert snap["oom_count"] == 1
    assert snap["daily_backup_age_hours"] == 2
    # Values that this script does not measure are null, never a healthy constant.
    for unmeasured in ("weekly_backup_age_hours", "open_breakers", "cf_rescue_ok", "ts_rescue_ok"):
        assert snap[unmeasured] is None

    # Evaluator consumes the exported snapshot directly and flags DISK_WARN.
    r_eval = subprocess.run(
        [sys.executable, str(SCRIPTS / "homer_alert_evaluator.py"), "--snapshot", str(snap_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_eval.returncode == 2
    assert any(a["code"] == "DISK_WARN" for a in json.loads(r_eval.stdout)["alerts"])


def test_bot_os_guardian_breaker_quota_and_recall(tmp_path: Path) -> None:
    guardian = SCRIPTS / "bot_os_guardian.py"
    sf = tmp_path / "state.json"
    base = [sys.executable, str(guardian), "--state-file", str(sf)]

    # First two identical errors stay CLOSED; third opens breaker (exit 2).
    for expected_rc in (0, 0, 2):
        r = subprocess.run(
            [*base, "record-error", "--task", "t1", "--error", "boom"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert r.returncode == expected_rc
    assert json.loads(r.stdout)["breaker"] == "OPEN"

    # Hard spend cap enforcement.
    assert (
        subprocess.run(
            [*base, "check-quota", "--spend-cents", "900", "--monthly-cap-cents", "1000"],
            check=False,
        ).returncode
        == 0
    )
    assert (
        subprocess.run(
            [*base, "check-quota", "--spend-cents", "1000", "--monthly-cap-cents", "1000"],
            check=False,
        ).returncode
        == 2
    )

    # Allowlisted recipient is READY immediately; stranger waits 600s and can be recalled.
    r_allow = subprocess.run(
        [
            *base,
            "enqueue-egress",
            "--recipient",
            "owner-allowlisted",
            "--subject",
            "hi",
            "--body",
            "ok",
            "--allowlist",
            "owner-allowlisted",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(r_allow.stdout)["status"] == "READY"

    r_stranger = subprocess.run(
        [
            *base,
            "enqueue-egress",
            "--recipient",
            "stranger-recipient",
            "--subject",
            "ext",
            "--body",
            "draft",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    rec = json.loads(r_stranger.stdout)
    assert rec["status"] == "PENDING_RECALL"
    assert rec["delay_sec"] == 600

    r_cancel = subprocess.run(
        [*base, "recall-egress", "--id", rec["id"]],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(r_cancel.stdout)["status"] == "RECALLED"


def test_homer_alert_evaluator_six_red_conditions_and_stale_unknown(tmp_path: Path) -> None:
    alerts_cfg = yaml.safe_load((ROOT / "services/homer/alerts.yaml").read_text(encoding="utf-8"))
    eval_script = SCRIPTS / "homer_alert_evaluator.py"
    now = int(time.time())

    # Stale snapshot must return UNKNOWN (exit 3).
    stale_snap = tmp_path / "stale.json"
    stale_snap.write_text(json.dumps({"generated_at_unix": now - 999}), encoding="utf-8")
    r_stale = subprocess.run(
        [sys.executable, str(eval_script), "--snapshot", str(stale_snap)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_stale.returncode == 3
    assert json.loads(r_stale.stdout)["status"] == "UNKNOWN"

    # Healthy fresh snapshot returns GREEN (exit 0).
    base_snap = {
        "generated_at_unix": now,
        "disk_pct": 40,
        "oom_count": 0,
        "daily_backup_age_hours": 10,
        "weekly_backup_age_hours": 24,
        "arp_conflicts": 0,
        "open_breakers": 0,
        "retry_errors": 0,
        "cf_rescue_ok": True,
        "ts_rescue_ok": True,
    }
    cases = [
        ("DISK_WARN", {"disk_pct": alerts_cfg["STORAGE_WARN_PCT"]}),
        ("CONTAINER_OOM", {"oom_count": 2}),
        ("DAILY_BACKUP_STALE", {"daily_backup_age_hours": 49}),
        ("WEEKLY_BACKUP_STALE", {"weekly_backup_age_hours": 193}),
        ("ARP_CONFLICT", {"arp_conflicts": 1}),
        ("L4_BREAKER_OPEN", {"open_breakers": 1}),
        ("RESCUE_DOOR_DOWN", {"cf_rescue_ok": False}),
    ]
    for expected_code, override in cases:
        snap = tmp_path / f"{expected_code}.json"
        snap.write_text(json.dumps({**base_snap, **override}), encoding="utf-8")
        r = subprocess.run(
            [sys.executable, str(eval_script), "--snapshot", str(snap)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert r.returncode == 2
        codes = {a["code"] for a in json.loads(r.stdout)["alerts"]}
        assert expected_code in codes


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

const kvStore = new Map();
const env = {{
  WATCHDOG_TARGETS: "https://a.example/health, https://b.example/access",
  ALERT_WEBHOOK_URL: "https://hooks.example/alert",
  CF_ACCESS_CLIENT_ID: "cid-watchdog",
  WATCHDOG_RETRY_MS: "0",
  CF_ACCESS_CLIENT_SECRET: "csec-watchdog",
  WATCHDOG_STATE: {{
    async get(k) {{ return kvStore.get(k) ?? null; }},
    async put(k, v) {{ kvStore.set(k, v); }},
    async delete(k) {{ kvStore.delete(k); }},
  }},
}};

// 1. Healthy 200 on all targets returns 200 and sends ZERO webhooks.
statusMap = {{ "https://a.example/health": 200, "https://b.example/access": 200 }};
const okResp = await worker.fetch(new Request("https://watchdog.example/"), env);
const okBody = await okResp.json();

// 2. Access 302/403 or network throw via scheduled() Cron is now treated as RED failure!
statusMap = {{ "https://a.example/health": "THROW", "https://b.example/access": 302 }};
let waited = [];
await worker.scheduled({{}}, env, {{ waitUntil: (p) => waited.push(p) }});
await Promise.all(waited);

// 3. Repeated identical outage on next Cron tick sends 0 duplicate webhooks via WATCHDOG_STATE KV.
waited = [];
await worker.scheduled({{}}, env, {{ waitUntil: (p) => waited.push(p) }});
await Promise.all(waited);

// 4. Direct HTTP fetch() still reports 503 with both failing endpoints.
const failResp = await worker.fetch(new Request("https://watchdog.example/"), env);
const failBody = await failResp.json();

// 5. Recovery writes one finished outage for the availability ledger.
kvStore.set("outage_since_ms", String(Date.now() - 6 * 60000));
statusMap = {{ "https://a.example/health": 200, "https://b.example/access": 200 }};
waited = [];
await worker.scheduled({{}}, env, {{ waitUntil: (p) => waited.push(p) }});
await Promise.all(waited);
const incident = JSON.parse(kvStore.get("incidents").trim());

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
  keptAfterReject ??= kvStore.has("outage_since_ms");
}}
const sentAfterReject = webhookCalls.length - sentBefore;

// 7. A storage fault does not hold back the alert.
const broken = async () => {{ throw new Error("kv_down"); }};
const brokenEnv = {{ ...env, WATCHDOG_STATE: {{ get: broken, put: broken, delete: broken }} }};
const sentBeforeKvFault = webhookCalls.length;
waited = [];
await worker.scheduled({{}}, brokenEnv, {{ waitUntil: (p) => waited.push(p) }});
await Promise.allSettled(waited);
const sentWithBrokenKv = webhookCalls.length - sentBeforeKvFault;

console.log(JSON.stringify({{
  okStatus: okResp.status,
  okFailures: okBody.failures.length,
  probeRedirect: seenProbeOpts[0]?.redirect,
  probeHasAccessId: seenProbeOpts[0]?.headers?.["CF-Access-Client-Id"] === "cid-watchdog",
  failStatus: failResp.status,
  failCount: failBody.failures.length,
  scheduledPlusFetchWebhooks: sentBefore,
  firstWebhookType: webhookCalls[0]?.msg_type,
  firstFailureCount: webhookCalls[0]?.content?.text.split("\\n").length - 1,
  incidentMinutes: incident.duration_minutes,
  sentAfterReject,
  sentWithBrokenKv,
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
        "outageKeptAfterReject": True,
    }


def test_alert_evaluator_sends_each_new_alert_once(tmp_path: Path) -> None:
    received: list[dict] = []
    codes = [19001] + [0] * 9  # Feishu rejects the first message with HTTP 200

    class Hook(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"code": codes[len(received) - 1]}).encode())

        def log_message(self, *args: object) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Hook)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    snap = tmp_path / "snap.json"
    cmd = [sys.executable, str(SCRIPTS / "homer_alert_evaluator.py"), "--snapshot", str(snap)]
    cmd += ["--notify-state", str(tmp_path / "state.json")]
    url = f"http://127.0.0.1:{server.server_port}/hook"

    def run(webhook: str = url, **values: int) -> int:
        snap.write_text(json.dumps({"generated_at_unix": int(time.time()), **values}))
        env = {**os.environ, "ALERT_WEBHOOK_URL": webhook}
        return subprocess.run(cmd, env=env, capture_output=True, check=False).returncode

    try:
        assert run(webhook="", disk_pct=90) == 1  # no channel: fail, do not stay silent
        assert run(disk_pct=90) == 1  # rejected, so not recorded as sent
        assert run(disk_pct=90) == 2  # sent
        assert run(disk_pct=91) == 2  # still red: no repeat
        assert len(received) == 2
        assert run(disk_pct=91, oom_count=2) == 2
        assert "CONTAINER_OOM" in received[-1]["content"]["text"]
        assert "DISK_WARN" not in received[-1]["content"]["text"]
        # Unmeasured values keep the host UNKNOWN; a cleared alert must still fire again.
        assert run(disk_pct=50) == 3
        assert run(disk_pct=90) == 2
        assert "DISK_WARN" in received[-1]["content"]["text"]
        # A dead guard timer is an alert too, sent once, and does not forget the open one.
        sent = len(received)
        assert run(generated_at_unix=1) == 3
        assert run(generated_at_unix=1) == 3
        assert len(received) == sent + 1
        assert "GUARD_SNAPSHOT_STALE" in received[-1]["content"]["text"]
        assert run(disk_pct=90) == 2
        assert len(received) == sent + 1
        snap.write_text("{broken", encoding="utf-8")
        assert subprocess.run(cmd, env=os.environ | {"ALERT_WEBHOOK_URL": url}).returncode == 3
        # The webhook URL is a secret: it never reaches the log.
        bad = {**os.environ, "ALERT_WEBHOOK_URL": "open.example/hook/s3cret-token"}
        snap.write_text(json.dumps({"generated_at_unix": int(time.time()), "oom_count": 5}))
        leak = subprocess.run(cmd, env=bad, capture_output=True, text=True, check=False)
        assert leak.returncode == 1
        assert "s3cret-token" not in leak.stdout + leak.stderr
    finally:
        server.shutdown()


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
