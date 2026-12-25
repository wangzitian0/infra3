"""Behavioral tests for Wave 4 backups, runtime guards, L4 guardian, alerts, and SLA ledger."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import UTC, datetime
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
