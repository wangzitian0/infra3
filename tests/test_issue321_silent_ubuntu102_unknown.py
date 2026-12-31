"""Tests for Issue #321: silent or stale ubuntu102 reports UNKNOWN without paging."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from tests.test_design_values import BASH, GUARD, design_value

ROOT = Path(__file__).resolve().parents[1]


def _load_alert_runner():
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from services.otlp import alert_runner

    return alert_runner


def _fresh_snap(now_ts: int, host: str, **overrides: Any) -> dict[str, Any]:
    snap: dict[str, Any] = {
        "host": host,
        "generated_at_unix": now_ts - 10,
        "disk_pct": 20,
        "oom_count": 0,
        "unhealthy_containers": [],
        "running_containers": [],
        "daily_backup_age_hours": None if host in ("ubuntu100", "gateway00", "ubuntu102") else 4,
        "weekly_backup_age_hours": 24 if host == "ubuntu100" else None,
        "cf_rescue_ok": True,
        "ts_rescue_ok": True,
    }
    snap.update(overrides)
    return snap


def test_missing_and_stale_ubuntu102_emit_non_paging_unknown() -> None:
    ar = _load_alert_runner()
    now_ts = int(time.time())

    absent = ar.evaluate_host_faults(
        {},
        dict(ar.DEFAULT_THRESHOLDS),
        now_ts=now_ts,
        expected_hosts=(),
        optional_hosts=("ubuntu102",),
    )
    assert len(absent) == 1
    assert absent[0]["id"] == "host:ubuntu102:stale"
    assert absent[0]["env"] == "staging"
    assert absent[0]["status"] == "UNKNOWN"
    assert absent[0]["severity"] == "INFO"
    assert absent[0]["page"] is False

    stale = ar.evaluate_host_faults(
        {
            "ubuntu102": _fresh_snap(
                now_ts,
                "ubuntu102",
                generated_at_unix=now_ts - (ar.HOST_STALE_SEC + 1),
                disk_pct=95,
                oom_count=3,
            )
        },
        dict(ar.DEFAULT_THRESHOLDS),
        now_ts=now_ts,
        expected_hosts=(),
        optional_hosts=("ubuntu102",),
    )
    assert len(stale) == 1
    assert stale[0]["id"] == "host:ubuntu102:stale"
    assert stale[0]["status"] == "UNKNOWN"
    assert stale[0]["severity"] == "INFO"
    assert stale[0]["page"] is False


def test_run_cycle_silent_ubuntu102_tracks_unknown_without_paging_or_sla_drop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ar = _load_alert_runner()
    now_ts = int(time.time())
    state_file = tmp_path / "runner_state.json"
    ledger_file = tmp_path / "ledger.json"
    delivered: list[tuple[str, dict[str, Any]]] = []
    heartbeats: list[dict[str, Any]] = []

    base_snaps = {h: _fresh_snap(now_ts, h) for h in ar.DEFAULT_EXPECTED_HOSTS}
    monkeypatch.setattr(
        ar,
        "load_env_file",
        lambda _p: {"HEARTBEAT_URL": "https://wd.example.invalid/hb", "HEARTBEAT_TOKEN": "tok"},
    )
    monkeypatch.setattr(ar, "build_probe_specs", lambda _c: [])
    monkeypatch.setattr(ar, "fetch_host_snapshots", lambda *_a, **_kw: base_snaps)
    monkeypatch.setattr(
        ar,
        "deliver_card",
        lambda _cfg, card, *, env_name="production": delivered.append((env_name, card)),
    )
    monkeypatch.setattr(
        ar,
        "_http_req",
        lambda _u, method="GET", headers=None, body=None, timeout=8.0: (
            heartbeats.append(json.loads(body.decode("utf-8")))
            if method == "POST" and body
            else None,
            (200, '{"ok":true}'),
        )[1],
    )

    for _ in range(4):
        ar.run_cycle(state_file=state_file, ledger_file=ledger_file)

    assert delivered == []
    state = json.loads(state_file.read_text(encoding="utf-8"))
    rec = state["items"]["host:ubuntu102:stale"]
    assert rec["status"] == "UNKNOWN"
    assert rec["active"] is True
    assert rec["paged"] is False

    ledger = json.loads(ledger_file.read_text(encoding="utf-8"))
    assert sum(d["healthy"] for d in ledger["days"].values()) == sum(
        d["total"] for d in ledger["days"].values()
    )
    assert heartbeats[-1]["summary"]["hosts"]["ubuntu102"] == {
        "status": "UNKNOWN",
        "disk": None,
        "bkp_h": None,
        "age_s": None,
    }


def test_run_cycle_fresh_ubuntu102_unit_failure_still_pages_staging_p1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ar = _load_alert_runner()
    now_ts = int(time.time())
    state_file = tmp_path / "runner_state.json"
    ledger_file = tmp_path / "ledger.json"
    delivered: list[tuple[str, dict[str, Any]]] = []

    snaps = {
        **{h: _fresh_snap(now_ts, h) for h in ar.DEFAULT_EXPECTED_HOSTS},
        "ubuntu102": _fresh_snap(
            now_ts,
            "ubuntu102",
            unhealthy_containers=["systemd:infra3-bot-otlp-heartbeat.service"],
        ),
    }
    monkeypatch.setattr(ar, "load_env_file", lambda _p: {})
    monkeypatch.setattr(ar, "build_probe_specs", lambda _c: [])
    monkeypatch.setattr(ar, "fetch_host_snapshots", lambda *_a, **_kw: snaps)
    monkeypatch.setattr(
        ar,
        "deliver_card",
        lambda _cfg, card, *, env_name="production": delivered.append((env_name, card)),
    )

    for _ in range(ar.FAILURE_THRESHOLD):
        ar.run_cycle(state_file=state_file, ledger_file=ledger_file)

    assert len(delivered) == 1
    env_name, card = delivered[0]
    assert env_name == "staging"
    assert "P1: host/ubuntu102" in card["header"]["title"]["content"]


def test_a_report_from_a_podman_vm_says_what_it_did_not_read(tmp_path: Path) -> None:
    # Nothing but these is on PATH: a real podman is out of reach.
    for tool in ("awk", "dirname", "grep", "id", "mkdir", "python3", "sort", "timeout"):
        found = shutil.which(tool)
        assert found, tool
        (tmp_path / tool).symlink_to(found)
    (tmp_path / "podman").write_text(
        """#!/bin/sh
case "$*" in
*Status*) printf 'sick\\trunning\\tUp 1 hour (unhealthy)\\n';;
"ps --format"*) echo sick;;
ps*) echo c1;;
inspect*) echo false;;
esac
""",
        encoding="utf-8",
    )
    (tmp_path / "podman").chmod(0o755)
    command = [BASH, str(GUARD), "--no-backup", "--mock-pct", "20", "--host-name", "stub"]
    command += ["--snapshot-out", str(tmp_path / "report.json")]
    subprocess.run(command, env={"PATH": str(tmp_path)}, check=True, timeout=60)
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    # A container is unhealthy here: an empty list would say that it was read and is well.
    marked = report["unhealthy_containers"] != []
    assert marked is design_value("report_marks_unread_containers_as_missing")
