"""Behavioral tests for Issue #300 Slice 2: isolate backup failures from R-003 SLA."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
GUARD_SCRIPT = ROOT / "scripts" / "runtime_guards.sh"


def _load_alert_runner():
    otlp_dir = str(ROOT / "services" / "otlp")
    if otlp_dir not in sys.path:
        sys.path.insert(0, otlp_dir)
    import alert_runner

    return alert_runner


def _make_stub_systemctl(tmp_path: Path, failed_units: list[str]) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    systemctl = bin_dir / "systemctl"
    lines = "\n".join(
        f"{unit} loaded failed failed stub unit" for unit in failed_units
    )
    systemctl.write_text(
        f"#!/bin/sh\ncat <<'EOF'\n{lines}\nEOF\n",
        encoding="utf-8",
    )
    systemctl.chmod(0o755)
    return bin_dir


def test_runtime_guards_splits_failed_backup_verify_unit(tmp_path: Path) -> None:
    bin_dir = _make_stub_systemctl(
        tmp_path, ["infra3-backup-verify.service", "foo.service"]
    )
    # A host with no container: every read succeeds and lists nothing.
    (bin_dir / "docker").write_text("#!/bin/sh\n", encoding="utf-8")
    (bin_dir / "docker").chmod(0o755)
    snap_file = tmp_path / "snapshot.json"
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}

    subprocess.run(
        [
            "bash",
            str(GUARD_SCRIPT),
            "--mock-pct",
            "40",
            "--snapshot-out",
            str(snap_file),
            "--check-systemd",
            "--host-name",
            "prod00",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    snap = json.loads(snap_file.read_text(encoding="utf-8"))
    assert snap["failed_backup_units"] == ["systemd:infra3-backup-verify.service"]
    assert snap["unhealthy_containers"] == ["systemd:foo.service"]

    # --no-backup must not suppress a genuinely failed infra3-backup-verify.service.
    no_bkp_snap = tmp_path / "snapshot_no_backup.json"
    subprocess.run(
        [
            "bash",
            str(GUARD_SCRIPT),
            "--mock-pct",
            "40",
            "--snapshot-out",
            str(no_bkp_snap),
            "--check-systemd",
            "--no-backup",
            "--host-name",
            "gateway00",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    snap_nb = json.loads(no_bkp_snap.read_text(encoding="utf-8"))
    assert snap_nb["failed_backup_units"] == ["systemd:infra3-backup-verify.service"]
    assert snap_nb["unhealthy_containers"] == ["systemd:foo.service"]

    # When no backup unit failed, failed_backup_units stays an empty list.
    clean_bin = _make_stub_systemctl(tmp_path / "clean", ["foo.service"])
    clean_snap = tmp_path / "snapshot_clean.json"
    subprocess.run(
        [
            "bash",
            str(GUARD_SCRIPT),
            "--mock-pct",
            "40",
            "--snapshot-out",
            str(clean_snap),
            "--check-systemd",
            "--host-name",
            "prod00",
        ],
        env={**env, "PATH": f"{clean_bin}:{env['PATH']}"},
        capture_output=True,
        text=True,
        check=True,
    )
    snap_clean = json.loads(clean_snap.read_text(encoding="utf-8"))
    assert snap_clean["failed_backup_units"] == []
    assert snap_clean["unhealthy_containers"] == ["systemd:foo.service"]


def test_evaluate_host_faults_routes_backup_units_exclusively_to_p1_backup() -> None:
    alert_runner = _load_alert_runner()
    now = int(time.time())
    base_snap: dict[str, Any] = {
        "generated_at_unix": now,
        "disk_pct": 40,
        "oom_count": 0,
        "daily_backup_age_hours": 10,
        "unhealthy_containers": [],
        "cf_rescue_ok": True,
        "ts_rescue_ok": True,
    }

    # New field: failed_backup_units routes strictly to P1 :backup, no :containers.
    new_faults = alert_runner.evaluate_host_faults(
        {
            "prod00": {
                **base_snap,
                "failed_backup_units": ["systemd:infra3-backup-verify.service"],
            }
        },
        alert_runner.DEFAULT_THRESHOLDS,
        now_ts=now,
        expected_hosts=("prod00",),
    )
    assert len(new_faults) == 1
    assert new_faults[0]["id"] == "host:prod00:backup"
    assert new_faults[0]["severity"] == "P1"
    assert "infra3-backup-verify.service" in new_faults[0]["symptom"]

    # Legacy field: systemd:infra3-backup-verify.service inside unhealthy_containers.
    legacy_faults = alert_runner.evaluate_host_faults(
        {
            "prod00": {
                **base_snap,
                "unhealthy_containers": ["systemd:infra3-backup-verify.service"],
            }
        },
        alert_runner.DEFAULT_THRESHOLDS,
        now_ts=now,
        expected_hosts=("prod00",),
    )
    assert len(legacy_faults) == 1
    assert legacy_faults[0]["id"] == "host:prod00:backup"
    assert legacy_faults[0]["severity"] == "P1"
    assert "infra3-backup-verify.service" in legacy_faults[0]["symptom"]

    # Mixed legacy backup unit + non-backup unit splits cleanly across :backup and :containers.
    mixed_faults = alert_runner.evaluate_host_faults(
        {
            "prod00": {
                **base_snap,
                "unhealthy_containers": [
                    "systemd:infra3-backup-verify.service",
                    "systemd:foo.service",
                ],
            }
        },
        alert_runner.DEFAULT_THRESHOLDS,
        now_ts=now,
        expected_hosts=("prod00",),
    )
    by_id = {f["id"]: f for f in mixed_faults}
    assert set(by_id) == {"host:prod00:backup", "host:prod00:containers"}
    assert by_id["host:prod00:backup"]["severity"] == "P1"
    assert "infra3-backup-verify.service" not in by_id["host:prod00:containers"]["symptom"]
    assert "systemd:foo.service" in by_id["host:prod00:containers"]["symptom"]

    # Consolidation: unit failure + weekly staleness emits one P1 :backup fault.
    consolidated = alert_runner.evaluate_host_faults(
        {
            "prod00": {
                **base_snap,
                "daily_backup_age_hours": None,
                "weekly_backup_age_hours": 240,
                "failed_backup_units": ["systemd:infra3-backup-verify.service"],
            }
        },
        alert_runner.DEFAULT_THRESHOLDS,
        now_ts=now,
        expected_hosts=("prod00",),
    )
    assert len(consolidated) == 1
    assert consolidated[0]["id"] == "host:prod00:backup"
    assert consolidated[0]["severity"] == "P1"
    assert "Weekly backup stale" in consolidated[0]["symptom"]
    assert "infra3-backup-verify.service" in consolidated[0]["symptom"]

    # Malformed failed_backup_units marks snapshot UNKNOWN (:incomplete).
    malformed = alert_runner.evaluate_host_faults(
        {
            "prod00": {
                **base_snap,
                "failed_backup_units": "systemd:infra3-backup-verify.service",
            }
        },
        alert_runner.DEFAULT_THRESHOLDS,
        now_ts=now,
        expected_hosts=("prod00",),
    )
    assert [f["id"] for f in malformed] == ["host:prod00:incomplete"]
    assert malformed[0]["status"] == "UNKNOWN"


def _run_cycle_with_snapshot(
    tmp_path: Path,
    monkeypatch,
    *,
    name: str,
    snap_override: dict[str, Any],
    preseed_item: str,
    preseed: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    alert_runner = _load_alert_runner()
    now = int(time.time())
    state_file = tmp_path / f"{name}_state.json"
    ledger_file = tmp_path / f"{name}_ledger.json"
    posted: list[dict[str, Any]] = []
    cards: list[dict[str, Any]] = []

    snap = {
        "generated_at_unix": now,
        "disk_pct": 40,
        "oom_count": 0,
        "daily_backup_age_hours": 10,
        "unhealthy_containers": [],
        "failed_backup_units": [],
        "cf_rescue_ok": True,
        "ts_rescue_ok": True,
        **snap_override,
    }
    monkeypatch.setattr(alert_runner, "DEFAULT_EXPECTED_HOSTS", ("prod00",))
    monkeypatch.setattr(alert_runner, "DEFAULT_OPTIONAL_HOSTS", ())
    monkeypatch.setattr(
        alert_runner,
        "load_env_file",
        lambda _path: {
            "HEARTBEAT_URL": "https://wd.example.invalid/heartbeat",
            "HEARTBEAT_TOKEN": "hb-secret",
        },
    )
    monkeypatch.setattr(
        alert_runner, "load_thresholds", lambda _path: alert_runner.DEFAULT_THRESHOLDS
    )
    monkeypatch.setattr(alert_runner, "build_probe_specs", lambda _cfg: [])
    monkeypatch.setattr(
        alert_runner,
        "evaluate_probes_with_deps",
        lambda _specs: (
            [
                {
                    "name": "api",
                    "env": "production",
                    "severity": "P0",
                    "ok": True,
                    "suppressed": False,
                    "detail": "http=200",
                    "is_public": True,
                }
            ],
            set(),
        ),
    )
    monkeypatch.setattr(
        alert_runner, "fetch_host_snapshots", lambda *a, **kw: {"prod00": snap}
    )
    monkeypatch.setattr(
        alert_runner,
        "deliver_card",
        lambda _cfg, card, *, env_name="production": cards.append(
            {"env": env_name, "card": card}
        ),
    )

    def _fake_http(url, *, method="GET", headers=None, body=None, timeout=8.0):
        if url == "https://wd.example.invalid/heartbeat" and body:
            posted.append(json.loads(body.decode("utf-8")))
        return 200, "{}"

    monkeypatch.setattr(alert_runner, "_http_req", _fake_http)

    state_file.write_text(
        json.dumps(
            {
                "items": {
                    preseed_item: preseed
                    or {
                        "fails": alert_runner.FAILURE_THRESHOLD - 1,
                        "passes": 0,
                        "active": False,
                        "since": None,
                        "paged": False,
                    }
                },
                "last_delivery_ok_at": 1000,
            }
        ),
        encoding="utf-8",
    )

    alert_runner.run_cycle(state_file=state_file, ledger_file=ledger_file)
    assert len(posted) == 1
    ledger = json.loads(ledger_file.read_text(encoding="utf-8"))
    day_entry = next(iter(ledger["days"].values()))
    return posted[0], day_entry, cards


def test_run_cycle_backup_faults_page_p1_without_polluting_sla(
    tmp_path: Path, monkeypatch
) -> None:
    # 1. Failed backup unit pages P1 :backup, keeps ledger healthy and service_ok=True.
    hb_unit, day_unit, cards_unit = _run_cycle_with_snapshot(
        tmp_path,
        monkeypatch,
        name="backup_unit_fail",
        snap_override={"failed_backup_units": ["systemd:infra3-backup-verify.service"]},
        preseed_item="host:prod00:backup",
    )
    assert hb_unit["ok"] is True
    assert hb_unit["service_ok"] is True
    assert day_unit == {"total": 1, "healthy": 1}
    assert len(cards_unit) == 1
    assert cards_unit[0]["card"]["header"]["title"]["content"] == "[infra3] P1: host/prod00"
    assert "infra3-backup-verify.service" in cards_unit[0]["card"]["elements"][0]["text"]["content"]

    # 2. Stale daily backup (60h) pages P1 :backup, keeps ledger healthy and service_ok=True.
    hb_stale, day_stale, cards_stale = _run_cycle_with_snapshot(
        tmp_path,
        monkeypatch,
        name="backup_stale",
        snap_override={"daily_backup_age_hours": 60},
        preseed_item="host:prod00:backup",
    )
    assert hb_stale["ok"] is True
    assert hb_stale["service_ok"] is True
    assert day_stale == {"total": 1, "healthy": 1}
    assert len(cards_stale) == 1
    assert cards_stale[0]["card"]["header"]["title"]["content"] == "[infra3] P1: host/prod00"
    assert "Daily backup stale (60h" in cards_stale[0]["card"]["elements"][0]["text"]["content"]

    # 3. Non-backup failed systemd unit still emits :containers and fails SLA.
    hb_other, day_other, cards_other = _run_cycle_with_snapshot(
        tmp_path,
        monkeypatch,
        name="other_unit_fail",
        snap_override={"unhealthy_containers": ["systemd:foo.service"]},
        preseed_item="host:prod00:containers",
    )
    assert hb_other["ok"] is True
    assert hb_other["service_ok"] is False
    assert day_other == {"total": 1, "healthy": 0}
    assert len(cards_other) == 1
    assert "systemd:foo.service" in cards_other[0]["card"]["elements"][0]["text"]["content"]


@pytest.mark.parametrize(
    ("kind", "field"),
    [
        ("disk", "disk_pct"),
        ("oom", "oom_count"),
        ("containers", "unhealthy_containers"),
        ("backup", "failed_backup_units"),
    ],
)
def test_a_field_that_was_not_read_does_not_recover_its_alert(
    tmp_path: Path, monkeypatch, kind: str, field: str
) -> None:
    item = f"host:prod00:{kind}"
    one_pass_left = _load_alert_runner().RECOVERY_THRESHOLD - 1
    active = {"fails": 3, "passes": one_pass_left, "active": True, "since": 900, "paged": True}
    for name, snap, still_active in (("unread", {field: None}, True), ("read", {}, False)):
        heartbeat, _, _ = _run_cycle_with_snapshot(
            tmp_path,
            monkeypatch,
            name=name,
            snap_override=snap,
            preseed_item=item,
            preseed=dict(active),
        )
        state = json.loads((tmp_path / f"{name}_state.json").read_text(encoding="utf-8"))
        assert state["items"][item]["active"] is still_active, snap
        unread_disk = field == "disk_pct" and name == "unread"
        disk = heartbeat["summary"]["hosts"]["prod00"]["disk"]
        assert disk == (None if unread_disk else 40)
