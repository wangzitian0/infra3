"""Unit tests for alert_runner read-only ClickHouse, cold-backup, governance, and reports."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from services.otlp import alert_runner as ar
from tests.test_design_values import design_value

ROOT = Path(__file__).resolve().parents[1]


def test_alert_reader_is_readonly_and_used_for_clickhouse_reads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    users = ET.parse(ROOT / "services/otlp/clickhouse-users.xml").getroot()
    profile = users.findtext("users/alert_reader/profile")
    assert profile is not None
    assert users.findtext(f"profiles/{profile}/readonly") == "1"
    grants = [g.text or "" for g in users.findall("users/alert_reader/grants/query")]
    assert grants and all(g.startswith("GRANT SELECT ") for g in grants)

    seen_users: list[str] = []

    def fake_http(url: str, *, headers=None, **_kw: Any) -> tuple[int, str]:
        if ":8123/" in url:
            seen_users.append((headers or {}).get("X-ClickHouse-User", ""))
        return 200, ""

    monkeypatch.setattr(ar, "_http_req", fake_http)
    specs = ar.build_probe_specs({"OTLP_CLICKHOUSE_READER_PASSWORD": "pw"})
    [spec] = [s for s in specs if s["name"] == "clickhouse-otlp"]
    ok, _detail = ar.run_probe(spec)
    assert ok is True
    ar.fetch_host_snapshots({"OTLP_CLICKHOUSE_READER_PASSWORD": "pw"}, expected_hosts=("prod00",))
    assert seen_users == ["alert_reader", "alert_reader"]


def test_cold_backup_checks_27h_freshness_and_30d_lock_on_backup_fault() -> None:
    assert ar.DAILY_COLD_COPY_MAX_AGE_HOURS == design_value("alert_missing_cold_copy_hours") == 27
    now = datetime(2026, 12, 31, 12, 0, 0, tzinfo=UTC)
    fresh = (now - timedelta(hours=4)).strftime("%Y-%m-%dT%H:%M:%SZ")
    stale = (now - timedelta(hours=28)).strftime("%Y-%m-%dT%H:%M:%SZ")
    cfg = {
        "CF_ACCOUNT_ID": "acct",
        "CF_WATCHDOG_RO_TOKEN": "tok",
        "COLD_R2_BUCKET": "infra3-cold-backups",
        "COLD_R2_CHECK_1PASSWORD": "1",
    }

    def ok_lock(*_a: Any, **_kw: Any) -> tuple[int, str]:
        return 200, json.dumps(
            {
                "success": True,
                "result": {
                    "rules": [{"enabled": True, "condition": {"maxAgeSeconds": 30 * 86400}}]
                },
            }
        )

    assert (
        ar.check_cold_backup_health(
            cfg,
            now_ts=int(now.timestamp()),
            http_fn=ok_lock,
            list_fn=lambda _p: [{"key": "a", "size": 100, "mod_time": fresh}],
        )
        == []
    )

    faults = ar.check_cold_backup_health(
        cfg,
        now_ts=int(now.timestamp()),
        http_fn=lambda *_a, **_kw: (
            200,
            json.dumps(
                {
                    "success": True,
                    "result": {
                        "rules": [{"enabled": True, "condition": {"maxAgeSeconds": 10 * 86400}}]
                    },
                }
            ),
        ),
        list_fn=lambda pfx: (
            [{"key": "old", "size": 10, "mod_time": stale}]
            if pfx == "openbao/"
            else [{"key": "ok", "size": 10, "mod_time": fresh}]
        ),
    )
    assert len(faults) == 1
    assert faults[0]["id"] == "host:storage:backup"
    assert faults[0]["severity"] == "P1"
    assert "lock_below_30d" in faults[0]["symptom"]
    assert "stale:openbao/" in faults[0]["symptom"]


def test_governance_accepts_owner_user_bypass_and_reports_route_separately() -> None:
    cfg = {
        "GH_ADMIN_RO_TOKEN": "gh-ro",
        "CF_WATCHDOG_RO_TOKEN": "cf-ro",
        "CF_ACCOUNT_ID": "acct",
    }

    def fake_gov(url: str, **_kw: Any) -> tuple[int, str]:
        if url.endswith("/rulesets"):
            return 200, json.dumps([{"id": 1, "enforcement": "active"}])
        if url.endswith("/rulesets/1"):
            return 200, json.dumps(
                {
                    "enforcement": "active",
                    "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
                    "rules": [
                        {"type": "pull_request", "parameters": {"require_code_owner_review": True}},
                        {
                            "type": "required_status_checks",
                            "parameters": {
                                "required_status_checks": [
                                    {"context": "ci"},
                                    {"context": "iac_gate"},
                                ]
                            },
                        },
                    ],
                    "bypass_actors": [
                        {"actor_type": "User", "actor_id": 8103666, "bypass_mode": "always"}
                    ],
                }
            )
        if url.endswith("/deployment-branch-policies"):
            return 200, json.dumps({"branch_policies": [{"type": "branch", "name": "main"}]})
        if url.endswith("/access/apps"):
            return 200, json.dumps({"success": True, "result": [{}] * 5})
        return 404, "{}"

    assert ar.check_governance_drift(cfg, http_fn=fake_gov) == []

    sent: list[tuple[str, str]] = []
    state: dict[str, Any] = {}
    ts = int(datetime(2026, 12, 7, 3, 0, 0, tzinfo=UTC).timestamp())  # Monday 03:00 UTC
    rcfg = {"FEISHU_REPORTS_CHAT_ID": "chat_reports"}
    modes = ar.maybe_send_periodic_report(
        rcfg,
        state,
        now_ts=ts,
        ledger={"days": {"2026-12-07": {"total": 10, "healthy": 10}}},
        aux_faults=[],
        deliver_fn=lambda _c, card, env_name="": sent.append(
            (env_name, card["header"]["title"]["content"])
        ),
    )
    assert modes == ["daily", "weekly"]
    assert all(env == "reports" for env, _ in sent)
    assert (
        ar.maybe_send_periodic_report(
            rcfg,
            state,
            now_ts=ts + 60,
            ledger={"days": {}},
            aux_faults=[],
            deliver_fn=lambda *_a, **_kw: pytest.fail("duplicate report sent"),
        )
        == []
    )
