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


def test_cold_backup_checks_27h_freshness_with_the_bucket_key_alone() -> None:
    assert ar.DAILY_COLD_COPY_MAX_AGE_HOURS == design_value("alert_missing_cold_copy_hours") == 27
    now = datetime(2026, 12, 31, 12, 0, 0, tzinfo=UTC)
    fresh = (now - timedelta(hours=4)).strftime("%Y-%m-%dT%H:%M:%SZ")
    stale = (now - timedelta(hours=28)).strftime("%Y-%m-%dT%H:%M:%SZ")
    # No account key in the configuration, and no call but the listing of the bucket.
    cfg = {"COLD_R2_BUCKET": "infra3-cold-backups", "COLD_R2_CHECK_1PASSWORD": "1"}

    def faults(stale_prefix: str) -> list[dict[str, Any]]:
        return ar.check_cold_backup_health(
            cfg,
            now_ts=int(now.timestamp()),
            http_fn=lambda *_a, **_kw: pytest.fail("asked the Cloudflare API"),
            list_fn=lambda pfx: [
                {"key": "a", "size": 10, "mod_time": stale if pfx == stale_prefix else fresh}
            ],
            require_complete=True,
        )

    assert faults("") == []
    [fault] = faults("openbao/")
    assert (fault["id"], fault["severity"]) == ("host:storage:backup", "P1")
    assert fault["symptom"] == "stale:openbao/:28.0h"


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
        if url.endswith("/interaction-limits"):
            return 200, json.dumps({"limit": "collaborators_only"})
        if url.endswith("/actions/permissions/fork-pr-contributor-approval"):
            return 200, json.dumps({"approval_policy": "all_external_contributors"})
        if url.endswith("/access/apps"):
            return 200, json.dumps({"success": True, "result": [{}] * 5})
        if "/accounts/acct/tokens?" in url:
            acct_hex = "0123456789abcdef0123456789abcdef"
            return 200, json.dumps(
                {
                    "success": True,
                    "result": [
                        {
                            "name": "infra3-r2-state-nonprod",
                            "status": "active",
                            "policies": [
                                {
                                    "effect": "allow",
                                    "resources": {
                                        f"com.cloudflare.edge.r2.bucket.{acct_hex}_default_"
                                        "infra3-state-nonprod": "*"
                                    },
                                }
                            ],
                        },
                        {
                            "name": "infra3-bot-memory-rw",
                            "status": "active",
                            "policies": [
                                {
                                    "effect": "allow",
                                    "resources": {
                                        f"com.cloudflare.edge.r2.bucket.{acct_hex}_default_"
                                        "infra3-bot": "*"
                                    },
                                }
                            ],
                        },
                    ],
                    "result_info": {"total_pages": 1, "count": 2},
                }
            )
        return 404, "{}"

    assert ar.check_governance_drift(cfg, http_fn=fake_gov) == []

    # While the key still belongs to a person, that person's list counts.
    def personal_key(url: str, **_kw: Any) -> tuple[int, str]:
        if "/accounts/acct/tokens?" in url:
            return 200, json.dumps({"success": True, "result": []})
        return fake_gov(url.replace("/user/tokens?", "/accounts/acct/tokens?"))

    # A key of the account may get an empty list there: the list of the account counts then.
    def account_key(url: str, **_kw: Any) -> tuple[int, str]:
        if "/user/tokens?" in url:
            return 200, json.dumps({"success": True, "result": [], "result_info": {"count": 0}})
        return fake_gov(url)

    def no_list(url: str, **_kw: Any) -> tuple[int, str]:
        return (403, "{}") if "/tokens?" in url else fake_gov(url)

    assert ar.check_governance_drift(cfg, http_fn=personal_key) == []
    assert ar.check_governance_drift(cfg, http_fn=account_key) == []
    [unread] = ar.check_governance_drift(cfg, http_fn=no_list)
    assert "cf_r2_token_isolation:http_403" in unread["symptom"]

    # Fail-closed when admin switches drift, nonprod R2 token touches prod/omits effect/
    # grants account write, tokens missing/duplicated/truncated, ruleset 500, or config missing.
    def bad_gov(url: str, **_kw: Any) -> tuple[int, str]:
        if url.endswith("/rulesets/1"):
            return 500, ""
        if url.endswith("/interaction-limits"):
            return 200, json.dumps({"limit": "existing_users"})
        if "/accounts/acct/tokens?" in url:
            return 200, json.dumps(
                {
                    "success": True,
                    "result": [
                        {
                            "name": "infra3-bot-memory-rw",
                            "status": "active",
                            "policies": [
                                {
                                    "resources": {
                                        "com.cloudflare.edge.r2.bucket.*": "*",
                                        "com.cloudflare.edge.r2.bucket.infra3-cold-backups": "*",
                                    },
                                    "permission_groups": [{"name": "Workers R2 Storage Write"}],
                                }
                            ],
                        }
                    ],
                    "result_info": {"total_pages": 1, "count": 1},
                }
            )
        return fake_gov(url)

    bad_faults = ar.check_governance_drift(cfg, http_fn=bad_gov)
    assert len(bad_faults) == 1
    sym = bad_faults[0]["symptom"]
    assert "gh_ruleset_1:http_500" in sym
    assert "gh_admin_switches_drift" in sym
    assert "cf_r2_token_isolation:missing:infra3-r2-state-nonprod" in sym
    assert "cf_r2_token_isolation:cross_bucket:infra3-bot-memory-rw" in sym
    assert "cf_r2_token_isolation:wildcard_or_unscoped:infra3-bot-memory-rw" in sym

    def acct_write_gov(url: str, **_kw: Any) -> tuple[int, str]:
        if "/accounts/acct/tokens?" in url:
            acct_hex = "0123456789abcdef0123456789abcdef"
            return 200, json.dumps(
                {
                    "success": True,
                    "result": [
                        {
                            "name": "infra3-r2-state-nonprod",
                            "status": "active",
                            "policies": [
                                {
                                    "effect": "allow",
                                    "resources": {
                                        f"com.cloudflare.edge.r2.bucket.{acct_hex}_default_"
                                        "infra3-state-nonprod": "*"
                                    },
                                }
                            ],
                        },
                        {
                            "name": "infra3-bot-memory-rw",
                            "status": "active",
                            "policies": [
                                {
                                    "resources": {
                                        f"com.cloudflare.edge.r2.bucket.{acct_hex}_default_"
                                        "infra3-bot": "*"
                                    },
                                    "permission_groups": [{"name": "Workers R2 Storage Write"}],
                                }
                            ],
                        },
                    ],
                    "result_info": {"total_pages": 1, "count": 2},
                }
            )
        return fake_gov(url)

    assert "cf_r2_token_isolation:acct_write:infra3-bot-memory-rw" in ar.check_governance_drift(
        cfg, http_fn=acct_write_gov
    )[0]["symptom"]

    def dup_and_trunc_gov(kind: str):
        def _fn(url: str, **_kw: Any) -> tuple[int, str]:
            if "/accounts/acct/tokens?" in url:
                if kind == "trunc":
                    return 200, json.dumps(
                        {"success": True, "result": [],
                         "result_info": {"count": 0, "total_count": 2}}
                    )
                return 200, json.dumps(
                    {
                        "success": True,
                        "result": [
                            {"name": "infra3-r2-state-nonprod", "status": "active",
                             "policies": []},
                            {"name": "infra3-r2-state-nonprod", "status": "active",
                             "policies": []},
                            {"name": "infra3-bot-memory-rw", "status": "active", "policies": []},
                        ],
                        "result_info": {"total_pages": 1, "count": 3},
                    }
                )
            return fake_gov(url)

        return _fn

    trunc_sym = ar.check_governance_drift(cfg, http_fn=dup_and_trunc_gov("trunc"))[0]["symptom"]
    assert "truncated_True" in trunc_sym
    assert "duplicate:infra3-r2-state-nonprod" in ar.check_governance_drift(
        cfg, http_fn=dup_and_trunc_gov("dup")
    )[0]["symptom"]

    assert ar.check_governance_drift({}, require_complete=True)[0]["symptom"] == (
        "governance_config_missing"
    )
    assert ar.check_cold_backup_health({}, require_complete=True)[0]["symptom"] == (
        "cold_r2_config_missing"
    )

    # Retired #240 hosts emit zero incomplete/backup faults without backup_age_hours;
    # dokploy00 still fails closed when missing backup age.
    now_ts = 1_700_000_000
    base_snap = {
        "generated_at_unix": now_ts - 10,
        "disk_pct": 25,
        "oom_count": 0,
        "unhealthy_containers": [],
        "running_containers": [],
        "daily_backup_age_hours": None,
        "weekly_backup_age_hours": None,
        "cf_rescue_ok": True,
        "ts_rescue_ok": True,
    }
    retired_hosts = ("gateway00", "data00", "prod00", "ubuntu100")
    assert (
        ar.evaluate_host_faults(
            {h: dict(base_snap) for h in retired_hosts},
            ar.DEFAULT_THRESHOLDS,
            now_ts=now_ts,
            expected_hosts=retired_hosts,
        )
        == []
    )
    dk_faults = ar.evaluate_host_faults(
        {"dokploy00": dict(base_snap)},
        ar.DEFAULT_THRESHOLDS,
        now_ts=now_ts,
        expected_hosts=("dokploy00",),
    )
    assert any(f["id"] == "host:dokploy00:incomplete" for f in dk_faults)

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
