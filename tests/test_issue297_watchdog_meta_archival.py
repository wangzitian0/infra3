"""Tests for Issue #297: WATCHDOG_AUTH_TOKEN, /sla-export, archival, and 65d R2 probes."""

from __future__ import annotations

import gzip
import json
import re
import shutil
import sqlite3
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from scripts import watchdog_report as wr

ROOT = Path(__file__).resolve().parents[1]
ACCT_AI = "0123456789abcdef0123456789abcdef"
ACCT_OWNER = "fedcba9876543210fedcba9876543210"


def _run_node_sla_export() -> dict[str, Any]:
    node_bin = shutil.which("node")
    assert node_bin is not None, "node runtime required for Watchdog Worker /sla-export test"
    worker_url = (ROOT / "services" / "watchdog" / "worker.js").as_uri()
    shim_url = (ROOT / "tests" / "helpers" / "d1_shim.mjs").as_uri()
    harness = f"""
import worker from {json.dumps(worker_url)};
import {{ createD1Shim }} from {json.dumps(shim_url)};

const shim = createD1Shim();
const baseEnv = {{
  WATCHDOG_DB: shim.d1,
  WATCHDOG_STATUS_TOKEN: "status-only-tok",
  HEARTBEAT_TOKEN: "hb-tok",
  WATCHDOG_HEARTBEATS_JSON: JSON.stringify([{{
    environment: "production",
    name: "platform-alerting-probes",
    intervalSeconds: 60,
    missMultiplier: 3,
    maxAgeSeconds: 180,
    severity: "P0",
  }}]),
}};

// Seed schema and realistic rows including watchdog_cron meta_json.outages.
await worker.fetch(new Request("https://w.example/heartbeat", {{
  method: "POST",
  headers: {{ Authorization: "Bearer hb-tok", "Content-Type": "application/json" }},
  body: JSON.stringify({{
    schema: 2,
    environment: "production",
    name: "platform-alerting-probes",
    ok: true,
    service_ok: true,
    failing_public_routes: [],
    last_delivery_ok_at: 1760000100,
  }}),
}}), baseEnv);

const outages = [{{
  environment: "production",
  name: "platform-alerting-probes",
  start: 1760000000123,
  end: 1760000300456,
}}];
shim.db.prepare(
  "UPDATE schedules SET meta_json = ? WHERE name = 'watchdog_cron'"
).run(JSON.stringify({{ outages, last_run_ms: 1760000300456, delivery_ok: true }}));

const writesBefore = shim.getWrites();

// 1. Unset WATCHDOG_AUTH_TOKEN must fail closed (401), even with WATCHDOG_STATUS_TOKEN.
const noAuthSet = await worker.fetch(new Request("https://w.example/sla-export", {{
  headers: {{ Authorization: "Bearer status-only-tok" }},
}}), baseEnv);

const env = {{ ...baseEnv, WATCHDOG_AUTH_TOKEN: "dedicated-auth-tok" }};

// 2. Status token fallback is forbidden on /sla-export.
const statusFallback = await worker.fetch(new Request("https://w.example/sla-export", {{
  headers: {{ Authorization: "Bearer status-only-tok" }},
}}), env);

// 3. Wrong token fails closed.
const badTok = await worker.fetch(new Request("https://w.example/sla-export", {{
  headers: {{ Authorization: "Bearer wrong" }},
}}), env);

// 4. Valid WATCHDOG_AUTH_TOKEN returns gzipped payload.
const gzResp = await worker.fetch(new Request("https://w.example/sla-export", {{
  headers: {{ Authorization: "Bearer dedicated-auth-tok" }},
}}), env);
const gzBuf = Buffer.from(await gzResp.arrayBuffer());

// 5. ?format=json returns plain JSON.
const jsonResp = await worker.fetch(new Request("https://w.example/sla-export?format=json", {{
  headers: {{ Authorization: "Bearer dedicated-auth-tok" }},
}}), env);
const jsonBody = await jsonResp.json();

// 6. Missing WATCHDOG_DB returns 503.
const noDbResp = await worker.fetch(new Request("https://w.example/sla-export", {{
  headers: {{ Authorization: "Bearer dedicated-auth-tok" }},
}}), {{ WATCHDOG_AUTH_TOKEN: "dedicated-auth-tok" }});

// 7. Uninitialized schema (fresh empty DB) returns 503.
const emptyShim = createD1Shim();
const noSchemaResp = await worker.fetch(new Request("https://w.example/sla-export", {{
  headers: {{ Authorization: "Bearer dedicated-auth-tok" }},
}}), {{ WATCHDOG_DB: emptyShim.d1, WATCHDOG_AUTH_TOKEN: "dedicated-auth-tok" }});

const writesAfter = shim.getWrites();

console.log(JSON.stringify({{
  noAuthSetStatus: noAuthSet.status,
  statusFallbackStatus: statusFallback.status,
  badTokStatus: badTok.status,
  gzStatus: gzResp.status,
  gzContentType: gzResp.headers.get("content-type"),
  gzBase64: gzBuf.toString("base64"),
  jsonStatus: jsonResp.status,
  jsonBody,
  noDbStatus: noDbResp.status,
  noSchemaStatus: noSchemaResp.status,
  emptyWrites: emptyShim.getWrites(),
  writesDelta: writesAfter - writesBefore,
}}));
"""
    done = subprocess.run(
        [node_bin, "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_sla_export_strict_auth_gzip_and_sqlite_restore() -> None:
    import base64

    res = _run_node_sla_export()
    assert res["noAuthSetStatus"] == 401
    assert res["statusFallbackStatus"] == 401
    assert res["badTokStatus"] == 401
    assert res["noDbStatus"] == 503
    assert res["noSchemaStatus"] == 503
    assert res["emptyWrites"] == 0
    assert res["writesDelta"] == 0
    assert res["gzStatus"] == 200
    assert res["gzContentType"] == "application/gzip"
    assert res["jsonStatus"] == 200

    gz_bytes = base64.b64decode(res["gzBase64"])
    assert len(gz_bytes) < wr.MAX_SLA_EXPORT_BYTES
    doc = json.loads(gzip.decompress(gz_bytes).decode("utf-8"))
    assert doc["schema_version"] == 1
    assert doc["schema_ready"] is True
    assert doc["sla_hourly"] == res["jsonBody"]["sla_hourly"]
    assert doc["schedules"] == res["jsonBody"]["schedules"]
    assert len(doc["sla_hourly"]) >= 1

    cron_rows = [r for r in doc["schedules"] if r["name"] == "watchdog_cron"]
    assert len(cron_rows) == 1
    cron_meta = json.loads(cron_rows[0]["meta_json"])
    assert cron_meta["outages"] == [
        {
            "environment": "production",
            "name": "platform-alerting-probes",
            "start": 1760000000123,
            "end": 1760000300456,
        }
    ]

    # Restore SQL into a fresh scratch SQLite DB and verify exact row parity (twice = idempotent).
    restore_sql = wr.render_d1_restore_sql(doc)
    conn = sqlite3.connect(":memory:")
    conn.executescript(restore_sql)
    conn.executescript(restore_sql)

    got_sla = [
        {
            "source": r[0],
            "hour_bucket": r[1],
            "expected": r[2],
            "received": r[3],
            "healthy": r[4],
        }
        for r in conn.execute(
            "SELECT source, hour_bucket, expected, received, healthy "
            "FROM sla_hourly ORDER BY source, hour_bucket"
        ).fetchall()
    ]
    got_sched = [
        {
            "name": r[0],
            "period_sec": r[1],
            "last_sent_sec": r[2],
            "meta_json": r[3],
        }
        for r in conn.execute(
            "SELECT name, period_sec, last_sent_sec, meta_json FROM schedules ORDER BY name"
        ).fetchall()
    ]
    assert got_sla == doc["sla_hourly"]
    assert got_sched == doc["schedules"]


def test_archive_refuses_plaintext_tfstate_and_writes_immutable_keys() -> None:
    plaintext_state = json.dumps(
        {
            "version": 4,
            "terraform_version": "1.13.13",
            "lineage": "abc",
            "resources": [{"type": "cloudflare_record", "name": "x"}],
        }
    ).encode("utf-8")
    encrypted_state = json.dumps(
        {
            "encrypted_data": "ZW5jcnlwdGVkLXBheWxvYWQ=",
            "meta": {"key_provider.pbkdf2.state": "eyJzYWx0IjoiLi4uIn0="},
        }
    ).encode("utf-8")

    assert wr.is_encrypted_opentofu_state(plaintext_state) is False
    assert wr.is_encrypted_opentofu_state(b"") is False
    assert wr.is_encrypted_opentofu_state(b"{not-json") is False
    assert wr.is_encrypted_opentofu_state(b'{"encrypted_data":"","meta":{}}') is False
    assert wr.is_encrypted_opentofu_state(b'{"encrypted_data":"abc","meta":{}}') is False
    assert wr.is_encrypted_opentofu_state(encrypted_state) is True

    with pytest.raises(ValueError):
        wr._sql_literal("bad\x00value")

    # schema_ready=False export must be rejected without writing to -meta.
    unready_gz = gzip.compress(
        json.dumps({"schema_version": 1, "schema_ready": False, "sla_hourly": [], "schedules": []})
        .encode("utf-8"),
        mtime=0,
    )
    unready_puts: list[Any] = []
    unready_res = wr.archive_tfstate_and_d1(
        {
            "worker_base_url": "https://wd.example.invalid",
            "auth_token": "auth-tok",
            "governance": {"r2_backups_bucket": "b-backups"},
            "archive": {"meta_bucket": "b-backups-meta", "state_objects": []},
        },
        http_bytes_fn=lambda *_a, **_k: (200, unready_gz, {}),
        r2_put_fn=lambda *a: (unready_puts.append(a), (200, ""))[1],
    )
    assert unready_res["ok"] is False
    assert unready_res["d1_key"] == ""
    assert unready_puts == []

    export_doc = {
        "schema_version": 1,
        "sla_hourly": [
            {
                "source": "production:platform-alerting-probes",
                "hour_bucket": 488888,
                "expected": 60,
                "received": 60,
                "healthy": 59,
            }
        ],
        "schedules": [
            {
                "name": "watchdog_cron",
                "period_sec": 300,
                "last_sent_sec": 1760000300,
                "meta_json": json.dumps({"outages": [{"start": 1000, "end": 2000}]}),
            }
        ],
    }
    gz_export = gzip.compress(json.dumps(export_doc).encode("utf-8"), mtime=0)

    puts: list[tuple[str, str, bytes, str]] = []
    cfg = {
        "worker_base_url": "https://wd.example.invalid",
        "auth_token": "auth-tok",
        "governance": {"r2_backups_bucket": "b-backups"},
        "archive": {
            "meta_bucket": "b-backups-meta",
            "state_objects": [
                {"stack": "stacks/10-base", "last_etag": "old1"},
                {"stack": "stacks/20-platform", "last_etag": "same1"},
            ],
        },
    }

    def fake_state_get(item: dict[str, Any]) -> tuple[int, bytes, str]:
        if item["stack"] == "stacks/10-base":
            return 200, plaintext_state, "plain1"
        return 200, encrypted_state, "same1"

    def fake_http(url: str, **_k: Any) -> tuple[int, bytes, dict[str, str]]:
        assert url == "https://wd.example.invalid/sla-export"
        return 200, gz_export, {"content-type": "application/gzip"}

    def fake_put(bucket: str, key: str, body: bytes, ctype: str) -> tuple[int, str]:
        puts.append((bucket, key, body, ctype))
        return 200, ""

    t1 = datetime(2026, 12, 30, 10, 0, 0, tzinfo=UTC)
    res_plain = wr.archive_tfstate_and_d1(
        cfg,
        now_utc=t1,
        http_bytes_fn=fake_http,
        state_get_fn=fake_state_get,
        r2_put_fn=fake_put,
    )
    assert res_plain["ok"] is False
    assert "archive_failed(plaintext_tfstate_refused:stacks/10-base)" in res_plain["problems"]
    assert res_plain["tfstate_archived"] == []
    assert res_plain["tfstate_skipped"] == ["stacks/20-platform"]
    # Plaintext .tfstate was never written.
    assert not any("tfstate/" in key for _b, key, _d, _c in puts)

    # Valid encrypted state produces immutable key; repeated run produces distinct keys.
    puts.clear()
    cfg_enc = {
        **cfg,
        "archive": {
            "meta_bucket": "b-backups-meta",
            "state_objects": [{"stack": "stacks/10-base", "last_etag": "old1"}],
        },
    }
    res1 = wr.archive_tfstate_and_d1(
        cfg_enc,
        now_utc=t1,
        http_bytes_fn=fake_http,
        state_get_fn=lambda _it: (200, encrypted_state, "etagA"),
        r2_put_fn=fake_put,
    )
    t2 = t1 + timedelta(minutes=5)
    res2 = wr.archive_tfstate_and_d1(
        cfg_enc,
        now_utc=t2,
        http_bytes_fn=fake_http,
        state_get_fn=lambda _it: (200, encrypted_state, "etagB"),
        r2_put_fn=fake_put,
    )
    assert res1["ok"] is True
    assert res2["ok"] is True
    assert res1["tfstate_archived"] == [
        "keep/tfstate/stacks/10-base/20261230T100000Z-etagA.tfstate"
    ]
    assert res2["tfstate_archived"] == [
        "keep/tfstate/stacks/10-base/20261230T100500Z-etagB.tfstate"
    ]
    assert res1["d1_key"] == "keep/d1-ledger/20261230T100000Z-sla.sql.gz"
    assert res2["d1_key"] == "keep/d1-ledger/20261230T100500Z-sla.sql.gz"
    assert res1["d1_key"] != res2["d1_key"]
    assert res1["d1_bytes"] < wr.MAX_SLA_EXPORT_BYTES


def test_dual_account_65d_lock_and_per_prefix_freshness(monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC)
    fresh_ts = (now - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    stale_ts = (now - timedelta(hours=72)).strftime("%Y-%m-%dT%H:%M:%SZ")
    gov = {
        "cf_watchdog_ro_token": "tok-ai",
        "cf_account_id": ACCT_AI,
        "owner_cf_watchdog_ro_token": "tok-owner",
        "owner_cf_account_id": ACCT_OWNER,
        "r2_state_prod_bucket": "b-state-prod",
        "r2_state_nonprod_bucket": "b-state-nonprod",
        "r2_bot_bucket": "b-bot",
        "r2_backups_bucket": "b-backups",
        "r2_backups_s3_bucket": "b-backups-s3",
        "r2_backups_meta_bucket": "b-backups-meta",
        "backups_prefixes": ["canary/"],
        "s3_prefixes": ["uploads/"],
        "min_access_apps": 5,
    }

    def make_fake(
        *,
        lock_sec: int = 65 * 86400,
        openbao_mode: str = "fresh",
        ai_cross_bucket: bool = False,
    ):
        def fake_http(url: str, headers: dict[str, str] | None = None, **_k: Any):
            auth = (headers or {}).get("Authorization", "")
            if "/access/apps" in url:
                return 200, {"success": True, "result": [{}] * 6}
            if "/lock" in url:
                return 200, {
                    "success": True,
                    "result": {
                        "rules": [{"enabled": True, "condition": {"maxAgeSeconds": lock_sec}}]
                    },
                }
            if "/user/tokens?" in url:
                if auth == "Bearer tok-ai":
                    nonprod_res = {
                        f"com.cloudflare.edge.r2.bucket.{ACCT_AI}_default_b-state-nonprod": "*"
                    }
                    if ai_cross_bucket:
                        nonprod_res[
                            f"com.cloudflare.edge.r2.bucket.{ACCT_OWNER}_default_b-backups-meta"
                        ] = "*"
                    return 200, {
                        "success": True,
                        "result": [
                            {
                                "name": "infra3-r2-state-nonprod",
                                "status": "active",
                                "policies": [
                                    {
                                        "effect": "allow",
                                        "resources": nonprod_res,
                                        "permission_groups": [
                                            {"name": "Workers R2 Storage Bucket Item Write"}
                                        ],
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
                                            f"com.cloudflare.edge.r2.bucket.{ACCT_AI}"
                                            "_default_b-bot": "*"
                                        },
                                        "permission_groups": [
                                            {"name": "Workers R2 Storage Bucket Item Write"}
                                        ],
                                    }
                                ],
                            },
                        ],
                    }
                return 200, {
                    "success": True,
                    "result": [
                        {
                            "name": name,
                            "status": "active",
                            "policies": [
                                {
                                    "effect": "allow",
                                    "resources": {
                                        f"com.cloudflare.edge.r2.bucket.{ACCT_OWNER}"
                                        f"_default_{bkt}": "*"
                                    },
                                    "permission_groups": [
                                        {"name": "Workers R2 Storage Bucket Item Write"}
                                    ],
                                }
                            ],
                        }
                        for name, bkt in (
                            ("infra3-owner-prod00-w", "b-backups"),
                            ("infra3-owner-data00-w", "b-backups-s3"),
                            ("infra3-owner-dokploy00-w", "b-backups-meta"),
                            ("infra3-owner-watchdog-w", "b-backups-meta"),
                        )
                    ],
                }
            if "/objects?" in url:
                if "prefix=expire-97d%2Fopenbao%2F" in url:
                    if openbao_mode == "missing":
                        return 200, {"success": True, "result": []}
                    if openbao_mode == "stale":
                        return 200, {
                            "success": True,
                            "result": [
                                {
                                    "key": "expire-97d/openbao/snap.enc",
                                    "size": 1024,
                                    "last_modified": stale_ts,
                                }
                            ],
                        }
                    if openbao_mode == "zero":
                        return 200, {
                            "success": True,
                            "result": [
                                {
                                    "key": "expire-97d/openbao/snap.enc",
                                    "size": 0,
                                    "last_modified": fresh_ts,
                                }
                            ],
                        }
                for pfx in (
                    "expire-97d%2Fopenbao%2F",
                    "keep%2Ftfstate%2F",
                    "keep%2Fd1-ledger%2F",
                    "canary%2F",
                    "uploads%2F",
                ):
                    if f"prefix={pfx}" in url:
                        raw_pfx = pfx.replace("%2F", "/")
                        return 200, {
                            "success": True,
                            "result": [
                                {
                                    "key": f"{raw_pfx}latest.bin",
                                    "size": 512,
                                    "last_modified": fresh_ts,
                                }
                            ],
                        }
            return 404, {"success": False}

        return fake_http

    # All healthy -> every check passes.
    monkeypatch.setattr(wr, "_http_json", make_fake())
    ok_res = {
        name: (ok, detail) for name, ok, detail in wr._check_cf_governance(gov, now_utc=now)
    }
    assert all(ok for ok, _d in ok_res.values()), ok_res
    assert ok_res["cf_r2_prefix_freshness"] == (True, "5/5 fresh")
    assert ok_res["cf_r2_token_isolation"] == (True, "6/6 scoped")

    # 64d lock fails closed with missing_enabled_65d_lock.
    monkeypatch.setattr(wr, "_http_json", make_fake(lock_sec=64 * 86400))
    res_64 = {name: (ok, detail) for name, ok, detail in wr._check_cf_governance(gov, now_utc=now)}
    for lbl in ("cf_r2_backups_worm", "cf_r2_s3_worm", "cf_r2_meta_worm", "cf_r2_bot_lock"):
        assert res_64[lbl] == (False, "missing_enabled_65d_lock")

    # Missing, stale, or zero-byte expire-97d/openbao/ fails even when keep/* are fresh.
    for mode, expected_token in (
        ("missing", "empty:b-backups-meta/expire-97d/openbao/"),
        ("stale", "stale:b-backups-meta/expire-97d/openbao/"),
        ("zero", "zero_bytes:b-backups-meta/expire-97d/openbao/"),
    ):
        monkeypatch.setattr(wr, "_http_json", make_fake(openbao_mode=mode))
        res_pfx = {
            name: (ok, detail) for name, ok, detail in wr._check_cf_governance(gov, now_utc=now)
        }
        assert res_pfx["cf_r2_prefix_freshness"][0] is False
        assert expected_token in res_pfx["cf_r2_prefix_freshness"][1]

    # Single CF account fails split check.
    monkeypatch.setattr(wr, "_http_json", make_fake())
    res_same = {
        name: (ok, detail)
        for name, ok, detail in wr._check_cf_governance(
            {**gov, "owner_cf_account_id": ACCT_AI}, now_utc=now
        )
    }
    assert res_same["cf_r2_dual_account_split"] == (False, "same_account_forbidden")

    # .ai token touching owner -meta bucket fails token isolation.
    monkeypatch.setattr(wr, "_http_json", make_fake(ai_cross_bucket=True))
    res_x = {name: (ok, detail) for name, ok, detail in wr._check_cf_governance(gov, now_utc=now)}
    assert res_x["cf_r2_token_isolation"][0] is False
    assert "cross_bucket:infra3-r2-state-nonprod" in res_x["cf_r2_token_isolation"][1]


def test_legacy_symbols_removed_and_iac_triggers_watchdog() -> None:
    report_src = (ROOT / "scripts" / "watchdog_report.py").read_text(encoding="utf-8")
    legacy_re = r"2592000|missing_enabled_30d_lock|infra3-backups-runtime-rw"
    assert re.search(legacy_re, report_src) is None

    tf_src = (ROOT / "stacks" / "10-base" / "watchdog.tf").read_text(encoding="utf-8")
    assert 'name = "WATCHDOG_AUTH_TOKEN"' in tf_src
    assert "local.watchdog_cfg.auth_token" in tf_src

    env_contract_path = ROOT / "formal" / "pinned" / "env_contract.yaml"
    env_contract_src = env_contract_path.read_text(encoding="utf-8")
    assert "WATCHDOG_AUTH_TOKEN" not in env_contract_src

    iac_src = (ROOT / ".github" / "workflows" / "iac.yml").read_text(encoding="utf-8")
    assert "watchdog-trigger" in iac_src
    assert "inputs.action != 'plan-summary'" in iac_src
    wd_wf_src = (ROOT / ".github" / "workflows" / "watchdog.yml").read_text(encoding="utf-8")
    assert "- archive" in wd_wf_src
    assert "Install rclone for archive requests" in wd_wf_src
    assert wr.DEFAULT_META_PREFIXES == ("expire-97d/openbao/", "keep/tfstate/", "keep/d1-ledger/")


def test_audit_hardening_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Prefix-scoped lock rule must fail _check_r2_lock (bucket-wide required).
    monkeypatch.setattr(
        wr,
        "_http_json",
        lambda *_a, **_k: (
            200,
            {
                "success": True,
                "result": {
                    "rules": [
                        {
                            "enabled": True,
                            "prefix": "only-sub/",
                            "condition": {"maxAgeSeconds": 65 * 86400},
                        }
                    ]
                },
            },
        ),
    )
    assert wr._check_r2_lock(ACCT_OWNER, "b-backups-meta", "cf_r2_meta_worm", {}) == (
        "cf_r2_meta_worm",
        False,
        "missing_enabled_65d_lock",
    )

    # 2. Truncated token pages and duplicate active token names must fail closed.
    monkeypatch.setattr(
        wr,
        "_http_json",
        lambda *_a, **_k: (
            200,
            {"success": True, "result": [], "result_info": {"total_pages": 2, "count": 0}},
        ),
    )
    assert wr._audit_token_specs({}, (("t", "b", ()),))[2] == "cannot_tell:truncated_tokens"

    monkeypatch.setattr(
        wr,
        "_http_json",
        lambda *_a, **_k: (
            200,
            {
                "success": True,
                "result": [
                    {"name": "t", "status": "active", "policies": []},
                    {"name": "t", "status": "active", "policies": []},
                ],
                "result_info": {"total_pages": 1, "count": 2},
            },
        ),
    )
    assert wr._audit_token_specs({}, (("t", "b", ()),))[:2] == (False, ["duplicate:t"])

    # 3. Custom owner_r2_token_specs with < 4 specs fails closed.
    monkeypatch.setattr(
        wr,
        "_http_json",
        lambda url, **_k: (200, {"success": True, "result": [{}] * 5})
        if "/access/apps" in url
        else (200, {"success": True, "result": {"rules": []}}),
    )
    gov_bad_specs = {
        "cf_watchdog_ro_token": "ai",
        "cf_account_id": ACCT_AI,
        "owner_cf_watchdog_ro_token": "ow",
        "owner_cf_account_id": ACCT_OWNER,
        "r2_state_prod_bucket": "bp",
        "r2_state_nonprod_bucket": "bn",
        "r2_bot_bucket": "bb",
        "r2_backups_bucket": "bk",
        "owner_r2_token_specs": [{"name": "only-one", "bucket": "bk"}],
    }
    res_bad = {n: (ok, d) for n, ok, d in wr._check_cf_governance(gov_bad_specs)}
    assert res_bad["cf_r2_token_isolation"] == (False, "cannot_tell:insufficient_owner_token_specs")
    gov_dup_specs = {
        **gov_bad_specs,
        "owner_r2_token_specs": [
            {"name": "dup", "bucket": "bk"},
            {"name": "dup", "bucket": "bk"},
            {"name": "a", "bucket": "bk-s3"},
            {"name": "b", "bucket": "bk-meta"},
        ],
    }
    res_dup = {n: (ok, d) for n, ok, d in wr._check_cf_governance(gov_dup_specs)}
    assert res_dup["cf_r2_token_isolation"] == (False, "cannot_tell:insufficient_owner_token_specs")
