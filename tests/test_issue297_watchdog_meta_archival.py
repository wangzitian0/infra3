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
            "archive": {
                "drive_root_folder_id": "root123",
                "drive_token_json": "{}",
                "state_objects": [],
            },
        },
        http_bytes_fn=lambda *_a, **_k: (200, unready_gz, {}),
        drive_put_fn=lambda *a: (unready_puts.append(a), (200, ""))[1],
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

    puts: list[tuple[str, bytes, str]] = []
    cfg = {
        "worker_base_url": "https://wd.example.invalid",
        "auth_token": "auth-tok",
        "archive": {
            "drive_root_folder_id": "root123",
            "drive_token_json": '{"access_token":"dummy"}',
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

    def fake_put(key: str, body: bytes, ctype: str) -> tuple[int, str]:
        puts.append((key, body, ctype))
        return 200, ""

    t1 = datetime(2026, 12, 30, 10, 0, 0, tzinfo=UTC)
    res_plain = wr.archive_tfstate_and_d1(
        cfg,
        now_utc=t1,
        http_bytes_fn=fake_http,
        state_get_fn=fake_state_get,
        drive_put_fn=fake_put,
    )
    assert res_plain["ok"] is False
    assert "archive_failed(plaintext_tfstate_refused:stacks/10-base)" in res_plain["problems"]
    assert res_plain["tfstate_archived"] == []
    assert res_plain["tfstate_skipped"] == ["stacks/20-platform"]
    # Plaintext .tfstate was never written.
    assert not any("tfstate/" in key for key, _d, _c in puts)

    # Valid encrypted state produces immutable key; repeated run produces distinct keys.
    puts.clear()
    cfg_enc = {
        **cfg,
        "archive": {
            "drive_root_folder_id": "root123",
            "drive_token_json": '{"access_token":"dummy"}',
            "state_objects": [{"stack": "stacks/10-base", "last_etag": "old1"}],
        },
    }
    res1 = wr.archive_tfstate_and_d1(
        cfg_enc,
        now_utc=t1,
        http_bytes_fn=fake_http,
        state_get_fn=lambda _it: (200, encrypted_state, "etagA"),
        drive_put_fn=fake_put,
    )
    t2 = t1 + timedelta(minutes=5)
    res2 = wr.archive_tfstate_and_d1(
        cfg_enc,
        now_utc=t2,
        http_bytes_fn=fake_http,
        state_get_fn=lambda _it: (200, encrypted_state, "etagB"),
        drive_put_fn=fake_put,
    )
    assert res1["ok"] is True
    assert res2["ok"] is True
    assert res1["destination"] == "gdrive"
    assert res1["tfstate_archived"] == [
        "cloud/keep/tfstate/stacks/10-base/20261230T100000Z-etagA.tfstate"
    ]
    assert res2["tfstate_archived"] == [
        "cloud/keep/tfstate/stacks/10-base/20261230T100500Z-etagB.tfstate"
    ]
    assert res1["d1_key"] == "cloud/keep/d1-ledger/20261230T100000Z-sla.sql.gz"
    assert res2["d1_key"] == "cloud/keep/d1-ledger/20261230T100500Z-sla.sql.gz"
    assert res1["d1_key"] != res2["d1_key"]
    assert res1["d1_bytes"] < wr.MAX_SLA_EXPORT_BYTES


def test_gdrive_cold_freshness_and_ai_token_isolation(monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC)
    fresh_ts = (now - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    stale_ts = (now - timedelta(hours=72)).strftime("%Y-%m-%dT%H:%M:%SZ")
    gov = {
        "cf_watchdog_ro_token": "tok-ai",
        "cf_account_id": ACCT_AI,
        "r2_state_prod_bucket": "b-state-prod",
        "r2_state_nonprod_bucket": "b-state-nonprod",
        "r2_bot_bucket": "b-bot",
        "drive_root_folder_id": "root123",
        "drive_viewer_sa_json": '{"type":"service_account","client_email":"viewer-sa-placeholder"}',
        "min_access_apps": 5,
    }

    def make_fake_http(*, ai_cross_bucket: bool = False):
        def fake_http(url: str, headers: dict[str, str] | None = None, **_k: Any):
            del headers
            if "/access/apps" in url:
                return 200, {"success": True, "result": [{}] * 6}
            if "/user/tokens?" in url:
                nonprod_res = {
                    f"com.cloudflare.edge.r2.bucket.{ACCT_AI}_default_b-state-nonprod": "*"
                }
                if ai_cross_bucket:
                    nonprod_res[
                        f"com.cloudflare.edge.r2.bucket.{ACCT_AI}_default_b-state-prod"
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
            return 404, {"success": False}

        return fake_http

    # All 3 Drive subfolders healthy -> pass.
    monkeypatch.setattr(wr, "_http_json", make_fake_http())
    monkeypatch.setattr(
        wr,
        "_check_gdrive_cold_freshness",
        lambda *_a, **_kw: ("gdrive_cold_backup_freshness", True, "3/3 fresh"),
    )
    ok_res = {
        name: (ok, detail) for name, ok, detail in wr._check_cf_governance(gov, now_utc=now)
    }
    assert all(ok for ok, _d in ok_res.values()), ok_res
    assert ok_res["gdrive_cold_backup_freshness"] == (True, "3/3 fresh")
    assert ok_res["cf_r2_token_isolation"] == (True, "2/2 scoped")
    assert set(ok_res) == {
        "cf_access_apps",
        "cf_r2_token_isolation",
        "gdrive_cold_backup_freshness",
    }

    # .ai nonprod token touching b-state-prod fails token isolation.
    monkeypatch.setattr(wr, "_http_json", make_fake_http(ai_cross_bucket=True))
    res_x = {name: (ok, detail) for name, ok, detail in wr._check_cf_governance(gov, now_utc=now)}
    assert res_x["cf_r2_token_isolation"][0] is False
    assert "cross_bucket:infra3-r2-state-nonprod" in res_x["cf_r2_token_isolation"][1]

    # Direct _check_gdrive_cold_freshness tests across host/, 1password/, cloud/.
    monkeypatch.undo()

    def fresh_list(_subf: str) -> tuple[int, list[dict[str, Any]]]:
        return 0, [{"Size": 512, "ModTime": fresh_ts}]
    assert wr._check_gdrive_cold_freshness(gov, now_utc=now, list_fn=fresh_list) == (
        "gdrive_cold_backup_freshness",
        True,
        "3/3 fresh",
    )
    for bad_subf, bad_val, expected in (
        ("host/", (0, []), "empty:host/"),
        ("1password/", (0, [{"Size": 0, "ModTime": fresh_ts}]), "zero_bytes:1password/"),
        ("cloud/", (0, [{"Size": 100, "ModTime": stale_ts}]), "stale:cloud/"),
        ("host/", (1, []), "cannot_tell:host/:rc_1"),
    ):
        def _fake_list(subf: str, _bs=bad_subf, _bv=bad_val):
            return _bv if subf == _bs else (0, [{"Size": 512, "ModTime": fresh_ts}])

        name, ok, detail = wr._check_gdrive_cold_freshness(gov, now_utc=now, list_fn=_fake_list)
        assert name == "gdrive_cold_backup_freshness" and ok is False
        assert expected in detail, detail

    # Missing Service Account config fails closed as cannot_tell.
    monkeypatch.setattr(wr.shutil, "which", lambda _cmd: "/usr/bin/rclone")
    assert wr._check_gdrive_cold_freshness({}, now_utc=now) == (
        "gdrive_cold_backup_freshness",
        False,
        "cannot_tell:missing_drive_viewer_config",
    )
    # Missing rclone binary fails closed as cannot_tell.
    monkeypatch.setattr(wr.shutil, "which", lambda _cmd: None)
    assert wr._check_gdrive_cold_freshness(gov, now_utc=now) == (
        "gdrive_cold_backup_freshness",
        False,
        "cannot_tell:missing_rclone",
    )


def test_legacy_symbols_removed_and_iac_triggers_watchdog() -> None:
    report_src = (ROOT / "scripts" / "watchdog_report.py").read_text(encoding="utf-8")
    legacy_re = (
        r"2592000|missing_enabled_30d_lock|infra3-backups-runtime-rw|"
        r"cf_r2_dual_account_split|cf_r2_backups_worm|cf_r2_s3_worm|"
        r"cf_r2_meta_worm|cf_r2_bot_lock|cf_r2_prefix_freshness|DEFAULT_META_PREFIXES"
    )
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
    assert "- name: Install rclone\n        run:" in wd_wf_src
    assert "Install rclone for archive requests" not in wd_wf_src
    assert 'REPORT_EVENT_NAME:-}" = "schedule"' in wd_wf_src
    assert 'REPORT_SCHED:-}" = "17 2 * * *"' in wd_wf_src
    assert "args+=(--also-archive)" in wd_wf_src
    assert "scripts/watchdog_report.py --request-type archive" not in wd_wf_src
    assert wr.DEFAULT_DRIVE_SUBFOLDER_AGES == (
        ("host/", 172800),
        ("1password/", 691200),
        ("cloud/", 172800),
    )


def test_audit_hardening_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Truncated token pages and duplicate active token names must fail closed.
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

    # 2. Missing drive archive config fails closed before attempting any upload.
    res_no_cfg = wr.archive_tfstate_and_d1(
        {"worker_base_url": "https://wd.example.invalid", "auth_token": "tok"}
    )
    assert res_no_cfg["ok"] is False
    assert "archive_failed(missing_drive_archive_config)" in res_no_cfg["problems"]


def _aes256_gcm(key: bytes, nonce: bytes, data: bytes, *, encrypt: bool, tag: bytes = b"") -> Any:
    """Real OpenSSL libcrypto EVP_aes_256_gcm wrapper (no pip cryptography dependency)."""
    import ctypes
    import ctypes.util

    lib_name = ctypes.util.find_library("crypto")
    if not lib_name:
        pytest.skip("libcrypto not available")
    lib = ctypes.CDLL(lib_name)
    lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
    lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_aes_256_gcm.restype = ctypes.c_void_p
    lib.EVP_CipherInit_ex.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int,
    ]
    lib.EVP_CIPHER_CTX_ctrl.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p,
    ]
    lib.EVP_CipherUpdate.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int),
        ctypes.c_char_p, ctypes.c_int,
    ]
    lib.EVP_CipherFinal_ex.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int),
    ]
    ctx = lib.EVP_CIPHER_CTX_new()
    assert ctx
    try:
        evp_gcm_set_ivlen, evp_gcm_get_tag, evp_gcm_set_tag = 0x9, 0x10, 0x11
        assert lib.EVP_CipherInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None, int(encrypt))
        assert lib.EVP_CIPHER_CTX_ctrl(ctx, evp_gcm_set_ivlen, len(nonce), None) == 1
        assert lib.EVP_CipherInit_ex(ctx, None, None, key, nonce, int(encrypt)) == 1
        if not encrypt:
            tbuf = ctypes.create_string_buffer(tag, len(tag))
            assert lib.EVP_CIPHER_CTX_ctrl(ctx, evp_gcm_set_tag, len(tag), tbuf) == 1
        out_buf = ctypes.create_string_buffer(len(data) + 16)
        out_len = ctypes.c_int(0)
        assert lib.EVP_CipherUpdate(ctx, out_buf, ctypes.byref(out_len), data, len(data)) == 1
        final_len = ctypes.c_int(0)
        ok = lib.EVP_CipherFinal_ex(
            ctx, ctypes.byref(out_buf, out_len.value), ctypes.byref(final_len)
        )
        if ok != 1:
            raise ValueError("AES-256-GCM authentication failed")
        total = out_buf.raw[: out_len.value + final_len.value]
        if encrypt:
            tbuf = ctypes.create_string_buffer(16)
            assert lib.EVP_CIPHER_CTX_ctrl(ctx, evp_gcm_get_tag, 16, tbuf) == 1
            return total, tbuf.raw
        return total
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def test_discover_declared_state_backends_and_missing_backend_fails(tmp_path: Path) -> None:
    live = wr.discover_declared_state_backends(ROOT)
    assert [d["stack"] for d in live] == [
        "stacks/00-foundation",
        "stacks/10-base",
        "stacks/10-base/nodes",
        "stacks/15-secrets/prod",
        "stacks/20-platform",
        "stacks/30-apps/production",
        "stacks/30-apps/staging",
    ]
    assert all(d["bucket"] and d["key"].endswith(".tfstate") for d in live)

    # Commented-out backends and .example files must be ignored.
    s1 = tmp_path / "stacks" / "10-real"
    s1.mkdir(parents=True)
    (s1 / "backend.tf").write_text(
        '// backend "s3" { bucket = "ignored" key = "ignored" }\n'
        '# backend "s3" { bucket = "ignored2" key = "ignored2" }\n'
        'terraform {\n'
        '  /* backend "s3" { bucket = "ignored3" key = "ignored3" } */\n'
        '  backend "s3" {\n'
        '    bucket = "b-prod"\n'
        '    key    = "stacks/10-real/terraform.tfstate"\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )
    (s1 / "backend.tf.example").write_text(
        'terraform { backend "s3" { bucket = "ex" key = "ex.tfstate" } }\n', encoding="utf-8"
    )
    s2 = tmp_path / "stacks" / "99-dummy"
    s2.mkdir(parents=True)
    (s2 / "backend.tf").write_text(
        'terraform { backend "s3" { bucket = "b-prod" '
        'key = "stacks/99-dummy/terraform.tfstate" } }',
        encoding="utf-8",
    )
    found = wr.discover_declared_state_backends(tmp_path)
    assert [d["stack"] for d in found] == ["stacks/10-real", "stacks/99-dummy"]

    enc = json.dumps({
        "encrypted_data": "YWJj",
        "meta": {"key_provider.pbkdf2.state": "e30="},
    }).encode()
    gz = gzip.compress(json.dumps({"sla_hourly": [], "schedules": []}).encode(), mtime=0)
    puts: list[tuple[str, bytes, str]] = []
    res = wr.archive_tfstate_and_d1(
        {
            "worker_base_url": "https://wd.example.invalid",
            "auth_token": "tok",
            "archive": {
                "owner_r2_bucket": "owner-archive",
                "state_objects": [{"stack": "stacks/10-real"}],
            },
        },
        now_utc=datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC),
        http_bytes_fn=lambda *_a, **_k: (200, gz, {}),
        state_get_fn=lambda _it: (200, enc, "e1"),
        r2_put_fn=lambda k, b, c: (puts.append((k, b, c)), (200, ""))[1],
        stacks_root=tmp_path,
    )
    assert res["ok"] is False
    assert res["destination"] == "owner_r2"
    assert "archive_failed(missing_declared_backend:stacks/99-dummy)" in res["problems"]
    assert res["tfstate_archived"] == ["tfstate/stacks/10-real/20261230T120000Z-e1.tfstate"]

    # Declared backend without bucket/key also fails closed when state_objects is omitted.
    s3 = tmp_path / "stacks" / "98-incomplete"
    s3.mkdir(parents=True)
    (s3 / "backend.tf").write_text('terraform { backend "s3" {} }\n', encoding="utf-8")
    res_inc = wr.archive_tfstate_and_d1(
        {
            "worker_base_url": "https://wd.example.invalid",
            "auth_token": "tok",
            "archive": {"owner_r2_bucket": "owner-archive"},
        },
        now_utc=datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC),
        http_bytes_fn=lambda *_a, **_k: (200, gz, {}),
        state_get_fn=lambda _it: (200, enc, "e1"),
        r2_put_fn=lambda *_a: (200, ""),
        stacks_root=tmp_path,
    )
    assert res_inc["ok"] is False
    assert "archive_failed(missing_declared_backend:stacks/98-incomplete)" in res_inc["problems"]


def test_owner_r2_daily_upload_ignores_etag_and_roundtrips_encrypted_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import base64
    import hashlib
    import os

    # Create a real PBKDF2-SHA512 + AES-256-GCM encrypted OpenTofu state envelope.
    passphrase = "throwaway-test-passphrase-for-issue362"
    salt = os.urandom(16)
    nonce = os.urandom(12)
    iterations = 10_000
    orig_state = {
        "version": 4,
        "terraform_version": "1.13.13",
        "lineage": "test-lineage-362",
        "resources": [{"type": "cloudflare_record", "name": "rec"}],
    }
    key = hashlib.pbkdf2_hmac(
        "sha512", f"{passphrase}:state:stacks/10-base".encode(), salt, iterations, dklen=32
    )
    ct, tag = _aes256_gcm(key, nonce, json.dumps(orig_state).encode("utf-8"), encrypt=True)
    meta_inner = base64.b64encode(
        json.dumps({"salt": base64.b64encode(salt).decode(), "iterations": iterations}).encode()
    ).decode()
    encrypted_state = json.dumps(
        {
            "encrypted_data": base64.b64encode(nonce + ct + tag).decode(),
            "meta": {"key_provider.pbkdf2.dedicated_state_key": meta_inner},
        }
    ).encode("utf-8")
    assert wr.is_encrypted_opentofu_state(encrypted_state) is True

    stk = tmp_path / "stacks" / "10-base"
    stk.mkdir(parents=True)
    (stk / "backend.tf").write_text(
        'terraform { backend "s3" { bucket = "b-prod" key = "stacks/10-base/terraform.tfstate" } }',
        encoding="utf-8",
    )
    export_doc = {
        "schema_version": 1,
        "sla_hourly": [
            {"source": "production:platform-alerting-probes", "hour_bucket": 1,
             "expected": 60, "received": 60, "healthy": 60}
        ],
        "schedules": [],
    }
    gz_export = gzip.compress(json.dumps(export_doc).encode("utf-8"), mtime=0)
    puts: dict[str, bytes] = {}
    t1 = datetime(2026, 12, 30, 8, 0, 0, tzinfo=UTC)
    cfg = {
        "worker_base_url": "https://wd.example.invalid",
        "auth_token": "tok",
        "archive": {
            "owner_r2_bucket": "owner-archive",
            "state_objects": [{"stack": "stacks/10-base", "last_etag": "unchanged-etag"}],
        },
    }
    res = wr.archive_tfstate_and_d1(
        cfg,
        now_utc=t1,
        http_bytes_fn=lambda *_a, **_k: (200, gz_export, {}),
        state_get_fn=lambda _it: (200, encrypted_state, "unchanged-etag"),
        r2_put_fn=lambda k, b, _c: (puts.__setitem__(k, b), (200, ""))[1],
        stacks_root=tmp_path,
    )
    assert res["ok"] is True
    assert res["destination"] == "owner_r2"
    assert res["tfstate_skipped"] == []
    tf_key = "tfstate/stacks/10-base/20261230T080000Z-unchanged-etag.tfstate"
    d1_key = "d1-ledger/20261230T080000Z-sla.sql.gz"
    assert res["tfstate_archived"] == [tf_key]
    assert res["d1_key"] == d1_key
    assert set(puts) == {tf_key, d1_key}

    # Decrypt archived state and verify exact parity + tamper detection.
    env_doc = json.loads(puts[tf_key].decode("utf-8"))
    meta = json.loads(base64.b64decode(env_doc["meta"]["key_provider.pbkdf2.dedicated_state_key"]))
    raw = base64.b64decode(env_doc["encrypted_data"])
    dec_key = hashlib.pbkdf2_hmac(
        "sha512",
        f"{passphrase}:state:stacks/10-base".encode(),
        base64.b64decode(meta["salt"]),
        int(meta["iterations"]),
        dklen=32,
    )
    pt = _aes256_gcm(dec_key, raw[:12], raw[12:-16], encrypt=False, tag=raw[-16:])
    assert json.loads(pt.decode("utf-8")) == orig_state
    tampered = bytearray(raw[12:-16])
    tampered[0] ^= 0xFF
    with pytest.raises(ValueError, match="authentication failed"):
        _aes256_gcm(dec_key, raw[:12], bytes(tampered), encrypt=False, tag=raw[-16:])

    # Plaintext state is refused and never uploaded in owner_r2 mode.
    plain_puts: list[str] = []
    plain_res = wr.archive_tfstate_and_d1(
        cfg,
        now_utc=t1,
        http_bytes_fn=lambda *_a, **_k: (200, gz_export, {}),
        state_get_fn=lambda _it: (200, json.dumps(orig_state).encode(), "plain1"),
        r2_put_fn=lambda k, _b, _c: (plain_puts.append(k), (200, ""))[1],
        stacks_root=tmp_path,
    )
    assert plain_res["ok"] is False
    assert "archive_failed(plaintext_tfstate_refused:stacks/10-base)" in plain_res["problems"]
    assert not any(k.startswith("tfstate/") for k in plain_puts)

    # Restore archived gzipped D1 SQL into empty SQLite DB.
    conn = sqlite3.connect(":memory:")
    conn.executescript(gzip.decompress(puts[d1_key]).decode("utf-8"))
    assert conn.execute("SELECT COUNT(*) FROM sla_hourly").fetchone() == (1,)

    # Missing owner_r2 credentials fail closed.
    no_creds = wr.archive_tfstate_and_d1(
        {"archive": {"owner_r2_bucket": "owner-archive"}, "worker_base_url": "x", "auth_token": "t"}
    )
    assert no_creds["ok"] is False
    assert "archive_failed(missing_owner_r2_archive_config)" in no_creds["problems"]

    # Real _put_file transport invokes `rclone copyto --immutable` with OWNER env vars.
    seen_calls: list[tuple[list[str], dict[str, str] | None]] = []

    def fake_run(cmd: list[str], env: dict[str, str] | None = None, **_kw: Any):
        seen_calls.append((cmd, env))
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(wr.shutil, "which", lambda _c: "/usr/bin/rclone")
    monkeypatch.setattr(wr.subprocess, "run", fake_run)
    tr_res = wr.archive_tfstate_and_d1(
        {
            "worker_base_url": "https://wd.example.invalid",
            "auth_token": "tok",
            "archive": {
                "owner_r2_bucket": "owner-archive",
                "owner_r2_s3_endpoint": "https://r2.example.invalid",
                "owner_r2_access_key": "ak-dummy",
                "owner_r2_secret_key": "sk-dummy",
            },
        },
        now_utc=t1,
        http_bytes_fn=lambda *_a, **_k: (200, gz_export, {}),
        state_get_fn=lambda _it: (200, encrypted_state, "e9"),
        stacks_root=tmp_path,
    )
    assert tr_res["ok"] is True
    assert len(seen_calls) == 2
    assert "copyto" in seen_calls[0][0] and "--immutable" in seen_calls[0][0]
    assert seen_calls[0][0][-1].startswith(":s3:owner-archive/tfstate/stacks/10-base/")
    assert seen_calls[0][1] is not None
    assert seen_calls[0][1]["RCLONE_CONFIG_OWNER_ACCESS_KEY_ID"] == "ak-dummy"


def test_owner_bucket_lock_sources_and_public_sanitization(monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC)
    fresh_ts = (now - timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    stale_ts = (now - timedelta(hours=72)).strftime("%Y-%m-%dT%H:%M:%SZ")
    stale_1p_ts = (now - timedelta(days=9)).strftime("%Y-%m-%dT%H:%M:%SZ")
    gov = {
        "owner_cf_account_id": ACCT_OWNER,
        "owner_r2_bucket": "secret-owner-bucket-name",
        "owner_cf_watchdog_ro_token": "tok-owner-ro-secret",
        "owner_r2_s3_endpoint": "https://owner-r2.example.invalid",
        "owner_r2_access_key": "ak-owner",
        "owner_r2_secret_key": "sk-owner",
    }

    # 1. REST /lock endpoint (singular) passes at 30d and 65d for both payload shapes.
    seen_urls: list[str] = []

    def make_lock_http(status: int, payload: Any):
        def _fn(url: str, headers: dict[str, str] | None = None):
            seen_urls.append(url)
            assert headers == {"Authorization": "Bearer tok-owner-ro-secret"}
            return status, payload

        return _fn

    rule_30d = {"enabled": True, "prefix": "", "condition": {"maxAgeSeconds": 30 * 86400}}
    assert wr.check_owner_bucket_lock(
        gov, http_json_fn=make_lock_http(200, {"success": True, "result": {"rules": [rule_30d]}})
    ) == ("owner_r2_bucket_lock", True, "enabled:30d")
    assert seen_urls[-1].endswith(
        f"/accounts/{ACCT_OWNER}/r2/buckets/secret-owner-bucket-name/lock"
    )
    rule_65d = {"enabled": True, "condition": {"max_age_seconds": 65 * 86400}}
    assert wr.check_owner_bucket_lock(
        gov, http_json_fn=make_lock_http(200, {"success": True, "result": [rule_65d]})
    ) == ("owner_r2_bucket_lock", True, "enabled:65d")

    # 2. Fail closed on 29d, disabled, prefix-narrowed, HTTP error, or bad payload.
    for payload, expected_sub in (
        ({"success": True, "result": {"rules": [
            {"enabled": True, "condition": {"maxAgeSeconds": 29 * 86400}}
        ]}}, "lock_below_30d:"),
        ({"success": True, "result": {"rules": [
            {"enabled": False, "condition": {"maxAgeSeconds": 65 * 86400}}
        ]}}, "lock_disabled"),
        ({"success": True, "result": {"rules": [
            {"enabled": True, "prefix": "tfstate/", "condition": {"maxAgeSeconds": 65 * 86400}}
        ]}}, "lock_prefix_narrowed"),
        ({"success": True, "result": {"rules": []}}, "lock_missing_rule"),
        ({"success": True, "result": "bad"}, "cannot_tell:bad_lock_payload"),
    ):
        name, ok, det = wr.check_owner_bucket_lock(gov, http_json_fn=make_lock_http(200, payload))
        assert name == "owner_r2_bucket_lock" and ok is False and expected_sub in det, det

    assert wr.check_owner_bucket_lock(gov, http_json_fn=make_lock_http(403, {})) == (
        "owner_r2_bucket_lock", False, "cannot_tell:http_403"
    )

    # 3. Delete-probe fallback: 403 passes; 200/204/500 fail closed.
    assert wr.check_owner_bucket_lock({}, delete_probe_fn=lambda: 403) == (
        "owner_r2_bucket_lock", True, "delete_refused:403"
    )
    for code, exp in ((200, "lock_delete_allowed:200"), (204, "lock_delete_allowed:204"),
                      (500, "cannot_tell:delete_probe_500")):
        name, ok, det = wr.check_owner_bucket_lock({}, delete_probe_fn=lambda c=code: c)
        assert name == "owner_r2_bucket_lock" and ok is False and det == exp

    # 4. Per-source freshness check: all 10 live sources pass, any 1 bad source fails naming it.
    assert wr.check_owner_bucket_sources(
        gov, now_utc=now, stacks_root=ROOT,
        list_fn=lambda _s: (0, [{"Size": 1024, "ModTime": fresh_ts}]),
    ) == ("owner_r2_archive_freshness", True, "10/10 fresh")
    for target_src in ("tfstate/stacks/20-platform", "d1-ledger", "openbao", "1password"):
        src_stale = stale_1p_ts if target_src == "1password" else stale_ts
        for bad_val, exp in (
            ((0, []), f"missing:{target_src}"),
            ((0, [{"Size": 0, "ModTime": fresh_ts}]), f"zero_bytes:{target_src}"),
            ((0, [{"Size": 100, "ModTime": src_stale}]), f"stale:{target_src}:"),
            ((1, []), f"cannot_tell:{target_src}:rc_1"),
        ):
            name, ok, det = wr.check_owner_bucket_sources(
                gov, now_utc=now, stacks_root=ROOT,
                list_fn=lambda s, t=target_src, bv=bad_val: (
                    bv if s == t else (0, [{"Size": 512, "ModTime": fresh_ts}])
                ),
            )
            assert name == "owner_r2_archive_freshness" and ok is False and exp in det, (
                target_src, det
            )

    # 5. _check_cf_governance wires both checks when owner_r2_bucket is set (hygiene stays clean).
    monkeypatch.setattr(wr, "_http_json", lambda url, **_k: (
        (200, {"success": True, "result": [{}] * 5}) if "/access/apps" in url
        else (200, {"success": True, "result": {"rules": [rule_30d]}}) if url.endswith("/lock")
        else (200, {"success": True, "result": [
            {"name": "infra3-r2-state-nonprod", "status": "active", "policies": [{
                "effect": "allow",
                "resources": {f"com.cloudflare.edge.r2.bucket.{ACCT_AI}_default_b-nonprod": "*"},
                "permission_groups": [{"name": "Workers R2 Storage Bucket Item Write"}],
            }]}
        ]})
    ))
    monkeypatch.setattr(
        wr, "_check_gdrive_cold_freshness",
        lambda *_a, **_k: ("gdrive_cold_backup_freshness", True, "3/3 fresh"),
    )
    monkeypatch.setattr(
        wr, "check_owner_bucket_sources",
        lambda *_a, **_k: ("owner_r2_archive_freshness", False, "stale:d1-ledger:72.0h"),
    )
    cfg = {
        "governance": {
            **gov,
            "cf_watchdog_ro_token": "tok-ai",
            "cf_account_id": ACCT_AI,
            "r2_state_prod_bucket": "b-prod",
            "r2_state_nonprod_bucket": "b-nonprod",
        }
    }
    cf_res = {n: (ok, d) for n, ok, d in wr._check_cf_governance(cfg["governance"], now_utc=now)}
    assert set(cf_res) == {
        "cf_access_apps", "cf_r2_token_isolation", "gdrive_cold_backup_freshness",
        "owner_r2_bucket_lock", "owner_r2_archive_freshness",
    }
    assert cf_res["owner_r2_bucket_lock"] == (True, "enabled:30d")
    assert cf_res["owner_r2_archive_freshness"] == (False, "stale:d1-ledger:72.0h")
    monkeypatch.setattr(wr, "_check_gh_governance", lambda *_a, **_k: [])
    _gl, probs = wr.assess_governance(cfg, repo="wangzitian0/infra3", gh_token="t")
    assert wr.extract_public_check_names(probs) == ["owner_r2_archive_freshness"]
    safe_out = " ".join(wr.sanitize_public_problems([
        "governance_drift(owner_r2_bucket_lock:lock_below_30d:2505600s)",
        "governance_cannot_tell(owner_r2_bucket_lock:cannot_tell:http_403)",
        "governance_drift(owner_r2_archive_freshness:stale:d1-ledger:72.0h)",
    ]))
    assert "governance_policy_drift" in safe_out
    assert "governance_probe_unreachable_or_denied" in safe_out
    for leak in ("secret-owner-bucket-name", "tok-owner-ro-secret", "owner-r2.example.invalid",
                 "2505600", "d1-ledger"):
        assert leak not in safe_out


def test_daily_report_also_archive_runs_before_governance_and_merges_problems(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """--also-archive runs before governance, merges findings once, and survives Worker outage."""
    import json

    status_path = tmp_path / "status.json"
    outages_path = tmp_path / "outages.json"
    status_path.write_text(
        json.dumps({
            "ok": True,
            "tri_state": "HEALTHY",
            "age_sec": 10,
            "heartbeats": {
                "production:platform-alerting-probes": {
                    "age_sec": 30,
                    "ok": True,
                    "tri_state": "HEALTHY",
                }
            },
            "active_alerts": [],
        }),
        encoding="utf-8",
    )
    outages_path.write_text(json.dumps({"outages": []}), encoding="utf-8")

    monkeypatch.setenv("WATCHDOG_REPORT_CONFIG_JSON", json.dumps({
        "worker_base_url": "https://wd.example.invalid",
        "status_token": "st-tok",
        "heartbeat_token": "hb-tok",
    }))
    monkeypatch.setenv("GITHUB_REPOSITORY", "wangzitian0/infra3")
    monkeypatch.setenv("GITHUB_TOKEN", "gh-tok")

    order: list[str] = []
    cards: list[dict[str, Any]] = []
    synced: list[list[str]] = []

    def _fake_archive(_cfg: dict[str, Any]) -> dict[str, Any]:
        order.append("archive")
        return {"ok": False, "problems": ["archive_failed(d1_put:http_502)"]}

    def _fake_gov(*_a: Any, **_k: Any) -> tuple[list[str], list[str]]:
        order.append("governance")
        return [], []

    def _fake_http(url: str, **_k: Any) -> tuple[int, dict[str, Any]]:
        if url.endswith("/heartbeat"):
            return 200, {"ok": True}
        return 502, {"error": "worker_down"}

    monkeypatch.setattr(wr, "archive_tfstate_and_d1", _fake_archive)
    monkeypatch.setattr(wr, "assess_governance", _fake_gov)
    monkeypatch.setattr(wr, "send_feishu_report", lambda _cfg, card: cards.append(card))
    monkeypatch.setattr(wr, "sync_fallback_issue", lambda probs, **_k: synced.append(list(probs)))
    monkeypatch.setattr(wr, "_http_json", _fake_http)

    rc = wr.main([
        "--request-type", "report",
        "--mode", "daily",
        "--also-archive",
        "--status-file", str(status_path),
        "--outages-file", str(outages_path),
    ])
    assert rc == 1
    assert order == ["archive", "governance"]
    assert len(cards) == 1
    assert "DEGRADED" in cards[0]["elements"][0]["text"]["content"]
    assert "archive_failed(d1_put:http_502)" in cards[0]["elements"][0]["text"]["content"]
    assert synced == [["archive_failed(d1_put:http_502)"]]

    # Even when Worker /status is unreachable, archive still runs and merges into fallback issue.
    order.clear()
    synced.clear()
    rc_outage = wr.main(["--request-type", "report", "--mode", "daily", "--also-archive"])
    assert rc_outage == 1
    assert order == ["archive"]
    assert synced == [["worker_api_error status_http=502 outages_http=502",
                       "archive_failed(d1_put:http_502)"]]
