"""Tests for Issue #297 & #488 Slice 3: WATCHDOG_AUTH_TOKEN, /sla-export, and retired archival."""

from __future__ import annotations

import base64
import gzip
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MAX_SLA_EXPORT_BYTES = 51200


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
    assert len(gz_bytes) < MAX_SLA_EXPORT_BYTES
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


def test_legacy_symbols_removed_and_iac_triggers_watchdog() -> None:
    report_src = (ROOT / "scripts" / "watchdog_report.py").read_text(encoding="utf-8")
    legacy_re = (
        r"2592000|missing_enabled_30d_lock|infra3-backups-runtime-rw|"
        r"cf_r2_dual_account_split|cf_r2_backups_worm|cf_r2_s3_worm|"
        r"cf_r2_meta_worm|cf_r2_bot_lock|cf_r2_prefix_freshness|DEFAULT_META_PREFIXES|"
        r"archive_tfstate_and_d1|assess_governance|--also-archive"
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
    assert "- archive" not in wd_wf_src
    assert "- governance" not in wd_wf_src
    assert "Install rclone" not in wd_wf_src
    assert "--also-archive" not in wd_wf_src
