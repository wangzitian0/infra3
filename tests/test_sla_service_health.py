"""Behavioral tests for Issue #323: sla_hourly tracks service health and outage classification."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent


def _load_alert_runner():
    otlp_dir = str(ROOT / "services" / "otlp")
    if otlp_dir not in sys.path:
        sys.path.insert(0, otlp_dir)
    import alert_runner

    return alert_runner


def test_build_heartbeat_payload_separates_ok_and_service_ok() -> None:
    alert_runner = _load_alert_runner()
    now = int(time.time())

    legacy = alert_runner.build_heartbeat_payload(
        ok=True,
        detail="ok",
        last_delivery_ok_at=now,
        failing_public_routes=[],
        ledger={"days": {}},
        hosts={},
    )
    assert legacy["schema"] == 2
    assert legacy["ok"] is True
    assert "service_ok" not in legacy

    service_down = alert_runner.build_heartbeat_payload(
        ok=True,
        service_ok=False,
        detail="ok",
        last_delivery_ok_at=now,
        failing_public_routes=["api"],
        ledger={"days": {}},
        hosts={},
    )
    assert service_down["ok"] is True
    assert service_down["service_ok"] is False

    delivery_down = alert_runner.build_heartbeat_payload(
        ok=False,
        service_ok=True,
        detail="feishu_down",
        last_delivery_ok_at=now - 300,
        failing_public_routes=[],
        ledger={"days": {}},
        hosts={},
    )
    assert delivery_down["ok"] is False
    assert delivery_down["service_ok"] is True


def test_run_cycle_sends_independent_delivery_ok_and_service_ok(
    tmp_path: Path, monkeypatch
) -> None:
    alert_runner = _load_alert_runner()

    def _run_scenario(
        *,
        probe_results: list[dict[str, Any]],
        host_faults: list[dict[str, str]],
        deliver_raises: bool = False,
        name: str,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        state_file = tmp_path / f"{name}_state.json"
        ledger_file = tmp_path / f"{name}_ledger.json"
        posted: list[dict[str, Any]] = []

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
                probe_results,
                {r["name"] for r in probe_results if not r["ok"] and not r["suppressed"]},
            ),
        )
        monkeypatch.setattr(alert_runner, "fetch_host_snapshots", lambda *a, **kw: {})
        monkeypatch.setattr(alert_runner, "evaluate_host_faults", lambda *a, **kw: host_faults)

        def _fake_deliver(_cfg, _card, *, env_name: str = "production") -> None:
            if deliver_raises:
                raise RuntimeError("feishu_unreachable")

        monkeypatch.setattr(alert_runner, "deliver_card", _fake_deliver)

        def _fake_http(url, *, method="GET", headers=None, body=None, timeout=8.0):
            if url == "https://wd.example.invalid/heartbeat" and body:
                posted.append(json.loads(body.decode("utf-8")))
            return 200, "{}"

        monkeypatch.setattr(alert_runner, "_http_req", _fake_http)

        # Pre-seed failure counter near threshold so deliver_card fires on this cycle.
        state_file.write_text(
            json.dumps(
                {
                    "items": {
                        "probe:api": {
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
        return posted[0], day_entry

    # 1. Production P0 probe fails while alert delivery succeeds -> ok=True, service_ok=False.
    hb_p0_fail, day_p0_fail = _run_scenario(
        name="p0_fail",
        probe_results=[
            {
                "name": "api",
                "env": "production",
                "severity": "P0",
                "ok": False,
                "suppressed": False,
                "detail": "http=502",
                "is_public": True,
            }
        ],
        host_faults=[],
    )
    assert hb_p0_fail["ok"] is True
    assert hb_p0_fail["service_ok"] is False
    assert day_p0_fail == {"total": 1, "healthy": 0}

    # 2. Only P2 production probe fails -> excluded from prod_probes_ok, so service_ok=True.
    hb_p2_fail, day_p2_fail = _run_scenario(
        name="p2_fail",
        probe_results=[
            {
                "name": "portal",
                "env": "production",
                "severity": "P2",
                "ok": False,
                "suppressed": False,
                "detail": "http=503",
                "is_public": False,
            }
        ],
        host_faults=[],
    )
    assert hb_p2_fail["ok"] is True
    assert hb_p2_fail["service_ok"] is True
    assert day_p2_fail == {"total": 1, "healthy": 1}

    # 3. Production host fault with healthy probes -> ok=True, service_ok=False.
    hb_host_fail, day_host_fail = _run_scenario(
        name="host_fail",
        probe_results=[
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
        host_faults=[
            {
                "id": "host:prod00:stale",
                "env": "production",
                "severity": "P0",
                "target": "host/prod00",
                "symptom": "stale",
            }
        ],
    )
    assert hb_host_fail["ok"] is True
    assert hb_host_fail["service_ok"] is False
    assert day_host_fail == {"total": 1, "healthy": 0}

    # 4. Healthy production probes/hosts, but alert delivery fails -> ok=False, service_ok=True.
    # Force a RESOLVED card transition on an otherwise healthy production service.
    state_file = tmp_path / "delivery_fail_resolve_state.json"
    ledger_file = tmp_path / "delivery_fail_resolve_ledger.json"
    posted_resolve: list[dict[str, Any]] = []
    state_file.write_text(
        json.dumps(
            {
                "items": {
                    "probe:api": {
                        "fails": 0,
                        "passes": alert_runner.RECOVERY_THRESHOLD - 1,
                        "active": True,
                        "since": 1000,
                        "paged": True,
                    }
                },
                "last_delivery_ok_at": 1000,
            }
        ),
        encoding="utf-8",
    )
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
    monkeypatch.setattr(alert_runner, "fetch_host_snapshots", lambda *a, **kw: {})
    monkeypatch.setattr(alert_runner, "evaluate_host_faults", lambda *a, **kw: [])

    def _fail_deliver(_cfg, _card, *, env_name: str = "production") -> None:
        raise RuntimeError("feishu_unreachable")

    def _capture_http(url, *, method="GET", headers=None, body=None, timeout=8.0):
        if url == "https://wd.example.invalid/heartbeat" and body:
            posted_resolve.append(json.loads(body.decode("utf-8")))
        return 200, "{}"

    monkeypatch.setattr(alert_runner, "deliver_card", _fail_deliver)
    monkeypatch.setattr(alert_runner, "_http_req", _capture_http)
    alert_runner.run_cycle(state_file=state_file, ledger_file=ledger_file)
    assert len(posted_resolve) == 1
    assert posted_resolve[0]["ok"] is False
    assert posted_resolve[0]["service_ok"] is True
    resolve_ledger = json.loads(ledger_file.read_text(encoding="utf-8"))
    assert next(iter(resolve_ledger["days"].values())) == {"total": 1, "healthy": 1}


def test_watchdog_sla_hourly_uses_service_ok_and_preserves_delivery_alerts() -> None:
    node_bin = shutil.which("node")
    assert node_bin is not None, "node runtime required for Watchdog Worker behavioral test"
    worker_url = (ROOT / "services" / "watchdog" / "worker.js").as_uri()
    shim_url = (ROOT / "tests" / "helpers" / "d1_shim.mjs").as_uri()

    harness = f"""
import worker from {json.dumps(worker_url)};
import {{ createD1Shim }} from {json.dumps(shim_url)};

const calls = [];
globalThis.fetch = async (url, opts = {{}}) => {{
  const body = opts.body ? JSON.parse(opts.body) : null;
  calls.push({{ url, body }});
  if (url.includes("/tenant_access_token/internal")) {{
    return new Response(
      JSON.stringify({{ code: 0, tenant_access_token: "tok-1" }}),
      {{ status: 200 }},
    );
  }}
  if (url.includes("/open-apis/im/v1/messages")) {{
    return new Response(JSON.stringify({{ code: 0 }}), {{ status: 200 }});
  }}
  return new Response("ok", {{ status: 200 }});
}};

const shim = createD1Shim();
const env = {{
  WATCHDOG_TARGETS_JSON: "[]",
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
  HEARTBEAT_TOKEN: "hb-secret",
  WATCHDOG_STATUS_TOKEN: "st-secret",
  FEISHU_APP_ID: "cli_test",
  FEISHU_APP_SECRET: "sec_test",
  FEISHU_CHAT_ID: "oc_push",
  WATCHDOG_DB: shim.d1,
}};

const nowSec = Math.floor(Date.now() / 1000);
const postHb = (payload) =>
  worker.fetch(new Request("https://w.example/heartbeat", {{
    method: "POST",
    headers: {{ Authorization: "Bearer hb-secret", "Content-Type": "application/json" }},
    body: JSON.stringify({{
      schema: 2,
      environment: "production",
      name: "platform-alerting-probes",
      last_delivery_ok_at: nowSec,
      failing_public_routes: [],
      ...payload,
    }}),
  }}), env);
const runCron = async () => {{
  const waited = [];
  await worker.scheduled({{}}, env, {{ waitUntil: (p) => waited.push(p) }});
  await Promise.all(waited);
}};
const readSla = () =>
  shim.db.prepare("SELECT received, healthy FROM sla_hourly LIMIT 1").get();
const readStatus = async () =>
  (await worker.fetch(new Request("https://w.example/status", {{
    headers: {{ Authorization: "Bearer st-secret" }},
  }}), env)).json();

// 1. Failed prod probe + healthy delivery (ok: true, service_ok: false) -> healthy does NOT bump.
await postHb({{ ok: true, service_ok: false, failing_public_routes: ["api"], detail: "ok" }});
const afterServiceDown = readSla();
const hbAfterServiceDown = shim.db.prepare(
  "SELECT last_ok FROM heartbeats WHERE source = 'production:platform-alerting-probes'"
).get();

// 2. Healthy prod service + failed delivery (ok: false, service_ok: true) -> healthy bumps AND
// heartbeat-unhealthy fires after 2 cron ticks.
await postHb({{ ok: false, service_ok: true, detail: "feishu_down" }});
const afterDeliveryDown = readSla();
const hbAfterDeliveryDown = shim.db.prepare(
  "SELECT last_ok FROM heartbeats WHERE source = 'production:platform-alerting-probes'"
).get();

await runCron();
const imAfterTick1 = calls.filter((c) => c.url.includes("/im/v1/messages")).length;
await runCron();
const imAfterTick2 = calls.filter((c) => c.url.includes("/im/v1/messages")).length;
const statusAfterTick2 = await readStatus();

// 3. Omitting service_ok keeps fallback to ok.
await postHb({{ ok: true, detail: "legacy_ok" }});
const afterFallbackOk = readSla();
await postHb({{ ok: false, detail: "legacy_bad" }});
const afterFallbackBad = readSla();

console.log(JSON.stringify({{
  afterServiceDown,
  hbLastOkServiceDown: hbAfterServiceDown.last_ok,
  afterDeliveryDown,
  hbLastOkDeliveryDown: hbAfterDeliveryDown.last_ok,
  imAfterTick1,
  imAfterTick2,
  unhealthyAlertActive:
    "production:platform-alerting-probes:heartbeat-unhealthy" in
    (statusAfterTick2.active_alerts || {{}}),
  afterFallbackOk,
  afterFallbackBad,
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
        "afterServiceDown": {"received": 1, "healthy": 0},
        "hbLastOkServiceDown": 1,
        "afterDeliveryDown": {"received": 2, "healthy": 1},
        "hbLastOkDeliveryDown": 0,
        "imAfterTick1": 0,
        "imAfterTick2": 1,
        "unhealthyAlertActive": True,
        "afterFallbackOk": {"received": 3, "healthy": 2},
        "afterFallbackBad": {"received": 4, "healthy": 2},
    }


def test_watchdog_outage_ignores_p2_and_records_suppressed_p0_without_duplicate_page() -> None:
    node_bin = shutil.which("node")
    assert node_bin is not None, "node runtime required for Watchdog Worker behavioral test"
    worker_url = (ROOT / "services" / "watchdog" / "worker.js").as_uri()
    shim_url = (ROOT / "tests" / "helpers" / "d1_shim.mjs").as_uri()

    harness = f"""
import worker from {json.dumps(worker_url)};
import {{ createD1Shim }} from {json.dumps(shim_url)};

const runScenario = async ({{ targets, failingRoutes }}) => {{
  const calls = [];
  globalThis.fetch = async (url, opts = {{}}) => {{
    calls.push({{ url }});
    if (url.includes("/tenant_access_token/internal")) {{
      return new Response(
        JSON.stringify({{ code: 0, tenant_access_token: "tok-1" }}),
        {{ status: 200 }},
      );
    }}
    if (url.includes("/open-apis/im/v1/messages")) {{
      return new Response(JSON.stringify({{ code: 0 }}), {{ status: 200 }});
    }}
    return new Response("down", {{ status: 503 }});
  }};

  const shim = createD1Shim();
  const env = {{
    WATCHDOG_TARGETS_JSON: JSON.stringify(targets),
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
    HEARTBEAT_TOKEN: "hb-secret",
    WATCHDOG_STATUS_TOKEN: "st-secret",
    FEISHU_APP_ID: "cli_test",
    FEISHU_APP_SECRET: "sec_test",
    FEISHU_CHAT_ID: "oc_push",
    WATCHDOG_DB: shim.d1,
  }};

  const nowSec = Math.floor(Date.now() / 1000);
  await worker.fetch(new Request("https://w.example/heartbeat", {{
    method: "POST",
    headers: {{ Authorization: "Bearer hb-secret", "Content-Type": "application/json" }},
    body: JSON.stringify({{
      schema: 2,
      environment: "production",
      name: "platform-alerting-probes",
      ok: true,
      service_ok: failingRoutes.length === 0,
      last_delivery_ok_at: nowSec,
      failing_public_routes: failingRoutes,
      detail: "ok",
    }}),
  }}), env);

  const waited = [];
  await worker.scheduled({{}}, env, {{ waitUntil: (p) => waited.push(p) }});
  await Promise.all(waited);

  const outages = await (await worker.fetch(new Request("https://w.example/outages", {{
    headers: {{ Authorization: "Bearer st-secret" }},
  }}), env)).json();
  const status = await (await worker.fetch(new Request("https://w.example/status", {{
    headers: {{ Authorization: "Bearer st-secret" }},
  }}), env)).json();
  return {{
    outageCount: outages.outages.length,
    imCalls: calls.filter((c) => c.url.includes("/im/v1/messages")).length,
    suppressed: status.suppressed,
  }};
}};

const p2Unsuppressed = await runScenario({{
  targets: [
    {{
      name: "portal",
      environment: "production",
      url: "https://portal.example/",
      statuses: [200],
      severity: "P2",
    }},
  ],
  failingRoutes: [],
}});

const p2Suppressed = await runScenario({{
  targets: [
    {{
      name: "portal",
      environment: "production",
      url: "https://portal.example/",
      statuses: [200],
      severity: "P2",
    }},
  ],
  failingRoutes: ["portal"],
}});

const p0Suppressed = await runScenario({{
  targets: [
    {{
      name: "api",
      environment: "production",
      url: "https://api.example/",
      statuses: [200],
      severity: "P0",
    }},
  ],
  failingRoutes: ["api"],
}});

console.log(JSON.stringify({{ p2Unsuppressed, p2Suppressed, p0Suppressed }}));
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
        check=True,
    )
    out = json.loads(proc.stdout.strip())
    assert out == {
        "p2Unsuppressed": {"outageCount": 0, "imCalls": 1, "suppressed": []},
        "p2Suppressed": {"outageCount": 0, "imCalls": 0, "suppressed": ["portal"]},
        "p0Suppressed": {"outageCount": 1, "imCalls": 0, "suppressed": ["api"]},
    }


def test_the_storage_machine_is_written_with_its_own_token_only() -> None:
    node_bin = shutil.which("node")
    assert node_bin is not None, "node runtime required for Watchdog Worker behavioral test"
    worker_url = (ROOT / "services" / "watchdog" / "worker.js").as_uri()
    shim_url = (ROOT / "tests" / "helpers" / "d1_shim.mjs").as_uri()
    harness = f"""
import worker from {json.dumps(worker_url)};
import {{ createD1Shim }} from {json.dumps(shim_url)};

const source = (name) => ({{ environment: "production", name }});
const run = async (secrets) => {{
  const shim = createD1Shim();
  const env = {{
    WATCHDOG_HEARTBEATS_JSON: JSON.stringify(
      [source("platform-alerting-probes"), source("storage-backup")],
    ),
    WATCHDOG_DB: shim.d1,
    ...secrets,
  }};
  const post = async (token, name, raw) => (await worker.fetch(
    new Request("https://w.example/heartbeat", {{
      method: "POST",
      headers: token ? {{ Authorization: `Bearer ${{token}}` }} : {{}},
      body: raw ?? JSON.stringify({{ schema: 2, ok: true, environment: "production", name }}),
    }}), env)).status;
  const got = {{
    storeWithShared: await post("shared", "storage-backup"),
    probesWithOwn: await post("mine", "platform-alerting-probes"),
    unknownWithOwn: await post("mine", "nobody"),
    unknownWithShared: await post("shared", "nobody"),
    noToken: await post("", "storage-backup"),
    badJsonNoToken: await post("", "storage-backup", "{{"),
    badJsonShared: await post("shared", "storage-backup", "{{"),
    storeWithOwn: await post("mine", "storage-backup"),
  }};
  const table = shim.db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'heartbeats'").get();
  got.rows = table
    ? shim.db.prepare("SELECT source FROM heartbeats").all().map((r) => r.source)
    : [];
  return got;
}};
console.log(JSON.stringify([
  await run({{ HEARTBEAT_TOKEN: "shared", STORAGE_BACKUP_HEARTBEAT_TOKEN: "mine" }}),
  await run({{ HEARTBEAT_TOKEN: "shared", STORAGE_BACKUP_HEARTBEAT_TOKEN: "" }}),
]));
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
        check=True,
    )
    bound, unbound = json.loads(proc.stdout.strip().splitlines()[-1])
    refused = {
        "storeWithShared": 401,
        "probesWithOwn": 401,
        "unknownWithOwn": 401,
        "unknownWithShared": 404,
        "noToken": 401,
        "badJsonNoToken": 401,
        "badJsonShared": 400,
    }
    assert bound == {**refused, "storeWithOwn": 200, "rows": ["production:storage-backup"]}
    # no secret bound: nothing can write the source, the shared token included
    assert unbound == {**refused, "storeWithOwn": 401, "rows": []}
