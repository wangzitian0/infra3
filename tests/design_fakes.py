"""The fakes that the design value tests run the code against: no network and no real service."""

from __future__ import annotations

import functools
import importlib.util
import json
import shutil
import subprocess
import time
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def no_network(*args: object, **kwargs: object) -> None:
    raise AssertionError("the design tests reach no network")


def alert_evaluator(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> ModuleType:
    """A private copy of the alert evaluator, on its code defaults and with no network."""
    for name in (
        "HEARTBEAT_URL",
        "HEARTBEAT_TOKEN",
        "EXPECTED_GUARD_HOSTS",
        "OPTIONAL_GUARD_HOSTS",
        "INFRA_PROBE_INTERVAL_SECONDS",
        "INFRA_PROBE_FAILURE_THRESHOLD",
    ):
        monkeypatch.delenv(name, raising=False)
    runner = private_module("services/otlp/alert_runner.py", "alert_runner_under_design")

    monkeypatch.setattr(runner, "_http_req", no_network)
    monkeypatch.setattr(runner, "build_probe_specs", lambda cfg: [])
    monkeypatch.setattr(runner, "DEFAULT_ENV_FILE", tmp_path / "no.env")
    monkeypatch.setattr(runner, "DEFAULT_ALERTS_FILE", ROOT / "services/homer/alerts.yaml")
    return runner


def private_module(path: str, name: str) -> ModuleType:
    """A fresh copy of a script, so that what a test patches stays in that test."""
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def probe_specs() -> list[dict[str, Any]]:
    """The probes the alert evaluator runs on its code defaults."""
    runner = private_module("services/otlp/alert_runner.py", "alert_runner_probes")
    return runner.build_probe_specs({})


def faked_probes(
    runner: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> tuple[list[dict[str, Any]], set[str]]:
    """The real probes with faked answers: each one fails while its name is in the set."""
    specs, down = probe_specs(), set()
    monkeypatch.setattr(runner, "build_probe_specs", lambda cfg: specs)
    faked = functools.partial(
        runner.evaluate_probes_with_deps, runner=lambda spec: (spec["name"] not in down, "fake")
    )
    monkeypatch.setattr(runner, "evaluate_probes_with_deps", faked)
    return specs, down


def cards_sent(runner: ModuleType, monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    """Every alert the evaluator sends from now on, as (chat, title)."""
    sent: list[tuple[str, str]] = []
    monkeypatch.setattr(
        runner,
        "deliver_card",
        lambda cfg, card, env_name: sent.append((env_name, card["header"]["title"]["content"])),
    )
    return sent


def home_machines() -> dict[str, dict[str, Any]]:
    machines = yaml.safe_load((ROOT / "facts.yaml").read_text(encoding="utf-8"))["machines"]
    return {name: machine for name, machine in machines.items() if not machine.get("external")}


def healthy_report(host: str) -> dict[str, Any]:
    return {
        "generated_at_unix": int(time.time()),
        "host": host,
        "disk_pct": 20,
        "oom_count": 0,
        "daily_backup_age_hours": 1,
        "weekly_backup_age_hours": None,
        "unhealthy_containers": [],
        "failed_backup_units": [],
        "running_containers": [],
    }


def outside_watchdog(script: str) -> Any:
    """Run the watchdog Worker on a fake clock, network and database. `script` prints one line."""
    node = shutil.which("node")
    assert node, "node runtime required to run the watchdog worker"
    sources = json.loads((ROOT / "services/watchdog/sources.json").read_text(encoding="utf-8"))
    [monitor] = [h for h in sources if h["name"] == "platform-alerting-probes"]
    harness = f"""
import worker from {json.dumps((ROOT / "services/watchdog/worker.js").as_uri())};
import {{ createD1Shim }} from {json.dumps((ROOT / "tests/helpers/d1_shim.mjs").as_uri())};

const monitor = {json.dumps(monitor)}, ALERTS = "production-chat";
let clock = Date.UTC(2030, 0, 1, 0, 0, 1), shim, env, down, pushed, mailed, mailStatus, chatDown;
Date.now = () => clock;
globalThis.fetch = async (url, init) => {{
  if (String(url).endsWith("/tenant_access_token/internal")) {{
    return new Response('{{"code":0,"tenant_access_token":"t"}}');
  }}
  if (String(url).includes("/open-apis/im/v1/messages")) {{
    if (chatDown) return new Response('{{"code":1}}');
    const sent = JSON.parse(init.body);
    if (sent.receive_id === ALERTS) pushed.push(sent.content);
  }}
  if (String(url) === "https://api.resend.com/emails") {{
    mailed.push(clock);
    return new Response("{{}}", {{ status: mailStatus }});
  }}
  return new Response('{{"code":0}}', {{ status: down.has(String(url)) ? 502 : 200 }});
}};
const fresh = (extra = {{}}) => {{
  shim = createD1Shim(), down = new Set(), pushed = [], mailed = [];
  mailStatus = 200, chatDown = false;
  env = {{ WATCHDOG_DB: shim.d1, HEARTBEAT_TOKEN: "hb", WATCHDOG_STATUS_TOKEN: "st",
    WATCHDOG_HEARTBEATS_JSON: JSON.stringify([monitor]), ALERT_DELIVERY_MODE: "feishu_app",
    FEISHU_APP_ID: "a", FEISHU_APP_SECRET: "b", FEISHU_CHAT_ID: ALERTS,
    WATCHDOG_RETRY_MS: "0", ...extra }};
}};
const call = (path, init) => worker.fetch(new Request("https://w.invalid" + path, init), env);
const beat = (body) => call("/heartbeat", {{ method: "POST",
  headers: {{ Authorization: "Bearer hb", "Content-Type": "application/json" }},
  body: JSON.stringify(body || {{ schema: 2, environment: "production", name: monitor.name,
    ok: true, service_ok: true, failing_public_routes: [],
    last_delivery_ok_at: Math.floor(clock / 1000) }}) }});
const cron = async () => {{
  const waits = [];
  await worker.scheduled({{}}, env, {{ waitUntil: (p) => waits.push(p) }});
  await Promise.all(waits);
}};
const view = async () =>
  (await call("/status", {{ headers: {{ Authorization: "Bearer st" }} }})).json();
fresh();
{script}
"""
    done = subprocess.run(
        [node, "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return json.loads(done.stdout.strip().splitlines()[-1])


def daily_report(
    monkeypatch: pytest.MonkeyPatch, watchdog_answers: bool, last_check_age_sec: int = 10
) -> tuple[int, list[tuple[str, str, Any]]]:
    """One daily report run on a fake network: its exit code and every request it made."""
    report = private_module("scripts/watchdog_report.py", "watchdog_report_under_design")
    requests: list[tuple[str, str, Any]] = []
    beat = {"age_sec": 10, "ok": True, "tri_state": "OK"}
    status = {"ok": True, "tri_state": "OK", "age_sec": last_check_age_sec, "outages": []}
    status["heartbeats"] = {"production:platform-alerting-probes": beat}

    def reply(url: str, *, method: str = "GET", body: Any = None, **_: object) -> tuple[int, Any]:
        requests.append((method, url, body))
        if url.startswith("https://api.github.com/"):
            return (200, []) if method == "GET" else (201, {})
        if url.startswith("https://open.feishu.cn/"):
            return 200, {"code": 0, "tenant_access_token": "t"}
        return (200, status) if watchdog_answers else (503, {})

    monkeypatch.setattr(report, "_http_json", reply)
    monkeypatch.setattr(report, "_http_bytes", no_network)
    config = {
        "worker_base_url": "https://w.invalid",
        "status_token": "s",
        "heartbeat_token": "h",
        "feishu_app_id": "a",
        "feishu_app_secret": "b",
        "feishu_reports_chat_id": "reports",
        "feishu_chat_id": "alerts",
        "governance": {},
    }
    monkeypatch.delenv("WATCHDOG_TRIGGER_JSON", raising=False)
    monkeypatch.setenv("WATCHDOG_REPORT_CONFIG_JSON", json.dumps(config))
    monkeypatch.setenv("GITHUB_REPOSITORY", report.GOV_PROD_REPO)
    monkeypatch.setenv("GITHUB_TOKEN", "g")
    return report.main(["--request-type", "report", "--mode", "daily"]), requests
