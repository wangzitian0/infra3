"""Guards on monitoring: missing data is not green, outage records, keys and public text.

The alert evaluator, the watchdog Worker and the report script run for real on fake networks.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.design_fakes import (
    alert_evaluator,
    healthy_report,
    home_machines,
    outside_watchdog,
    private_module,
)

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_SECRETS = {"GITHUB_TOKEN", "WATCHDOG_REPORT_CONFIG_JSON"}
# Every key the evaluator is handed. A new one is a decision: check that it cannot write to
# production before adding it here.
EVALUATOR_KEYS = set(
    """OTLP_CLICKHOUSE_READER_PASSWORD FEISHU_API_BASE FEISHU_APP_ID FEISHU_APP_SECRET
    FEISHU_PUSH_CHAT_ID FEISHU_STAGING_CHAT_ID FEISHU_REPORTS_CHAT_ID ALERT_DELIVERY_MODE
    FEISHU_WEBHOOK_URL HEARTBEAT_URL HEARTBEAT_TOKEN SIGNOZ_WEBHOOK_TOKEN PUBLIC_ROUTE_PROBES
    EXPECTED_GUARD_HOSTS OPTIONAL_GUARD_HOSTS GATEWAY_DNS_HOST CF_WATCHDOG_RO_TOKEN CF_ACCOUNT_ID
    COLD_R2_BUCKET COLD_R2_S3_ENDPOINT COLD_R2_ACCESS_KEY COLD_R2_SECRET_KEY
    COLD_R2_DAILY_PREFIXES COLD_R2_CHECK_1PASSWORD GH_ADMIN_RO_TOKEN MIN_ACCESS_APPS""".split()
)
EVALUATOR_ENVIRONMENT = {
    "PORT",
    "INTERNAL_DOMAIN",
    "EXPECTED_PROD_APP_CONTAINERS",
    "ALERTING_ENV_FILE",
    "ALERTS_CONFIG_FILE",
    "ALERT_STATE_DIR",
}


def test_a_missing_or_stale_report_is_never_healthy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    runner = alert_evaluator(monkeypatch, tmp_path)
    hosts = tuple(home_machines())
    now = int(time.time())
    everyone = {host: healthy_report(host) for host in hosts}

    def faults(reports: dict[str, Any]) -> set[str]:
        found = runner.evaluate_host_faults(
            reports, runner.DEFAULT_THRESHOLDS, now_ts=now, expected_hosts=hosts
        )
        return {fault["target"] for fault in found}

    assert faults(everyone) == set()
    for host in hosts:
        report = everyone[host]
        missing = {name: other for name, other in everyone.items() if name != host}
        assert f"host/{host}" in faults(missing), f"{host} sends nothing"
        stale = report | {"generated_at_unix": now - runner.HOST_STALE_SEC - 1}
        assert f"host/{host}" in faults(everyone | {host: stale}), f"{host} is stale"
        for field in ("generated_at_unix", "disk_pct", "unhealthy_containers"):
            unread = everyone | {host: report | {field: None}}
            assert f"host/{host}" in faults(unread), f"{host} has no {field}"

    empty, fresh_beat, silent = outside_watchdog("""
const seen = [];
await cron(); seen.push((await (async () => {
  env.WATCHDOG_STATUS_TOKEN = "st"; return view(); })()).tri_state);
await beat(); await cron(); seen.push((await view()).tri_state);
clock += 86400000; await cron(); seen.push((await view()).tri_state);
console.log(JSON.stringify(seen));
""")
    assert fresh_beat == "OK"
    assert empty == "UNKNOWN"
    assert silent != "OK"


def test_an_outage_starts_when_it_is_seen_and_never_earlier() -> None:
    healthy, outages, seen_at = outside_watchdog("""
const read = async () =>
  (await (await call("/outages", { headers: { Authorization: "Bearer st" } })).json()).outages;
await beat(); await cron(); const healthy = await read();
clock += 3600000; await cron();
console.log(JSON.stringify([healthy, await read(), clock]));
""")
    assert healthy == []
    assert [(outage["start"], outage["end"]) for outage in outages] == [(seen_at, None)]


def test_an_hour_counts_as_healthy_only_for_the_heartbeats_it_received() -> None:
    dark, failing, one, flood, hours = outside_watchdog("""
const rows = async () => (await env.WATCHDOG_DB.prepare(
  "SELECT expected, received, healthy FROM sla_hourly ORDER BY hour_bucket").all()).results;
await cron(); const dark = (await rows()).at(-1);
await beat({ schema: 2, environment: "production", name: monitor.name, ok: false,
  service_ok: false, failing_public_routes: [] });
const failing = (await rows()).at(-1);
await beat(); const one = (await rows()).at(-1);
for (let i = 0; i < 70; i++) await beat();
const flood = (await rows()).at(-1);
const hours = [];
const start = clock - (clock % 3600000);
for (const at of [start + 3599000, start + 3600000]) {
  clock = at; await cron(); hours.push((await rows()).length);
}
console.log(JSON.stringify([dark, failing, one, flood, hours]));
""")
    assert dark["expected"] >= 1 and (dark["received"], dark["healthy"]) == (0, 0)
    assert failing["healthy"] == 0
    assert one["healthy"] == 1
    assert 1 <= flood["healthy"] <= flood["received"] <= flood["expected"]
    assert hours == [1, 2]


def test_the_monitors_are_given_no_key_that_writes_to_production() -> None:
    """The scheduled report and the alert evaluator. The drift workflow is not covered here."""
    text = (ROOT / ".github/workflows/watchdog.yml").read_text(encoding="utf-8")
    workflow = yaml.safe_load(text)
    assert workflow["permissions"] == {"contents": "read", "issues": "write"}
    for job in workflow["jobs"].values():
        assert "permissions" not in job and "secrets" not in job
        assert job["environment"] == "watchdog"
    named = set(re.findall(r"\bsecrets\b\s*(?:\.\s*|\[\s*')([A-Za-z0-9_]+)", text))
    assert named == WORKFLOW_SECRETS
    assert len(re.findall(r"\bsecrets\b", text)) == len(named), "secrets read some other way"

    compose = yaml.safe_load((ROOT / "services/otlp/compose.yaml").read_text(encoding="utf-8"))
    bridge = compose["services"]["alert-bridge"]
    assert bridge["command"][-1] == "/app/alert_runner.py"
    assert bridge["volumes"] == [
        "/srv/infra3-data/otlp/alert-state:/var/lib/infra3-alert",
        "evaluator_secrets:/evaluator-secrets:ro",
    ]
    assert set(bridge["environment"]) == EVALUATOR_ENVIRONMENT
    assert "env_file" not in bridge
    agent = " ".join(compose["services"]["vault-agent"]["entrypoint"])
    stanza = 'source = "/tmp/evaluator.ctmpl" destination = "/evaluator-secrets/alert.env"'
    # The file is named twice: the start-up cleanup and this one template.
    assert stanza in agent and agent.count("/evaluator-secrets/alert.env") == 2
    template = agent.split("> /tmp/secrets.ctmpl")[1].split("> /tmp/evaluator.ctmpl")[0]
    [listed] = re.findall(r"for k in ([A-Z0-9_ ]+); do", template)
    assert set(listed.split()) <= EVALUATOR_KEYS, set(listed.split()) - EVALUATOR_KEYS
    assert "range" not in template, "the evaluator is handed a whole secret path"


def test_the_public_issue_holds_only_fixed_codes(monkeypatch: pytest.MonkeyPatch) -> None:
    report = private_module("scripts/watchdog_report.py", "watchdog_report_public")
    posted: list[dict[str, Any]] = []

    def reply(url: str, *, method: str = "GET", body: Any = None, **_: object) -> tuple[int, Any]:
        if method == "GET":
            return 200, []
        posted.append(body)
        return 201, {}

    monkeypatch.setattr(report, "_http_json", reply)
    raw = "http://bao.in.example.invalid:8200 10.0.0.9 tok_secret"
    problems = [f"{prefix}({raw})" for prefix, _ in report.PUBLIC_PROBLEM_CODES]
    report.sync_fallback_issue([*problems, f"unlisted {raw}"], repo="o/r", token="t")

    [issue] = posted
    assert issue["title"] == report.ISSUE_TITLE
    codes = re.findall(r"^- `(.*)`$", issue["body"], flags=re.MULTILINE)
    assert codes and all(re.fullmatch(r"[a-z_]+", code) for code in codes), codes
    public = json.dumps(issue)
    assert not [part for part in ("example.invalid", "10.0.0.9", "tok_secret") if part in public]
