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
WRITE_KEYS = """CLOUDFLARE_API_TOKEN PROXMOX_API_TOKEN OP_SERVICE_ACCOUNT_TOKEN
    VAULT_ROOT_TOKEN DOKPLOY_API_KEY PRODUCTION_DEPLOY_KEY""".split()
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

    apps = ("canary-app",)

    def found(reports: dict[str, Any]) -> list[dict[str, Any]]:
        return runner.evaluate_host_faults(
            reports,
            runner.DEFAULT_THRESHOLDS,
            now_ts=now,
            expected_hosts=runner.DEFAULT_EXPECTED_HOSTS,
            optional_hosts=runner.DEFAULT_OPTIONAL_HOSTS,
            expected_prod_app_containers=apps,
        )

    def ids(reports: dict[str, Any]) -> set[str]:
        return {fault["id"] for fault in found(reports)}

    base = everyone | {"prod00": everyone["prod00"] | {"running_containers": list(apps)}}
    base["ubuntu100"] = base["ubuntu100"] | {"weekly_backup_age_hours": 24}
    base["dokploy00"] = base["dokploy00"] | {"daily_backup_age_hours": 4}
    assert not found(base), found(base)

    def without(host: str, field: str) -> dict[str, Any]:
        return base | {host: {k: v for k, v in base[host].items() if k != field}}

    for field in ("disk_pct", "oom_count", "unhealthy_containers", "running_containers"):
        assert found(without("prod00", field)), f"prod00 sends no {field}"
    no_backup = {"daily_backup_age_hours": None, "weekly_backup_age_hours": None}
    assert found(base | {"dokploy00": base["dokploy00"] | no_backup}), "no backup age at all"
    for flag in ("cf_rescue_ok", "ts_rescue_ok"):
        assert found(base | {"prod00": base["prod00"] | {flag: "bad"}}), f"{flag} is not a flag"
    rescue = {"cf_rescue_ok": None, "ts_rescue_ok": None}
    assert runner.evaluate_host_faults(
        {"pve_host": healthy_report("pve_host") | rescue},
        runner.DEFAULT_THRESHOLDS,
        now_ts=now,
        expected_hosts=("pve_host",),
    ), "the hypervisor reports no rescue path"

    # The sandbox is optional: its silence is unknown and pages nobody, but it is still said.
    silent_box = {name: report for name, report in base.items() if name != "ubuntu102"}
    old_box = base | {"ubuntu102": base["ubuntu102"] | {"generated_at_unix": now - 901}}
    for reports in (silent_box, old_box):
        assert any(
            fault["id"] == "host:ubuntu102:stale"
            and fault["status"] == "UNKNOWN"
            and fault["page"] is False
            for fault in found(reports)
        ), found(reports)
    assert found(without("ubuntu102", "disk_pct"))
    assert "host:ubuntu102:incomplete" in ids(without("ubuntu102", "oom_count"))

    report_script = private_module("scripts/watchdog_report.py", "watchdog_report_tri_state")
    unknown = {"ok": None, "tri_state": "UNKNOWN", "age_sec": 10}
    status = {"ok": True, "age_sec": 10, "tri_state": "OK"}
    probe = "production:platform-alerting-probes"
    fine = {"ok": True, "tri_state": "OK", "age_sec": 10}
    assert not report_script.assess_watchdog_health(status | {"heartbeats": {probe: fine}})
    for bad in (
        status | {"tri_state": "UNKNOWN", "heartbeats": {probe: fine}},
        status | {"heartbeats": {probe: unknown}},
        status | {"heartbeats": {probe: fine | {"tri_state": "UNKNOWN"}}},
    ):
        assert report_script.assess_watchdog_health(bad), bad

    deleted, faulted = outside_watchdog("""
await beat(); await cron();
await env.WATCHDOG_DB.prepare("DELETE FROM heartbeats").run();
const deleted = (await view()).tri_state;
fresh({ WATCHDOG_TARGETS: "https://health.invalid/" });
await beat(); await cron();
down.add("https://health.invalid/"); await cron();
console.log(JSON.stringify([deleted, (await view()).tri_state]));
""")
    assert deleted == "UNKNOWN"
    assert faulted == "FAULT"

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
    # A write key may arrive under another name: in a value, or from `vars.`.
    for where, parsed in (("watchdog.yml", workflow), ("alert-bridge", bridge)):
        named_keys = [key for key in WRITE_KEYS if key in json.dumps(parsed)]
        assert not named_keys, f"{where} names {named_keys}"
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
