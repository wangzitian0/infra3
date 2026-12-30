"""The code has the values the design chose.

The design (`formal/model/design.yaml` and `values.yaml`) is the source and the code follows it:
these tests read the code and compare. The proof board counts a value as checked when a test
here reads it with `design_value("name")`.
"""

from __future__ import annotations

import importlib.util
import itertools
import json
import shutil
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

import hcl2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
BASH = shutil.which("bash") or "bash"
GUARD = ROOT / "scripts" / "runtime_guards.sh"


def design_value(name: str) -> int | bool:
    found = []
    for file in ("formal/model/design.yaml", "formal/model/values.yaml"):
        units = yaml.safe_load((ROOT / file).read_text(encoding="utf-8"))["units"]
        found += [unit[name] for unit in units.values() if name in unit]
    [value] = found
    return value


def test_the_backup_script_runs_on_the_designed_schedule() -> None:
    shown = subprocess.run(
        ["bash", "scripts/backup_and_verify.sh", "show-policy"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    policy = dict(line.split("=") for line in shown.split())
    assert int(policy["PROD_BACKUP_INTERVAL_HOURS"]) == design_value(
        "code_prod_backup_period_hours"
    )
    assert int(policy["PROD_BACKUP_MAX_RUN_HOURS"]) == design_value(
        "code_prod_backup_max_run_hours"
    )
    assert int(policy["NONPROD_BACKUP_INTERVAL_HOURS"]) == design_value(
        "code_nonprod_backup_period_hours"
    )
    assert int(policy["NONPROD_BACKUP_MAX_RUN_HOURS"]) == design_value(
        "code_nonprod_backup_max_run_hours"
    )


def test_the_alert_thresholds_are_the_designed_ones() -> None:
    alerts = yaml.safe_load((ROOT / "services/homer/alerts.yaml").read_text(encoding="utf-8"))
    assert alerts["DAILY_BACKUP_STALE_ALERT_HOURS"] == design_value(
        "alert_daily_backup_stale_hours"
    )
    assert alerts["WEEKLY_BACKUP_STALE_ALERT_HOURS"] == design_value(
        "alert_weekly_backup_stale_hours"
    )
    assert alerts["WORM_RETENTION_DAYS"] == design_value("worm_retention_days")


def test_the_storage_lines_are_the_designed_ones(tmp_path: Path) -> None:
    shown = subprocess.run(
        [BASH, str(GUARD), "--show-policy", "--host-name", "stub"],
        env={"PATH": str(tmp_path)},
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    policy = dict(line.split("=") for line in shown.split())
    assert int(policy["STORAGE_HALT_PCT"]) == design_value("storage_halt_pct")
    assert int(policy["MAX_DAILY_INGEST_GROWTH_PCT"]) == design_value("max_daily_ingest_growth_pct")
    alerts = yaml.safe_load((ROOT / "services/homer/alerts.yaml").read_text(encoding="utf-8"))
    assert alerts["STORAGE_WARN_PCT"] == design_value("alert_warn_pct")
    assert alerts["OPERATOR_REACTION_DAYS"] == design_value("operator_reaction_days")


def systemd_seconds(span: str) -> int:
    """A systemd time span of one unit, in seconds."""
    for unit, factor in (("min", 60), ("s", 1), ("h", 3600)):
        if span.endswith(unit) and span[: -len(unit)].isdigit():
            return int(span[: -len(unit)]) * factor
    raise AssertionError(f"unread systemd time span {span!r}")


def test_every_pool_vm_runs_the_health_reporter_every_minute() -> None:
    def tasks_of(node: Any, conditional: bool = False) -> Any:
        """Every task of a playbook or task file, blocks included; `guarded` when under a `when`."""
        for task in node or []:
            guarded = conditional or "when" in task
            yield task | {"guarded": guarded}
            for inner in ("tasks", "pre_tasks", "post_tasks", "block", "rescue", "always"):
                yield from tasks_of(task.get(inner), guarded)

    shared = ROOT / "hosts/common/runtime_guards.yml"
    units = {
        Path(task["ansible.builtin.copy"]["dest"]).name: task["ansible.builtin.copy"]["content"]
        for task in tasks_of(yaml.safe_load(shared.read_text(encoding="utf-8")))
        if "ansible.builtin.copy" in task and "content" in task["ansible.builtin.copy"]
    }
    timer = dict(
        line.split("=", 1) for line in units["infra3-runtime-guards.timer"].split() if "=" in line
    )
    assert systemd_seconds(timer["OnUnitActiveSec"]) == design_value("host_report_period_sec")
    # systemd.timer(5): a timer that sets no AccuracySec may start a run up to one minute late.
    slack = systemd_seconds(timer.get("AccuracySec", "1min"))
    assert slack == design_value("host_report_timer_slack_sec")
    service = dict(
        line.split("=", 1)
        for line in units["infra3-runtime-guards.service"].splitlines()
        if "=" in line and not line.startswith("#")
    )
    # Only a oneshot's start timeout bounds its whole run; After= would queue it behind Docker.
    assert service["Type"] == "oneshot" and "After" not in service
    run_max = sum(systemd_seconds(service[key]) for key in ("TimeoutStartSec", "TimeoutStopSec"))
    assert run_max == design_value("host_report_run_max_sec")
    [enabled] = [
        task["ansible.builtin.systemd"]
        for task in tasks_of(yaml.safe_load(shared.read_text(encoding="utf-8")))
        if task.get("ansible.builtin.systemd", {}).get("name") == "infra3-runtime-guards.timer"
    ]
    assert enabled["enabled"] is True and enabled["state"] == "started"
    started = units["infra3-runtime-guards.service"]
    assert "--snapshot-out" in started and "--otlp-url" in started
    # The cleanup can take minutes, so it runs apart from the report, with a far longer limit.
    assert "--check-storage" not in started
    cleanup = units["infra3-storage-guard.service"]
    assert "--check-storage" in cleanup
    [limit] = [line for line in cleanup.splitlines() if line.startswith("TimeoutStartSec=")]
    assert systemd_seconds(limit.split("=")[1]) >= 600
    [cleanup_timer] = [
        task["ansible.builtin.systemd"]
        for task in tasks_of(yaml.safe_load(shared.read_text(encoding="utf-8")))
        if task.get("ansible.builtin.systemd", {}).get("name") == "infra3-storage-guard.timer"
    ]
    assert cleanup_timer["enabled"] is True and cleanup_timer["state"] == "started"

    machines = yaml.safe_load((ROOT / "facts.yaml").read_text(encoding="utf-8"))["machines"]
    pool = [name for name, m in machines.items() if not m.get("external")]
    assert pool
    without = []
    for name in pool:
        book = ROOT / "hosts" / name / "playbook.yml"
        imports = {
            (book.parent / task["ansible.builtin.import_tasks"]).resolve()
            for task in tasks_of(yaml.safe_load(book.read_text(encoding="utf-8")))
            if "ansible.builtin.import_tasks" in task and not task["guarded"]
        }
        if shared.resolve() not in imports:
            without.append(name)
    assert len(without) == design_value("pool_vms_without_health_reporter"), without


def test_the_health_report_leaves_when_a_read_hangs(tmp_path: Path) -> None:
    hang = "exec sleep 120"
    reads = ("df", "docker", "journalctl", "mountpoint", "podman", "systemctl")
    units = ("unhealthy_containers", "failed_backup_units")
    lists = ("unhealthy_containers", "running_containers")
    # One command hangs in each case: (fakes, the fields the report then has not measured).
    cases = {
        "every read": (dict.fromkeys(reads, hang), ("disk_pct", "oom_count", *lists, units[1])),
        "states": ({"docker": f'case "$*" in info|*.ID*) exit 0;; esac\n{hang}'}, lists),
        "names": ({"docker": f'case "$1 $2" in "ps --format") {hang};; esac'}, lists),
        "kernel log": ({"journalctl": hang}, ("oom_count",)),
        "unit list": ({"systemctl": hang}, units),
    }
    quiet = dict.fromkeys(("docker", "journalctl", "mountpoint", "systemctl"), "exit 0")
    runs = {}
    started = time.monotonic()
    for case, (commands, _) in cases.items():
        home = tmp_path / case.replace(" ", "-")
        fakes = home / "bin"
        fakes.mkdir(parents=True)
        sent = home / "sent.json"
        curl = f'for a in "$@"; do case "$a" in @*) cp "${{a#@}}" "{sent}";; esac; done'
        for name, body in (quiet | commands | {"curl": curl}).items():
            (fakes / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
            (fakes / name).chmod(0o755)
        command = [BASH, str(GUARD), "--path", "/", "--check-systemd", "--require-mountpoint"]
        command += ["--snapshot-out", str(home / "snapshot.json"), "--otlp-url", "http://stub"]
        command += ["--backup-status-file", str(home / "none.json"), "--host-name", "stub"]
        env = {"PATH": f"{fakes}:/usr/bin:/bin"}
        process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL)
        runs[case] = (process, sent)
    codes = {case: process.wait(timeout=60) for case, (process, _) in runs.items()}
    took = time.monotonic() - started
    assert not any(codes.values()), codes
    for case, (_, sent) in runs.items():
        record = json.loads(sent.read_text(encoding="utf-8"))["resourceLogs"][0]["scopeLogs"][0]
        report = json.loads(record["logRecords"][0]["body"]["stringValue"])
        # Inside the unit's 20 s start limit, and nothing unread shows as empty or healthy.
        left = took < 20 and all(report[field] is None for field in cases[case][1])
        assert left is design_value("report_leaves_when_a_read_hangs"), (case, took, report)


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
    source = ROOT / "services/otlp/alert_runner.py"
    spec = importlib.util.spec_from_file_location("alert_runner_under_design", source)
    assert spec and spec.loader
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)

    def no_network(*args: object, **kwargs: object) -> None:
        raise AssertionError("the design tests reach no network")

    monkeypatch.setattr(runner, "_http_req", no_network)
    monkeypatch.setattr(runner, "build_probe_specs", lambda cfg: [])
    monkeypatch.setattr(runner, "DEFAULT_ENV_FILE", tmp_path / "no.env")
    monkeypatch.setattr(runner, "DEFAULT_ALERTS_FILE", ROOT / "services/homer/alerts.yaml")
    return runner


def hosts_told(
    runner: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, checks: int
) -> Callable[[dict[str, Any]], set[str]]:
    """Given each host's latest report, the hosts told of once `checks` checks have run."""
    states = itertools.count()

    def told(reports: dict[str, Any]) -> set[str]:
        sent: list[str] = []
        monkeypatch.setattr(runner, "fetch_host_snapshots", lambda *a, **k: reports)
        monkeypatch.setattr(
            runner,
            "deliver_card",
            lambda cfg, card, env_name: sent.append(card["header"]["title"]["content"]),
        )
        state = tmp_path / f"state-{checks}-{next(states)}.json"
        for _ in range(checks):
            runner.run_cycle(state_file=state, ledger_file=state.with_suffix(".ledger"))
        return {title.rsplit("host/", 1)[1] for title in sent if "host/" in title}

    return told


def test_a_vm_without_proof_of_health_is_alerted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    runner = alert_evaluator(monkeypatch, tmp_path)
    checks = design_value("alert_checks_before_send")
    told = hosts_told(runner, monkeypatch, tmp_path, checks)
    too_early = hosts_told(runner, monkeypatch, tmp_path, checks - 1)
    machines = yaml.safe_load((ROOT / "facts.yaml").read_text(encoding="utf-8"))["machines"]
    pool = {name: m for name, m in machines.items() if not m.get("external")}
    sandbox = {name for name, m in pool.items() if m["tier"] == "bot_sandbox"}
    servers = set(pool) - sandbox
    assert sandbox and servers
    now = int(time.time())

    def healthy(host: str) -> dict[str, Any]:
        return {
            "generated_at_unix": now,
            "host": host,
            "disk_pct": 20,
            "oom_count": 0,
            "daily_backup_age_hours": 1,
            "weekly_backup_age_hours": None,
            "unhealthy_containers": [],
            "failed_backup_units": [],
            "running_containers": [],
        }

    everyone = {name: healthy(name) for name in pool}
    assert told(everyone) == set()

    def silent(host: str) -> list[dict[str, Any]]:
        """The two ways to be silent: no report at all, and one older than the stale line."""
        stale_at = now - design_value("host_report_stale_after_sec") - 60
        missing = {name: report for name, report in everyone.items() if name != host}
        return [missing, everyone | {host: healthy(host) | {"generated_at_unix": stale_at}}]

    def silent_is_told(hosts: set[str]) -> set[bool]:
        """Whether a silent host is told of: one answer when every host and case agree."""
        return {host in told(reports) for host in hosts for reports in silent(host)}

    def incomplete_is_told(host: str) -> bool:
        readings = ["disk_pct", "unhealthy_containers"]
        if pool[host].get("docker") or pool[host].get("podman"):
            readings.append("oom_count")
        return all(
            host in told(everyone | {host: {k: v for k, v in healthy(host).items() if k != gone}})
            for gone in readings
        )

    assert runner.HOST_STALE_SEC == design_value("host_report_stale_after_sec")
    assert silent_is_told(servers) == {design_value("silent_server_is_alerted")}
    assert silent_is_told(sandbox) == {design_value("silent_sandbox_is_alerted")}
    assert all(map(incomplete_is_told, pool)) is design_value("incomplete_report_is_alerted")
    one = sorted(servers)[0]
    assert all(one not in too_early(reports) for reports in silent(one))
    a_minute_fresh = everyone | {one: healthy(one) | {"generated_at_unix": now - 240}}
    assert one not in told(a_minute_fresh)

    warn = design_value("alert_warn_pct")
    assert "prod00" in told(everyone | {"prod00": healthy("prod00") | {"disk_pct": warn}})
    assert "prod00" not in told(everyone | {"prod00": healthy("prod00") | {"disk_pct": warn - 1}})


def test_the_evaluator_checks_on_the_designed_cadence(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    runner = alert_evaluator(monkeypatch, tmp_path)
    assert runner.LOOP_INTERVAL_SEC == design_value("alert_check_period_sec")
    assert runner.FAILURE_THRESHOLD == design_value("alert_checks_before_send")
    compose = yaml.safe_load((ROOT / "services/otlp/compose.yaml").read_text(encoding="utf-8"))
    [service] = [
        s
        for s in compose["services"].values()
        if "/app/alert_runner.py" in (s.get("command") or [])
    ]
    environment = service.get("environment") or {}
    names = {str(entry).split("=", 1)[0] for entry in environment}  # a mapping or a list
    overridden = {"INFRA_PROBE_INTERVAL_SECONDS", "INFRA_PROBE_FAILURE_THRESHOLD"} & names
    assert not overridden, overridden


def watchdog_messages(heartbeats: list[dict[str, Any]], silent_sec: int) -> list[str]:
    """What the outside watchdog sends once the monitoring host has been silent this long."""
    node = shutil.which("node")
    assert node, "node runtime required to run the watchdog worker"
    worker = (ROOT / "services/watchdog/worker.js").as_uri()
    shim = (ROOT / "tests/helpers/d1_shim.mjs").as_uri()
    harness = f"""
import worker from {json.dumps(worker)};
import {{ createD1Shim }} from {json.dumps(shim)};

let clock = 1900000000000;
Date.now = () => clock;
const env = {{
  WATCHDOG_DB: createD1Shim().d1,
  HEARTBEAT_TOKEN: "hb",
  WATCHDOG_HEARTBEATS_JSON: {json.dumps(json.dumps(heartbeats))},
  ALERT_WEBHOOK_URL: "https://alerts.invalid/hook",
}};
const sent = [];
globalThis.fetch = async (url, init) => {{
  if (String(url) === env.ALERT_WEBHOOK_URL) sent.push(JSON.parse(init.body).content.text);
  return {{ ok: true, status: 200, json: async () => ({{ code: 0 }}) }};
}};
await worker.fetch(new Request("https://w.invalid/heartbeat", {{
  method: "POST",
  headers: {{ Authorization: "Bearer hb", "Content-Type": "application/json" }},
  body: JSON.stringify({{
    schema: 2,
    environment: "production",
    name: "platform-alerting-probes",
    ok: true,
    service_ok: true,
    failing_public_routes: [],
    last_delivery_ok_at: 1900000000,
  }}),
}}), env);
clock += {silent_sec} * 1000;
const waits = [];
await worker.scheduled({{}}, env, {{ waitUntil: (p) => waits.push(p) }});
await Promise.all(waits);
console.log(JSON.stringify(sent));
"""
    done = subprocess.run(
        [node, "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_outside_watchdog_alerts_when_the_monitoring_host_goes_silent() -> None:
    heartbeats = json.loads((ROOT / "services/watchdog/sources.json").read_text(encoding="utf-8"))
    [monitor] = [h for h in heartbeats if h["name"] == "platform-alerting-probes"]
    limit = design_value("monitor_heartbeat_stale_after_sec")
    assert monitor["maxAgeSeconds"] == limit
    assert watchdog_messages(heartbeats, limit - 1) == []
    late = watchdog_messages(heartbeats, limit + 1)
    told = any("platform-alerting-probes (heartbeat_stale" in text for text in late)
    assert told is design_value("silent_monitor_is_alerted")

    # python-hcl2 keeps the quotes of block labels and of strings.
    with (ROOT / "stacks/10-base/watchdog.tf").open(encoding="utf-8") as file:
        resources = hcl2.load(file)["resource"]
    kind = '"cloudflare_workers_cron_trigger"'
    [trigger] = [resource[kind] for resource in resources if kind in resource]
    [schedule] = trigger['"watchdog"']["schedules"]
    minute, *rest = schedule["cron"].strip('"').split()
    assert minute.startswith("*/") and rest == ["*", "*", "*", "*"], schedule
    assert int(minute[2:]) * 60 == design_value("watchdog_check_period_sec")
