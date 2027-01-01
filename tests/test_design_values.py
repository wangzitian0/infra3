"""The code has the values the design chose.

The design (`formal/model/design.yaml` and `formal/model/values/`) is the source and the code
follows it: these tests read the code and compare. The proof board counts a value as checked when
a test reads it with `design_value("name")`. The tests of a requirement's new values go in
`tests/test_design_values_r<number>.py`, so that two changes write two files.
"""

from __future__ import annotations

import io
import itertools
import json
import re
import shutil
import subprocess
import time
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any
from xml.etree import ElementTree

import hcl2
import pytest
import yaml

from formal.model import grounding
from tests.design_fakes import (
    ROOT,
    alert_evaluator,
    cards_sent,
    daily_report,
    faked_probes,
    healthy_report,
    home_machines,
    outside_watchdog,
    private_module,
    probe_specs,
)

BASH = shutil.which("bash") or "bash"
GUARD = ROOT / "scripts" / "runtime_guards.sh"


def design_value(name: str) -> int | bool:
    """What the code has to have: the value of the design, or today's where the design is ahead."""
    if today := [now for word, now, _ in grounding.not_built(ROOT) if word == name]:
        return today[0]
    found = []
    for file in (ROOT / "formal/model/design.yaml", *(ROOT / "formal/model/values").glob("*.yaml")):
        units = yaml.safe_load(file.read_text(encoding="utf-8"))["units"]
        found += [unit[name] for unit in units.values() if name in unit]
    [value] = found
    return value


def test_the_backup_script_runs_on_the_designed_schedule() -> None:
    shown = subprocess.run(
        ["bash", "scripts/storage_backup.sh", "show-policy"],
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


def hosts_told(
    runner: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, checks: int
) -> Callable[[dict[str, Any]], set[str]]:
    """Given each host's latest report, the hosts told of once `checks` checks have run."""
    states = itertools.count()

    def told(reports: dict[str, Any]) -> set[str]:
        sent = cards_sent(runner, monkeypatch)
        monkeypatch.setattr(runner, "fetch_host_snapshots", lambda *a, **k: reports)
        state = tmp_path / f"state-{checks}-{next(states)}.json"
        for _ in range(checks):
            runner.run_cycle(state_file=state, ledger_file=state.with_suffix(".ledger"))
        return {title.rsplit("host/", 1)[1] for _, title in sent if "host/" in title}

    return told


def test_a_vm_without_proof_of_health_is_alerted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    runner = alert_evaluator(monkeypatch, tmp_path)
    checks = design_value("alert_checks_before_send")
    told = hosts_told(runner, monkeypatch, tmp_path, checks)
    too_early = hosts_told(runner, monkeypatch, tmp_path, checks - 1)
    pool = home_machines()
    sandbox = {name for name, m in pool.items() if m["tier"] == "bot_sandbox"}
    servers = set(pool) - sandbox
    assert sandbox and servers
    now = int(time.time())

    everyone = {name: healthy_report(name) for name in pool}
    assert told(everyone) == set()

    def silent(host: str) -> list[dict[str, Any]]:
        """The two ways to be silent: no report at all, and one older than the stale line."""
        stale_at = now - design_value("host_report_stale_after_sec") - 60
        missing = {name: report for name, report in everyone.items() if name != host}
        return [missing, everyone | {host: healthy_report(host) | {"generated_at_unix": stale_at}}]

    def silent_is_told(hosts: set[str]) -> set[bool]:
        """Whether a silent host is told of: one answer when every host and case agree."""
        return {host in told(reports) for host in hosts for reports in silent(host)}

    def incomplete_is_told(host: str) -> bool:
        readings = ["disk_pct", "unhealthy_containers"]
        if pool[host].get("docker") or pool[host].get("podman"):
            readings.append("oom_count")
        return all(
            host
            in told(everyone | {host: {k: v for k, v in healthy_report(host).items() if k != gone}})
            for gone in readings
        )

    assert runner.HOST_STALE_SEC == design_value("host_report_stale_after_sec")
    assert silent_is_told(servers) == {design_value("silent_server_is_alerted")}
    assert silent_is_told(sandbox) == {design_value("silent_sandbox_is_alerted")}
    assert all(map(incomplete_is_told, pool)) is design_value("incomplete_report_is_alerted")
    one = sorted(servers)[0]
    assert all(one not in too_early(reports) for reports in silent(one))
    a_minute_fresh = everyone | {one: healthy_report(one) | {"generated_at_unix": now - 240}}
    assert one not in told(a_minute_fresh)

    warn = design_value("alert_warn_pct")
    at_the_line, under = (healthy_report("prod00") | {"disk_pct": pct} for pct in (warn, warn - 1))
    assert "prod00" in told(everyone | {"prod00": at_the_line})
    assert "prod00" not in told(everyone | {"prod00": under})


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


def test_a_storage_machine_that_stops_reporting_is_alerted_at_the_cold_copy_limit() -> None:
    heartbeats = json.loads((ROOT / "services/watchdog/sources.json").read_text(encoding="utf-8"))
    [store] = [h for h in heartbeats if h["name"] == "storage-backup"]
    limit = design_value("alert_missing_cold_copy_hours") * 3600
    assert (store["maxAgeSeconds"], store["severity"]) == (limit, "P1")
    early, late = outside_watchdog(f"""
const told = [];
for (const silent of [{limit - 1}, {limit + 1}]) {{
  fresh({{ WATCHDOG_HEARTBEATS_JSON: {json.dumps(json.dumps(heartbeats))},
    STORAGE_BACKUP_HEARTBEAT_TOKEN: "own" }});
  await call("/heartbeat", {{ method: "POST",
    headers: {{ Authorization: "Bearer own", "Content-Type": "application/json" }},
    body: JSON.stringify({{ schema: 2, environment: "production", name: "storage-backup",
      ok: true, service_ok: true, failing_public_routes: [] }}) }});
  clock += silent * 1000; await cron(); told.push(pushed);
}}
console.log(JSON.stringify(told));
""")
    assert not any("storage-backup` (P1): heartbeat_stale" in text for text in early)
    assert any("storage-backup` (P1): heartbeat_stale" in text for text in late)


def test_the_outside_watchdog_alerts_when_the_monitoring_host_goes_silent() -> None:
    heartbeats = json.loads((ROOT / "services/watchdog/sources.json").read_text(encoding="utf-8"))
    [monitor] = [h for h in heartbeats if h["name"] == "platform-alerting-probes"]
    limit = design_value("monitor_heartbeat_stale_after_sec")
    assert monitor["maxAgeSeconds"] == limit
    early, late, failed, after = outside_watchdog(f"""
const told = [];
for (const silent of [{limit - 1}, {limit + 1}]) {{
  fresh({{ WATCHDOG_HEARTBEATS_JSON: {json.dumps(json.dumps(heartbeats))} }});
  await beat(); clock += silent * 1000; await cron(); told.push(pushed);
}}
// The same monitor reports a failure, and only then goes silent.
const failing = {{ schema: 2, environment: "production", name: monitor.name, ok: false,
  service_ok: false, failing_public_routes: [] }};
fresh(); await beat(failing); await cron(); clock += 60000; await beat(failing); await cron();
told.push(pushed); pushed = [];
clock += {limit + 1} * 1000; await cron(); told.push(pushed);
console.log(JSON.stringify(told));
""")
    assert early == []
    told = any("heartbeat_stale" in text for text in late)
    assert told is design_value("silent_monitor_is_alerted")
    assert any("pipeline_unhealthy" in text for text in failed)
    dead = any("heartbeat_stale" in text for text in after)
    assert dead is design_value("monitor_that_dies_after_a_failure_is_alerted")

    # python-hcl2 keeps the quotes of block labels and of strings.
    with (ROOT / "stacks/10-base/watchdog.tf").open(encoding="utf-8") as file:
        resources = hcl2.load(file)["resource"]
    kind = '"cloudflare_workers_cron_trigger"'
    [trigger] = [resource[kind] for resource in resources if kind in resource]
    [schedule] = trigger['"watchdog"']["schedules"]
    minute, *rest = schedule["cron"].strip('"').split()
    assert minute.startswith("*/") and rest == ["*", "*", "*", "*"], schedule
    assert int(minute[2:]) * 60 == design_value("watchdog_check_period_sec")


def test_a_stopped_shared_service_or_pinned_app_is_alerted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("EXPECTED_PROD_APP_CONTAINERS", raising=False)
    runner = alert_evaluator(monkeypatch, tmp_path)
    sent = cards_sent(runner, monkeypatch)
    specs, down = faked_probes(runner, monkeypatch)
    reports = {name: healthy_report(name) for name in home_machines()}
    monkeypatch.setattr(runner, "fetch_host_snapshots", lambda *a, **k: reports)

    def checks(count: int) -> str:
        sent.clear()
        for _ in range(count):
            runner.run_cycle(state_file=tmp_path / "state", ledger_file=tmp_path / "ledger")
        return " ".join(title for _, title in sent)

    # The physical host and ops00 send nothing. A silent VM is missed here, so they would be.
    silent_vm = reports.pop("data00")
    reports.pop("ops00", None)
    first_checks = checks(3)
    assert "host/data00" in first_checks
    assert ("pve" in first_checks) is design_value("silent_physical_host_is_alerted")
    assert ("ops00" in first_checks) is design_value("silent_ops00_is_alerted")
    reports["data00"] = silent_vm
    checks(2)

    def stops(probes_down: set[str]) -> bool:
        down.update(probes_down)
        told = bool(checks(3))
        down.clear()
        checks(2)
        return told

    assert not stops(set())
    shared = json.loads((ROOT / "names.json").read_text(encoding="utf-8"))["shared"]
    probes = {"bao": ["openbao"], "otlp": ["clickhouse-otlp", "signoz"], "analytics": ["openpanel"]}
    assert set(shared) == set(probes)
    for name in [*itertools.chain(*probes.values()), "rustfs", "portal", "gateway-dns"]:
        assert stops({name}) and stops({name}), f"{name}: every stop of a probed end is alerted"
    # A part of a service stops: what aims at it fails. The sidecar and the evaluator are no parts.
    parts = []
    for service in ("analytics", "otlp"):
        text = (ROOT / f"services/{service}/compose.yaml").read_text(encoding="utf-8")
        for name, part in yaml.safe_load(text)["services"].items():
            if part.get("restart") == "unless-stopped" and name != "alert-bridge":
                hosts = (f"//{name}:", f"//{part['container_name']}:")
                aimed = [s for s in specs if any(host in json.dumps(s) for host in hosts)]
                parts.append(stops({s["name"] for s in aimed}))
    assert parts
    assert all(parts) is design_value("stopped_shared_service_is_alerted")

    # The deploy console stops. No probe aims at it, and its VM's report only lists what runs.
    reports["dokploy00"]["running_containers"] = ["dokploy"]
    checks(2)
    reports["dokploy00"]["running_containers"] = []
    aimed = {s["name"] for s in specs if "//dokploy" in json.dumps(s) and ":3000" in json.dumps(s)}
    assert stops(aimed) is design_value("stopped_deploy_console_is_alerted")

    monkeypatch.setenv("EXPECTED_PROD_APP_CONTAINERS", "an-app")

    def app_checks(running: list[str], count: int) -> bool:
        reports["prod00"]["running_containers"] = running
        return "app/an-app" in checks(count)

    assert app_checks([], 3)
    app_checks(["an-app"], 5)
    again = app_checks([], 3)
    assert again is design_value("every_app_outage_is_alerted")


def test_the_outside_watchdog_pushes_the_home_and_production_routes_only() -> None:
    told = outside_watchdog("""
const route = (name, environment, severity) =>
  ({ name, environment, severity, url: `https://${name}.invalid/`, statuses: [200], gated: false });
const told = {};
for (const name of ["home", "prod", "staging"]) {
  fresh({ WATCHDOG_TARGETS: "https://home.invalid/", WATCHDOG_TARGETS_JSON: JSON.stringify(
    [route("prod", "production", "P0"), route("staging", "staging", "P2")]) });
  const stops = [];
  for (let stop = 0; stop < 2; stop++) {
    await beat(); await cron(); pushed.length = 0;
    down.add(`https://${name}.invalid/`);
    clock += 300000; await beat(); await cron();
    stops.push(pushed.some((text) => text.includes(`${name}.invalid`)));
    down.clear();
    clock += 300000; await beat(); await cron();
  }
  told[name] = stops;
}
console.log(JSON.stringify(told));
""")
    assert all(told["home"]) is design_value("stopped_home_is_alerted")
    assert all(told["prod"]) is design_value("stopped_production_route_is_alerted")
    assert (not any(told["staging"])) is design_value("watchdog_pushes_only_production_faults")


def test_no_home_monitor_watches_a_machine_outside_the_home() -> None:
    facts = yaml.safe_load((ROOT / "facts.yaml").read_text(encoding="utf-8"))
    external = {name for name, m in facts["machines"].items() if m.get("external")}
    assert external
    instances = json.loads((ROOT / "names.json").read_text(encoding="utf-8"))["instances"]
    runner = private_module("services/otlp/alert_runner.py", "alert_runner_hosts")
    watched = set(runner.DEFAULT_EXPECTED_HOSTS + runner.DEFAULT_OPTIONAL_HOSTS)
    watched |= {instances[k]["machine"] for k in facts["public_routes"] if k in instances}
    addresses = json.dumps(probe_specs())
    watched |= {name for name in external if name in addresses}
    watched |= {
        i["machine"] for i in instances.values() if i["domain"] and i["domain"] in addresses
    }
    assert len(watched & external) == design_value("unactivated_external_machines_watched")


def test_every_module_but_the_physical_host_sends_the_monitoring_a_signal(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    probes = {spec["name"] for spec in probe_specs()}
    runner = alert_evaluator(monkeypatch, tmp_path)
    sent = cards_sent(runner, monkeypatch)
    machines = home_machines()
    full = {name: healthy_report(name) | {"disk_pct": 99} for name in machines}
    monkeypatch.setattr(runner, "fetch_host_snapshots", lambda *a, **k: full)
    for _ in range(3):
        runner.run_cycle(state_file=tmp_path / "state", ledger_file=tmp_path / "ledger")
    told = {title.rsplit("host/", 1)[1] for _, title in sent if "host/" in title}
    gov_faults = runner.check_governance_drift(
        {"GH_ADMIN_RO_TOKEN": "t"}, http_fn=lambda *_a, **_k: (200, "[]")
    )
    gov_text = " ".join(f.get("symptom", "") for f in gov_faults)
    signals = {
        "MOD-01": "gh_main_ruleset" in gov_text,
        # Nothing installs a reporter on the physical host or ops00, so no report of theirs can be
        # received: whoever adds one adds its reading. A listed name or an answering tunnel is none.
        "MOD-02": False,
        "MOD-03": "gateway00" in told and "gateway-dns" in probes,
        "MOD-04": "dokploy00" in told and "openbao" in probes,
        "MOD-05": "data00" in told and "clickhouse-otlp" in probes,
        "MOD-06": {"prod00", "ubuntu100"} <= told,
        "MOD-07": "ubuntu102" in told,
        "MOD-08": "portal" in probes,
    }
    design = yaml.safe_load((ROOT / "formal/pinned/modules.yaml").read_text(encoding="utf-8"))
    assert {unit["module"] for unit in design["units"]} == set(signals)
    assert list(signals.values()).count(False) == design_value("modules_without_a_signal")


def test_a_silent_watchdog_is_reported_and_reports_keep_to_their_chat(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def issue_lines(**watchdog: Any) -> set[str]:
        _, requests = daily_report(monkeypatch, **watchdog)
        return {
            line
            for method, url, body in requests
            if method == "POST" and url.endswith("/issues")
            for line in body["body"].splitlines()
            if line.startswith("- ")
        }

    workflow = (ROOT / ".github/workflows/watchdog.yml").read_text(encoding="utf-8")
    triggers = yaml.load(workflow, Loader=yaml.BaseLoader)["on"]
    runs = [entry["cron"].split() for entry in triggers.get("schedule", [])]
    daily = any(run[1].isdigit() and run[2:] == ["*", "*", "*"] for run in runs)
    assert "scripts/watchdog_report.py" in workflow
    assert (24 if daily else 0) == design_value("other_cloud_check_period_hours")
    healthy = issue_lines(watchdog_answers=True)
    # Gone altogether, and still answering a day after its last check.
    gone = issue_lines(watchdog_answers=False) - healthy
    stopped = issue_lines(watchdog_answers=True, last_check_age_sec=86400) - healthy
    told = bool(gone) and bool(stopped)
    assert told is design_value("stopped_watchdog_is_reported")
    _, requests = daily_report(monkeypatch, watchdog_answers=True)
    chats = [body["receive_id"] for _, url, body in requests if "/im/v1/messages" in url]
    assert chats
    assert (set(chats) == {"reports"}) is design_value("reports_stay_off_the_production_chat")


def readings(node: Any) -> dict[str, str]:
    """The reading that a status answer gives under each name."""
    found: dict[str, str] = {}
    for key, value in node.items() if isinstance(node, dict) else ():
        if isinstance(value, dict):
            word = value.get("status") or value.get("tri_state")
            if word in ("OK", "FAULT", "UNKNOWN"):
                found[key] = word
            found |= readings(value)
    return found


def test_what_the_status_view_shows_and_what_reads_unknown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    runner = alert_evaluator(monkeypatch, tmp_path)
    sent = cards_sent(runner, monkeypatch)
    specs, down = faked_probes(runner, monkeypatch)
    posted: list[dict[str, Any]] = []

    def to_view(url: str, *, body: bytes, **_: object) -> tuple[int, str]:
        posted.append(json.loads(body))
        return 200, ""

    monkeypatch.setattr(runner, "_http_req", to_view)
    monkeypatch.setenv("HEARTBEAT_URL", "https://w.invalid/heartbeat")
    monkeypatch.setenv("HEARTBEAT_TOKEN", "hb")

    def payload(reports: dict[str, Any], checks: int = 1) -> dict[str, Any]:
        monkeypatch.setattr(runner, "fetch_host_snapshots", lambda *a, **k: reports)
        (tmp_path / "state").unlink(missing_ok=True)
        for _ in range(checks):
            runner.run_cycle(state_file=tmp_path / "state", ledger_file=tmp_path / "ledger")
        return posted[-1]

    def prod_reads(reports: dict[str, Any]) -> str | None:
        return payload(reports)["summary"]["hosts"].get("prod00", {}).get("status")

    everyone = {name: healthy_report(name) for name in home_machines()}
    stale_at = int(time.time()) - design_value("host_report_stale_after_sec") - 60
    silent = {name: report for name, report in everyone.items() if name != "prod00"}
    old = everyone | {"prod00": healthy_report("prod00") | {"generated_at_unix": stale_at}}
    assert prod_reads(everyone) == "OK"
    unread = [prod_reads(reports) for reports in (silent, old)]
    dropped = "disk_pct oom_count unhealthy_containers running_containers"
    for host, report in everyone.items():
        for reading in dropped.split():
            partial = everyone | {host: report | {reading: None}}
            unread.append(payload(partial)["summary"]["hosts"][host]["status"])
    no_bkp = everyone | {
        "dokploy00": healthy_report("dokploy00") | {"daily_backup_age_hours": None}
    }
    unread.append(payload(no_bkp)["summary"]["hosts"]["dokploy00"]["status"])
    assert (set(unread) == {"UNKNOWN"}) is design_value("unread_host_reading_reads_unknown")

    def alerted(target: str, reports: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        sent.clear()
        body = payload(reports, 3)
        assert any(target in title for _, title in sent), target
        return target.rsplit("/", 1)[-1], body

    # One fault of each kind for a VM, then a stopped probed service and a stopped pinned app.
    kinds = {
        "disk": {"disk_pct": 99},
        "oom": {"oom_count": 1},
        "containers": {"unhealthy_containers": ["sick"]},
        "backup": {"failed_backup_units": ["systemd:infra3-backup-verify.service"]},
        "rescue_door": {"cf_rescue_ok": False},
        "incomplete": {"disk_pct": None},
        "stale": {"generated_at_unix": stale_at},
    }
    assert set(runner.FAULT_SOURCES) <= set(kinds)
    faults = [
        alerted("host/prod00", everyone | {"prod00": healthy_report("prod00") | change})
        for change in kinds.values()
    ]
    down.add("openbao")
    faults.append(alerted("openbao", everyone))
    down.clear()
    monkeypatch.setenv("EXPECTED_PROD_APP_CONTAINERS", "an-app")
    faults.append(alerted("app/an-app", everyone))
    monkeypatch.delenv("EXPECTED_PROD_APP_CONTAINERS")
    sound = payload(everyone)
    down.update(spec["name"] for spec in specs)
    broken = payload({name: report | {"disk_pct": 99} for name, report in everyone.items()}, 3)

    facts = yaml.safe_load((ROOT / "facts.yaml").read_text(encoding="utf-8"))
    targets = [
        {"name": key, "environment": key.rsplit(":", 1)[-1], "url": f"https://r{i}.invalid/"}
        for i, key in enumerate(facts["public_routes"])
    ]
    seen = outside_watchdog(f"""
const unsigned = (await call("/status")).status;
const mine = async () => {{
  const now = await view();
  return [now.tri_state, now.heartbeats["production:" + monitor.name].tri_state];
}};
await cron(); const never = await mine();
await beat({json.dumps(sound)}); clock += (monitor.maxAgeSeconds + 1) * 1000; await cron();
const old = await mine();
const kept = (await view()).heartbeats["production:" + monitor.name].summary?.hosts ?? {{}};
clock = {int(time.time() * 1000)};
const targets = {json.dumps(targets)};
const routes = {{ WATCHDOG_TARGETS_JSON: JSON.stringify(targets) }};
const after = async (body) => {{ await beat(body); await cron(); return view(); }};
fresh(routes); const well = await after({json.dumps(sound)});
const faulty = [];
for (const body of {json.dumps([body for _, body in faults])}) {{
  fresh(routes); faulty.push(await after(body));
}}
// Everything broken at once: each host and probe, each public route and the mail channel.
fresh({{ ...routes, RESEND_API_KEY: "k", ALERT_EMAIL_TO: "t@invalid",
  ALERT_EMAIL_FROM: "f@invalid" }});
await cron(); clock += 8 * 86400000; mailStatus = 500;
targets.forEach((target) => down.add(target.url));
const broken = await after({json.dumps(broken)});
console.log(JSON.stringify({{ unsigned, never, old, kept, well, faulty, broken }}));
""")
    # The beat itself reads UNKNOWN. The view as a whole turns FAULT once the alert for it is out.
    unknown = all(
        whole != "OK" and beat == "UNKNOWN" for whole, beat in (seen["never"], seen["old"])
    )
    assert unknown is design_value("silent_heartbeat_reads_unknown")
    kept = {host: reading.get("status") for host, reading in seen["kept"].items()}
    stale = kept == dict.fromkeys(everyone, "UNKNOWN")
    assert stale is design_value("silent_monitor_readings_read_unknown")
    assert (seen["unsigned"] == 401) is design_value("status_view_needs_sign_in")

    def shows(view: dict[str, Any], name: str) -> bool:
        alert = f":{name}:".replace("weekly_email_heartbeat", "email-heartbeat")
        named = any(alert in f":{key}:".replace("/", ":") for key in view["active_alerts"])
        return named or readings(view).get(name) in ("FAULT", "UNKNOWN")

    listed = all(
        view["tri_state"] != "OK" and shows(view, target)
        for (target, _), view in zip(faults, seen["faulty"], strict=True)
    )
    assert listed is design_value("active_fault_shows_on_the_status_view")
    monitored = {spec["name"] for spec in specs} | set(everyone)
    monitored |= set(facts["public_routes"]) | {"weekly_email_heartbeat"}
    every = all(
        readings(seen["well"]).get(n) == "OK" and shows(seen["broken"], n) for n in monitored
    )
    assert every is design_value("status_view_shows_every_reading")


def test_the_availability_record_counts_silence_and_not_the_normal_wait() -> None:
    seen = outside_watchdog("""
const rows = () => shim.db.prepare(
  "SELECT expected, healthy FROM sla_hourly ORDER BY hour_bucket").all();
const outages = async () => (await (await call("/outages",
  { headers: { Authorization: "Bearer st" } })).json()).outages;
// A beat each minute; the one due just after the first hour comes two seconds early.
await beat();
for (let minute = 1; minute <= 180; minute++) {
  clock += minute === 60 ? 58000 : minute === 61 ? 62000 : 60000;
  await beat(); if (minute % 5 === 0) await cron();
}
const normal = { outages: (await outages()).length, full: rows().slice(0, 3) };
// Whether a silence is on record from the moment it passes the limit to the beat that ends it.
const covered = async (quiet) => {
  await beat(); const due = clock + monitor.maxAgeSeconds * 1000;
  await quiet(); await beat(); const back = clock; clock += 60000; await beat(); await cron();
  return (await outages()).some((o) => Math.abs(o.start - due) + Math.abs(o.end - back) <= 1000);
};
// Silent for 469 seconds between two checks, then for two hours.
const short = await covered(async () => { clock += 170000; await cron(); clock += 299000; });
clock += 1000;
const long = await covered(async () => {
  for (let i = 0; i < 24; i++) { clock += 300000; await cron(); }
});
console.log(JSON.stringify({ normal, short, long, seen: (await outages()).length,
  dark: rows().filter((row) => row.healthy === 0 && row.expected > 0).length }));
""")
    normal = seen["normal"]
    assert seen["seen"] > 0 and seen["dark"] > 0 and len(normal["full"]) == 3
    assert (seen["short"] and seen["long"]) is design_value("every_silence_counts_as_down")
    missed = any(row["healthy"] < row["expected"] for row in normal["full"])
    assert (missed or normal["outages"] > 0) is design_value("normal_wait_counts_as_down")


def test_where_a_non_production_alert_goes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    runner = alert_evaluator(monkeypatch, tmp_path)
    chats: list[str] = []

    def feishu(url: str, *, body: bytes, **_: object) -> tuple[int, str]:
        if "/im/v1/messages" in url:
            chats.append(json.loads(body)["receive_id"])
        return 200, json.dumps({"code": 0, "tenant_access_token": "t"})

    monkeypatch.setattr(runner, "_http_req", feishu)
    monkeypatch.setenv("ALERT_DELIVERY_MODE", "feishu_app")
    monkeypatch.setenv("FEISHU_APP_ID", "a")
    monkeypatch.setenv("FEISHU_APP_SECRET", "b")
    monkeypatch.setenv("FEISHU_PUSH_CHAT_ID", "production-chat")
    monkeypatch.setenv("FEISHU_STAGING_CHAT_ID", "non-production-chat")
    machines = home_machines()
    nonprod = [n for n, m in machines.items() if m["tier"] in ("nonprod_app", "bot_sandbox")]
    assert nonprod
    reports = {name: healthy_report(name) for name in machines}
    monkeypatch.setattr(runner, "fetch_host_snapshots", lambda *a, **k: reports)

    def fill_the_disks(names: list[str]) -> None:
        reports.update({name: reports[name] | {"disk_pct": 99} for name in names})
        for _ in range(3):
            runner.run_cycle(state_file=tmp_path / "state", ledger_file=tmp_path / "ledger")

    fill_the_disks(["prod00"])
    assert (chats == ["production-chat"]) is design_value(
        "production_faults_reach_the_production_chat"
    )
    chats.clear()
    fill_the_disks(nonprod)
    assert len(chats) == len(nonprod)
    monkeypatch.setattr(runner, "STATE_FILE", tmp_path / "webhook-state")
    monkeypatch.setenv("SIGNOZ_WEBHOOK_TOKEN", "t")
    for environment in ("staging", "preview"):
        labels = {"env": environment, "alertname": "an-alert"}
        body = json.dumps({"alerts": [{"labels": labels, "status": "firing"}]}).encode()
        request = runner.Handler.__new__(runner.Handler)
        request.path = "/signoz/webhook"
        request.headers = {"Authorization": "Bearer t", "Content-Length": str(len(body))}
        request.rfile = io.BytesIO(body)
        request._reply = lambda code, reply: None
        request.do_POST()
    assert len(chats) == len(nonprod) + 2
    apart = set(chats) == {"non-production-chat"}
    assert apart is design_value("nonproduction_alerts_stay_off_the_production_chat")


def test_the_backup_mail_channel_is_tested_by_a_weekly_mail() -> None:
    seen = outside_watchdog("""
// The chat app is down for one check, and the mail service refuses the mail that stands in.
const mail = { RESEND_API_KEY: "k", ALERT_EMAIL_TO: "to@invalid", ALERT_EMAIL_FROM: "f@invalid" };
const hours = async (count) => {
  for (let i = 0; i < count; i++) { await beat(); await cron(); clock += 3600000; }
};
fresh(mail); const start = clock; await hours(24 * 22);
const days = mailed.map((at) => (at - start) / 86400000);
fresh(mail); await hours(1); mailStatus = 500; clock += 8 * 86400000; await hours(1);
const failed = pushed.some((text) => text.includes("weekly_email_heartbeat"));
fresh(); await hours(24 * 8);
const unset = pushed.some((text) => /mail/i.test(text));
fresh(mail); await hours(1); pushed = []; mailStatus = 500; chatDown = true;
const before = mailed.length;
clock += 300000; await cron(); const stood = mailed.length - before;
chatDown = false; clock += 300000; await cron();
const fallback = pushed.some((text) => /resend|mail/i.test(text));
console.log(JSON.stringify({ days, failed, unset, stood, fallback }));
""")
    gaps = {round(b - a) for a, b in itertools.pairwise([0, *seen["days"]])}
    assert len(seen["days"]) == 3 and gaps == {design_value("backup_mail_test_period_days")}
    assert seen["failed"] is design_value("failed_test_mail_is_alerted")
    assert seen["stood"] > 0
    assert seen["fallback"] is design_value("failed_fallback_mail_is_alerted")
    assert seen["unset"] is design_value("missing_backup_mail_setup_is_alerted")


def test_the_monitor_reads_without_writing_and_alerts_without_the_store(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    runner = alert_evaluator(monkeypatch, tmp_path)
    accounts, read, written, chats, store_down = set(), set(), set(), [], []

    def wire(url: str, *, headers: Any = None, body: Any = None, **_: object) -> tuple[int, str]:
        if "//otlp-" not in url:
            chats.extend([url] * ("/im/v1/messages" in url))
            return 200, json.dumps({"code": 0, "tenant_access_token": "t"})
        if store_down:
            raise OSError("the store is down")
        if ":8123/" in url:
            accounts.add(headers.get("X-ClickHouse-User", "default"))
            read.update(re.findall(r"service\.name'\] = '([^']+)'", urllib.parse.unquote_plus(url)))
        else:
            written.update(re.findall(r'"service\.name".*?"stringValue": "([^"]+)"', body.decode()))
        return 200, ""

    monkeypatch.setattr(runner, "_http_req", wire)
    specs = [spec for spec in probe_specs() if spec["name"] == "clickhouse-otlp"]
    monkeypatch.setattr(runner, "build_probe_specs", lambda cfg: specs)
    for name in ("APP_ID", "APP_SECRET", "PUSH_CHAT_ID", "STAGING_CHAT_ID"):
        monkeypatch.setenv(f"FEISHU_{name}", "x")
    monkeypatch.setenv("OTLP_CLICKHOUSE_PASSWORD", "x")
    monkeypatch.setenv("OTLP_CLICKHOUSE_READER_PASSWORD", "x")

    def three_checks() -> None:
        for _ in range(3):
            runner.run_cycle(state_file=tmp_path / "state", ledger_file=tmp_path / "ledger")

    three_checks()
    assert accounts and read and not written
    users = ElementTree.parse(ROOT / "services/otlp/clickhouse-users.xml").getroot()

    def can_write(user: str) -> bool:
        profile = users.findtext(f"users/{user}/profile")
        grants = [grant.text or "" for grant in users.findall(f"users/{user}/grants/query")]
        selects_only = bool(grants) and all(g.startswith("GRANT SELECT ") for g in grants)
        return users.findtext(f"profiles/{profile}/readonly") not in ("1", "2") and not selects_only

    writing = design_value("monitor_reads_with_an_account_that_can_write")
    assert any(map(can_write, accounts)) is writing
    assert bool(read & written) is design_value("monitor_posts_records_it_reads")
    store_down.append(True)
    chats.clear()
    three_checks()
    assert bool(chats) is design_value("alerts_go_out_while_the_data_store_is_down")

    otlp = ROOT / "services/otlp"
    stack = yaml.safe_load((otlp / "compose.yaml").read_text(encoding="utf-8"))["services"]

    def waits_for(name: str) -> set[str]:
        direct = set(stack[name].get("depends_on") or ())
        return direct.union(*map(waits_for, direct))

    starts = "clickhouse" not in waits_for("alert-bridge")
    assert starts is design_value("evaluator_starts_while_the_data_store_is_down")
    config = yaml.safe_load((otlp / "otel-collector-config.yaml").read_text(encoding="utf-8"))
    open_receivers = [
        p for p in config["receivers"]["otlp"]["protocols"].values() if "auth" not in p
    ]
    shared = set(stack["alert-bridge"]["networks"]) & set(stack["otel-collector"]["networks"])
    host_reachable = bool(stack["otel-collector"].get("ports")) and (
        "egress" in stack["alert-bridge"]["networks"]
    )
    adds = bool(open_receivers and (shared or host_reachable))
    assert not shared
    assert adds is design_value("monitor_can_add_records_it_reads")


# Each name that a part of the monitoring is handed. None is itself a credential that deploys;
# what WATCHDOG_REPORT_CONFIG_JSON holds does not show in the repository.
CANNOT_DEPLOY = """
    CF_ACCESS_CLIENT_ID CF_ACCESS_CLIENT_SECRET CF_ACCESS_STAGING_CLIENT_ID
    CF_ACCESS_STAGING_CLIENT_SECRET FEISHU_API_BASE FEISHU_APP_ID FEISHU_APP_SECRET FEISHU_CHAT_ID
    HEARTBEAT_TOKEN STORAGE_BACKUP_HEARTBEAT_TOKEN WATCHDOG_STATUS_TOKEN WATCHDOG_AUTH_TOKEN
    RESEND_API_KEY ALERT_EMAIL_TO
    ALERT_EMAIL_FROM GITHUB_TOKEN WATCHDOG_REPORT_CONFIG_JSON PORT INTERNAL_DOMAIN
    EXPECTED_PROD_APP_CONTAINERS ALERTING_ENV_FILE ALERTS_CONFIG_FILE ALERT_STATE_DIR
""".split()


def test_what_the_monitoring_is_given_to_deploy_or_write() -> None:
    with (ROOT / "stacks/10-base/watchdog.tf").open(encoding="utf-8") as file:
        resources = hcl2.load(file)["resource"]
    kind = '"cloudflare_workers_script"'
    [script] = [resource[kind] for resource in resources if kind in resource]
    bindings = script['"watchdog"']["bindings"]
    worker = {b["name"].strip('"') for b in bindings if b["type"] == '"secret_text"'}
    workflows = ROOT / ".github/workflows"
    workflow = (workflows / "watchdog.yml").read_text(encoding="utf-8")
    # The daily drift job hands its secrets to the workflow that plans production.
    drift = yaml.safe_load((workflows / "drift.yml").read_text(encoding="utf-8"))
    planners = [ROOT / job["uses"] for job in drift["jobs"].values() if "uses" in job]
    jobs = workflow + "".join(path.read_text(encoding="utf-8") for path in planners)
    job_secrets = set(re.findall(r"secrets\.(\w+)", jobs))
    stack = yaml.safe_load((ROOT / "services/otlp/compose.yaml").read_text(encoding="utf-8"))
    evaluator, store = (stack["services"][name] for name in ("alert-bridge", "clickhouse"))
    unknown = (worker | job_secrets | set(evaluator["environment"])) - set(CANNOT_DEPLOY)
    assert bool(unknown) is design_value("monitor_is_given_a_deploy_credential"), unknown
    # The scheduled report workflow no longer archives; check that neither it nor the evaluator
    # mounts/uses backup write keys or shared store secret volumes.
    secret_files = set(evaluator["volumes"]) & set(store["volumes"])
    writes = "--also-archive" in workflow or "secrets:/secrets:ro" in secret_files
    assert writes is design_value("monitor_is_given_a_key_that_writes")
    # The vault agent ranges over every key of the path into that file, so no list of names
    # shows what the evaluator holds. Once it is handed named keys, scan those names above.
    # Two limits. The term is read from the volume that the store mounts too: a store that stops
    # mounting `secrets` turns it false, whatever the evaluator is handed. And while the deploy
    # value above is true, a new secret name no longer fails this scan.
    agent = " ".join(stack["services"]["vault-agent"]["entrypoint"])
    whole = "range $$k, $$v := .Data.data" in agent and "secrets:/secrets:ro" in secret_files
    assert whole is design_value("evaluator_is_handed_its_whole_secret_path")
    # Guard the explicit evaluator template allowlist against admin/deploy keys and stripped
    # newlines (`{{- end }}` in Go text/template eats the newline after each export line).
    match = re.search(r"for k in ([A-Z0-9_ ]+); do", agent)
    assert match, "vault-agent must enumerate explicit evaluator keys"
    allowlist = set(match.group(1).split())
    forbidden = {
        "OTLP_CLICKHOUSE_PASSWORD",
        "CLICKHOUSE_PASSWORD",
        "SIGNOZ_JWT_SECRET",
        "DOKPLOY_API_KEY",
        "VAULT_TOKEN",
        "VAULT_ROLE_ID",
        "VAULT_SECRET_ID",
    }
    assert not (allowlist & forbidden), allowlist & forbidden
    template_block = agent.split("> /tmp/evaluator.ctmpl")[0].split("for k in")[1]
    assert "{{- end" not in template_block and "{{- with .%s" not in template_block


def test_what_the_host_guard_does_to_the_host_it_reports_on(tmp_path: Path) -> None:
    calls = tmp_path / "calls"
    docker = tmp_path / "docker"
    docker.write_text(f'#!/bin/sh\necho "$*" >> {calls}\n', encoding="utf-8")
    docker.chmod(0o755)
    command = [BASH, str(GUARD), "--check-storage", "--mock-pct", "99"]
    env = {"PATH": f"{tmp_path}:/usr/bin:/bin"}
    subprocess.run(command, env=env, check=True, capture_output=True)
    prunes = "image prune" in calls.read_text(encoding="utf-8")
    playbook = (ROOT / "hosts/common/runtime_guards.yml").read_text(encoding="utf-8")
    changes = prunes or "docker start " in playbook
    assert changes is design_value("host_guard_changes_the_host_it_reports_on")


def test_every_app_the_infrastructure_deploys_has_the_default_alert(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    instances = json.loads((ROOT / "names.json").read_text(encoding="utf-8"))["instances"]
    pins = json.loads((ROOT / "production.json").read_text(encoding="utf-8"))["apps"]
    # stacks/30-apps takes each instance with a compose file (production: pinned, or rustfs), and
    # stacks/20-platform the portal. A preview is destroyed after its check and is not counted.
    deployed = {"portal:production"} | {
        key
        for key, app in instances.items()
        if (ROOT / f"services/{app['app']}/compose.yaml").is_file()
        and (app["env"] == "staging" or app["app"] in (*pins, "rustfs"))
    }
    expected = ",".join(instances[f"{app}:production"]["container"] for app in pins)
    monkeypatch.setenv("EXPECTED_PROD_APP_CONTAINERS", expected)
    runner = alert_evaluator(monkeypatch, tmp_path)
    sent = cards_sent(runner, monkeypatch)
    _, down = faked_probes(runner, monkeypatch)
    reports = {name: healthy_report(name) for name in home_machines()}
    monkeypatch.setattr(runner, "fetch_host_snapshots", lambda *a, **k: reports)
    for key in deployed:
        reports[instances[key]["machine"]]["running_containers"].append(instances[key]["container"])
    aimed = {"rustfs:production": "rustfs", "portal:production": "portal"}  # the probe of each

    def told(key: str | None) -> bool:
        """Whether three checks alert while this app is down as a whole: gone, its probe failing."""
        sent.clear()
        (tmp_path / "state").unlink(missing_ok=True)
        app = instances.get(key)
        if app:
            down.update({aimed[key]} if key in aimed else set())
            reports[app["machine"]]["running_containers"].remove(app["container"])
        for _ in range(3):
            runner.run_cycle(state_file=tmp_path / "state", ledger_file=tmp_path / "ledger")
        if app:
            down.clear()
            reports[app["machine"]]["running_containers"].append(app["container"])
        return bool(sent)

    assert not told(None)
    silent = [key for key in sorted(deployed) if not told(key)]
    assert len(silent) == design_value("deployed_apps_without_a_default_alert"), silent


def test_the_watchdog_takes_no_shared_quota_and_the_report_job_cannot_write_the_repo() -> None:
    with (ROOT / "stacks/10-base/watchdog.tf").open(encoding="utf-8") as file:
        resources = hcl2.load(file)["resource"]
    kind = '"cloudflare_workers_script"'
    [script] = [resource[kind] for resource in resources if kind in resource]
    bound = "kv_namespace" in json.dumps(script['"watchdog"']["bindings"])
    assert bound is design_value("watchdog_binds_a_key_value_namespace")
    text = (ROOT / ".github/workflows/watchdog.yml").read_text(encoding="utf-8")
    workflow = yaml.safe_load(text)
    every_job = workflow.get("permissions")
    grants = [job.get("permissions", every_job) for job in workflow["jobs"].values()]
    writes = any(not isinstance(g, dict) or g.get("contents") == "write" for g in grants)
    assert writes is design_value("report_job_can_write_repository_contents")
