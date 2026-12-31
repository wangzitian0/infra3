"""Guards on the hosts at run time: cold boot, auto-unseal, disk, container liveness, ARP.

The scripts run for real against stubs and a loopback fake. The settings they run with are the
ones the playbooks ship.
"""

from __future__ import annotations

import json
import re
import subprocess
import threading
import time
from collections.abc import Iterator
from functools import cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

from lib.repo_reading.hcl import load_hcl_file
from lib.ssot import is_strict_int, machines_by_tier
from tests.design_fakes import alert_evaluator, healthy_report
from tests.guard_priors import priors

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "scripts/runtime_guards.sh"
UNSEAL = ROOT / "scripts/openbao_unseal.sh"
UNSEAL_UNIT = "/etc/systemd/system/infra3-openbao-unseal.service"
ARP_FILE = "/etc/sysctl.d/50-infra3-arp.conf"
# The common tasks are imported twice; the second pass only reloads services.
INSTALL_PASS = "not (infra3_converge_reloads_phase | default(false) | bool)"
RELOAD_PASS = "infra3_converge_reloads_phase | default(false) | bool"
# Longer than any boot: the script must still be waiting when the link comes up.
OUTAGE_PROBES = 200


@cache
def facts() -> dict[str, Any]:
    return yaml.safe_load((ROOT / "facts.yaml").read_text(encoding="utf-8"))


def pool() -> list[str]:
    names = [name for name, m in facts()["machines"].items() if not m.get("external")]
    assert names
    return names


def tasks_of(node: Any, inherited: tuple[str, ...] = ()) -> Iterator[dict[str, Any]]:
    """Every task of a playbook or task file, blocks and handlers included.

    `conditions` are its own `when` and those around it. `guarded`: one of them may skip it on
    the pass that installs. A new condition is a decision: allow it here or the task does not count.
    """
    for task in node or []:
        own = task.get("when")
        conditions = inherited + tuple(
            str(item) for item in (own if isinstance(own, list) else [own]) if item is not None
        )
        yield task | {"conditions": conditions, "guarded": bool(set(conditions) - {INSTALL_PASS})}
        for inner in ("tasks", "pre_tasks", "post_tasks", "handlers", "block", "rescue", "always"):
            yield from tasks_of(task.get(inner), conditions)


def tasks(path: str) -> list[dict[str, Any]]:
    return list(tasks_of(yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))))


def copied(path: str, dest: str) -> str:
    """The content the task file writes to `dest`, by the one task that always runs."""
    [task] = [
        task for task in tasks(path) if task.get("ansible.builtin.copy", {}).get("dest") == dest
    ]
    assert not task["guarded"], f"{path}: {dest} is written only when {task['conditions']}"
    return task["ansible.builtin.copy"]["content"]


def off(value: Any) -> bool:
    return value is False or str(value).strip().lower() in {"false", "no", "0"}


def on(value: Any) -> bool:
    return value is True or str(value).strip().lower() in {"true", "yes", "1"}


def assert_every_pool_host_imports(shared: str) -> None:
    for host in pool():
        book = ROOT / "hosts" / host / "playbook.yml"
        imports = {
            (book.parent / task["ansible.builtin.import_tasks"]).resolve()
            for task in tasks(f"hosts/{host}/playbook.yml")
            if "ansible.builtin.import_tasks" in task
            and not task["guarded"]
            # The second pass over the common tasks only reloads services; it installs nothing.
            and not (task.get("vars") or {}).get("infra3_converge_reloads_phase")
        }
        assert (ROOT / shared).resolve() in imports, f"{host} does not import {shared}"


def assignments(text: str, prefix: str = "") -> dict[str, str]:
    return dict(
        line[len(prefix) :].split("=", 1)
        for line in text.splitlines()
        if line.startswith(prefix) and "=" in line and not line.startswith("#")
    )


def shipped_unseal_settings() -> dict[str, str]:
    """What the unit hands the script: its `Environment=` lines, then `unseal.env`."""
    playbook = "hosts/dokploy00/playbook.yml"
    unit = copied(playbook, UNSEAL_UNIT)
    inline = assignments(unit, "Environment=")
    return inline | assignments(copied(playbook, "/etc/openbao/unseal.env"))


class Vault(BaseHTTPRequestHandler):
    """A sealed OpenBao and a WAN probe that fails for the first `down` requests."""

    state: dict[str, Any]

    def reply(self, code: int, body: dict[str, Any] | None = None) -> None:
        self.send_response(code)
        self.end_headers()
        if body is not None:
            self.wfile.write(json.dumps(body).encode())

    def do_GET(self) -> None:
        self.reply(200, {"initialized": True, "sealed": self.state["sealed"]})

    def do_HEAD(self) -> None:
        self.state["probes"] += 1
        down = self.state["probes"] <= self.state["down"]
        with self.state["log"].open("a", encoding="utf-8") as log:
            log.write("wan down\n" if down else "wan up\n")
        self.reply(503 if down else 200)

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers["Content-Length"]))
        self.state["sealed"] = False
        self.reply(200, {"sealed": False})

    def log_message(self, *args: object) -> None:
        pass


def unseal(
    tmp_path: Path, down: int, op_fails: bool = False, **override: str
) -> tuple[subprocess.CompletedProcess[str], dict[str, Any], list[str]]:
    """Run the script with the shipped settings. The log holds probes, sleeps and `op` calls."""
    log = tmp_path / "log"
    log.touch()
    (tmp_path / "token").write_text("test-token\n", encoding="utf-8")
    for name, body in (
        ("sleep", f'echo "sleep $1" >> "{log}"'),
        ("op", f'echo op >> "{log}"\n' + ("exit 1" if op_fails else "echo test-share")),
    ):
        (tmp_path / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        (tmp_path / name).chmod(0o755)
    state = {"sealed": True, "probes": 0, "down": down, "log": log}
    server = ThreadingHTTPServer(("127.0.0.1", 0), type("Fake", (Vault,), {"state": state}))
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
    thread.start()
    address = f"http://127.0.0.1:{server.server_address[1]}"
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "no_proxy": "127.0.0.1"}
    env |= shipped_unseal_settings()
    env |= {
        "OPENBAO_ADDR": address,
        "UNSEAL_WAN_PROBE_URL": f"{address}/wan",
        "OP_SERVICE_ACCOUNT_TOKEN_FILE": str(tmp_path / "token"),
        "OP_BIN": str(tmp_path / "op"),
        "SLEEP_BIN": str(tmp_path / "sleep"),
    }
    try:
        run = subprocess.run(
            ["bash", str(UNSEAL)],
            env=env | override,
            capture_output=True,
            text=True,
            timeout=90,
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    return run, state, log.read_text(encoding="utf-8").splitlines()


def test_the_vault_keeps_trying_until_the_wan_returns(tmp_path: Path) -> None:
    playbook = "hosts/dokploy00/playbook.yml"
    unit = copied(playbook, UNSEAL_UNIT)
    assert "ExecStart=/usr/local/sbin/infra3-openbao-unseal" in unit.splitlines()
    assert "Restart=on-failure" in unit.splitlines()
    installed = {
        task["ansible.builtin.copy"]["dest"]: task["ansible.builtin.copy"].get("src", "")
        for task in tasks(playbook)
        if "ansible.builtin.copy" in task and not task["guarded"]
    }
    assert installed["/usr/local/sbin/infra3-openbao-unseal"].endswith("scripts/openbao_unseal.sh")
    assert "EnvironmentFile=-/etc/openbao/unseal.env" in unit.splitlines()
    [defaults] = [
        task["ansible.builtin.copy"]
        for task in tasks(playbook)
        if task.get("ansible.builtin.copy", {}).get("dest") == "/etc/openbao/unseal.env"
    ]
    assert not off(defaults.get("force", True)), "a stale unseal.env on the host is kept"
    names = {"infra3-openbao-unseal", "infra3-openbao-unseal.service"}
    services = [
        (task, task[module])
        for task in tasks(playbook)
        for module in ("ansible.builtin.systemd", "ansible.builtin.service", "systemd", "service")
        if isinstance(task.get(module), dict) and task[module].get("name") in names
    ]
    for _, spec in services:
        assert not off(spec.get("enabled", True)), f"the unit is disabled: {spec}"
        assert not on(spec.get("masked", False)), f"the unit is masked: {spec}"
        assert spec.get("state") != "stopped", f"the unit is stopped: {spec}"
    assert any(on(spec.get("enabled", False)) and not task["guarded"] for task, spec in services)
    settings = shipped_unseal_settings()
    assert settings.get("UNSEAL_MAX_ATTEMPTS", "0") == "0"
    for key, least in (
        ("UNSEAL_WAN_PROBE_INTERVAL_SEC", 0),
        ("UNSEAL_BACKOFF_INITIAL_SEC", 1),
        ("UNSEAL_BACKOFF_MULTIPLIER", 1),
        ("UNSEAL_BACKOFF_CAP_SEC", 1),
    ):
        assert int(settings[key]) >= least, f"{key}={settings[key]}"

    run, state, log = unseal(tmp_path, down=OUTAGE_PROBES)
    assert run.returncode == 0 and state["sealed"] is False, run.stderr
    assert log.count("op") == 1
    assert log.index("op") > log.index("wan up"), "1Password was read while the WAN was down"


def test_the_retry_schedule_outlasts_the_modem_cold_sync(tmp_path: Path) -> None:
    """Time from the first 1Password read to the eleventh, against the slowest modem start."""
    modem = priors()["measured_baselines"]["operations"]["ont_optical_cold_sync"]
    seconds = modem["observed_override_sec"] or modem["measured_p50_sec"]
    run, _, log = unseal(tmp_path, down=0, op_fails=True, UNSEAL_MAX_ATTEMPTS="11")
    calls = [index for index, line in enumerate(log) if line == "op"]
    assert len(calls) == 11, run.stderr
    waited = sum(
        int(line.split()[1]) for line in log[calls[0] : calls[10]] if line.startswith("sleep ")
    )
    assert waited > seconds * modem["jitter_multiplier"] > 0


def test_the_vault_is_unsealed_soon_after_the_wan_returns(tmp_path: Path) -> None:
    quota = priors()["vendor_and_platform_priors"]["onepassword_individual_quota"]
    ceiling = quota["post_wan_recovery_ceiling_sec"]
    run, state, log = unseal(tmp_path, down=OUTAGE_PROBES)
    assert state["sealed"] is False, run.stderr
    waits = [int(line.split()[1]) for line in log[: log.index("op")] if line.startswith("sleep ")]
    assert len(waits) >= OUTAGE_PROBES and max(waits) <= ceiling, max(waits, default=None)


def test_every_vm_starts_at_boot_in_the_order_of_its_tier() -> None:
    resources = 0
    for file in sorted((ROOT / "stacks").rglob("*.tf")):
        for block in load_hcl_file(file).get("resource") or ():
            for label, body in (block.get('"proxmox_virtual_environment_vm"') or {}).items():
                resources += 1
                assert body.get("on_boot") is True, f"{label} does not start at boot"
    assert resources

    machines = facts()["machines"]
    for name in pool():
        order = machines[name].get("boot_order")
        assert is_strict_int(order) and order > 0, name
    for earlier, later, may_tie in (
        ("net_gateway", "deploy_ctrl", False),
        ("deploy_ctrl", "shared_data", False),
        ("shared_data", "prod_app", False),
        ("prod_app", "nonprod_app", True),
        ("prod_app", "bot_sandbox", True),
    ):
        first, second = machines_by_tier(facts(), earlier), machines_by_tier(facts(), later)
        assert first and second, (earlier, later)
        for a in first:
            for b in second:
                before, after = machines[a]["boot_order"], machines[b]["boot_order"]
                assert before < after or (may_tie and before == after), (a, before, b, after)


def stubs(directory: Path, commands: dict[str, str]) -> dict[str, str]:
    directory.mkdir(exist_ok=True)
    for name in ("docker", "podman", "journalctl", "systemctl", "mountpoint", "curl"):
        (directory / name).write_text(
            f"#!/bin/sh\n{commands.get(name, 'exit 0')}\n", encoding="utf-8"
        )
        (directory / name).chmod(0o755)
    return {"PATH": f"{directory}:/usr/bin:/bin", "HOME": str(directory)}


def guard(env: dict[str, str], *arguments: str) -> str:
    return subprocess.run(
        ["bash", str(GUARD), *arguments],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    ).stdout


def assert_timer_is_running(name: str) -> None:
    started = [
        task["ansible.builtin.systemd"]
        for task in tasks("hosts/common/runtime_guards.yml")
        if task.get("ansible.builtin.systemd", {}).get("name") == name and not task["guarded"]
    ]
    assert any(s.get("enabled") is True and s.get("state") == "started" for s in started), name


def prune_commands() -> list[tuple[str, str]]:
    """Every line outside tests and prose that prunes containers, images or volumes."""
    command = re.compile(r"\b(?:docker|podman)\b[\"',\s\w-]*?[\"'\s,]prune\b")
    found = []
    for top in ("hosts", "scripts", "services", "stacks", "modules", ".github", "lib"):
        for file in sorted((ROOT / top).rglob("*")):
            if not file.is_file() or file.suffix in {".md", ".pyc"} or ".terraform" in file.parts:
                continue
            for line in file.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not line.strip().startswith(("#", "//")) and command.search(line):
                    found.append((str(file.relative_to(ROOT)), line.strip()))
    return found


def test_the_disk_guard_runs_and_nothing_prunes_without_a_filter(tmp_path: Path) -> None:
    calls = tmp_path / "docker.log"
    env = stubs(tmp_path / "bin", {"docker": f'echo "$*" >> "{calls}"'})
    assert "STATUS=OK" in guard(env, "--check-storage", "--mock-pct", "40")
    assert "prune" not in (calls.read_text(encoding="utf-8") if calls.exists() else "")
    assert "STATUS=PRUNE " in guard(env, "--check-storage", "--mock-pct", "90")
    pruned = [c for c in calls.read_text(encoding="utf-8").splitlines() if "prune" in c]
    assert pruned == ["image prune -a -f --filter until=72h"]

    snapshot = tmp_path / "mount.json"
    guard(
        env,
        *("--mock-pct", "20", "--path", "/srv/test", "--require-mountpoint", "--mock-unmounted"),
        *("--no-backup", "--snapshot-out", str(snapshot)),
    )
    unhealthy = json.loads(snapshot.read_text(encoding="utf-8"))["unhealthy_containers"]
    assert "mount:/srv/test:unmounted" in unhealthy, "a missing data disk reads as healthy"

    shared = "hosts/common/runtime_guards.yml"
    unit = copied(shared, "/etc/systemd/system/infra3-storage-guard.service")
    assert "--check-storage" in assignments(unit)["ExecStart"].split()
    timer = copied(shared, "/etc/systemd/system/infra3-storage-guard.timer")
    assert assignments(timer)["OnUnitActiveSec"] == "1min"
    assert_timer_is_running("infra3-storage-guard.timer")
    assert_every_pool_host_imports(shared)

    found = prune_commands()
    assert any(file == "scripts/runtime_guards.sh" for file, _ in found), "the scan sees nothing"
    for file, line in found:
        assert file == "scripts/runtime_guards.sh", f"{file} prunes: {line}"
        assert "docker image prune" in line and '--filter "until=72h"' in line, line


def test_long_running_containers_restart_and_a_broken_one_is_alerted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    services: dict[str, Any] = {}
    finished_once: set[str] = set()
    for file in sorted((ROOT / "services").glob("*/compose.yaml")):
        for name, spec in yaml.safe_load(file.read_text(encoding="utf-8"))["services"].items():
            services[f"{file.parent.name}:{name}"] = spec
            needs = spec.get("depends_on")
            for other, rule in needs.items() if isinstance(needs, dict) else ():
                if rule.get("condition") == "service_completed_successfully":
                    finished_once.add(f"{file.parent.name}:{other}")
    long_running = {key: spec for key, spec in services.items() if key not in finished_once}
    assert long_running
    left_down = {
        key: spec.get("restart")
        for key, spec in long_running.items()
        if spec.get("restart") not in {"always", "unless-stopped"}
    }
    assert not left_down, left_down

    unit = copied(
        "hosts/common/runtime_guards.yml", "/etc/systemd/system/infra3-runtime-guards.service"
    )
    assert "--check-systemd" in assignments(unit)["ExecStart"].split()
    # ARP is set once by sysctl; no unit goes back to polling it.
    assert "--check-arp" not in unit.split()
    storage = copied(
        "hosts/common/runtime_guards.yml", "/etc/systemd/system/infra3-storage-guard.service"
    )
    assert "--check-arp" not in storage.split()
    assert_timer_is_running("infra3-runtime-guards.timer")
    assert_every_pool_host_imports("hosts/common/runtime_guards.yml")

    docker = r"""case "$*" in
"ps -a --format {{.Names}}"*) printf 'loop-app\trestarting\tRestarting\n'
  printf 'sick-app\trunning\tUp 1 hour (unhealthy)\n';;
esac"""
    failed = 'echo "infra3-broken.service loaded failed failed broken"'
    env = stubs(tmp_path / "bin", {"docker": docker, "systemctl": failed})
    snapshot = tmp_path / "snapshot.json"
    guard(
        env,
        *("--check-systemd", "--no-backup", "--mock-pct", "20", "--host-name", "prod00"),
        *("--snapshot-out", str(snapshot)),
    )
    report = json.loads(snapshot.read_text(encoding="utf-8"))
    broken = {"loop-app", "sick-app", "systemd:infra3-broken.service"}
    assert broken <= set(report["unhealthy_containers"]), report
    fields = """generated_at_unix host disk_pct oom_count daily_backup_age_hours
        weekly_backup_age_hours unhealthy_containers running_containers cf_rescue_ok ts_rescue_ok"""
    assert set(fields.split()) <= set(report), report
    assert not {"arp_conflicts", "open_breakers", "retry_errors"} & set(report), report

    runner = alert_evaluator(monkeypatch, tmp_path)

    def faults(snap: dict[str, Any]) -> list[str]:
        found = runner.evaluate_host_faults(
            {"prod00": snap},
            runner.DEFAULT_THRESHOLDS,
            now_ts=int(time.time()),
            expected_hosts=("prod00",),
        )
        return [fault["id"] for fault in found]

    assert faults(healthy_report("prod00")) == []
    assert "host:prod00:containers" in faults(report)
    assert "host:prod00:oom" in faults(healthy_report("prod00") | {"oom_count": 1})

    def sandbox(**change: Any) -> list[str]:
        found = runner.evaluate_host_faults(
            {"ubuntu102": healthy_report("ubuntu102") | change},
            runner.DEFAULT_THRESHOLDS,
            now_ts=int(time.time()),
            expected_hosts=(),
            optional_hosts=("ubuntu102",),
        )
        return [fault["id"] for fault in found]

    assert sandbox() == []
    assert "host:ubuntu102:oom" in sandbox(oom_count=1)
    warn = runner.load_thresholds(ROOT / "services/homer/alerts.yaml")["STORAGE_WARN_PCT"]
    assert "host:ubuntu102:disk" in sandbox(disk_pct=warn)
    assert "host:ubuntu102:containers" in sandbox(
        unhealthy_containers=["systemd:infra3-bot-otlp-heartbeat.service"]
    )


def test_every_pool_host_isolates_arp_between_its_interfaces() -> None:
    shared = "hosts/common/tasks.yml"
    values = {
        key.strip(): value.strip() for key, value in assignments(copied(shared, ARP_FILE)).items()
    }
    assert values["net.ipv4.conf.all.arp_ignore"] == "1"
    assert values["net.ipv4.conf.all.arp_announce"] == "2"
    listed = tasks(shared)
    [written] = [
        task for task in listed if task.get("ansible.builtin.copy", {}).get("dest") == ARP_FILE
    ]
    applied = [
        task
        for task in listed
        if task.get("ansible.builtin.command", {}).get("cmd") == f"sysctl -p {ARP_FILE}"
    ]
    changed = f"{written['register']}.changed"
    assert any(
        changed in task["conditions"] and set(task["conditions"]) <= {INSTALL_PASS, changed}
        for task in applied
    ), "a changed ARP file is not applied"
    assert any(
        'check_and_run sysctl "sysctl --system"' in line and ARP_FILE in line
        for task in listed
        if set(task["conditions"]) <= {RELOAD_PASS}
        for line in str(task.get("ansible.builtin.shell", "")).splitlines()
        if not line.strip().startswith("#")
    ), "the reload stamp does not track the ARP file"
    assert_every_pool_host_imports(shared)
