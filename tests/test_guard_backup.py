"""Guards on backups: what is kept, how often it is copied, when age alerts, how long it is locked.

Each test reads the shipped files: `facts.yaml`, `stacks/`, `scripts/storage_backup.sh`,
`services/homer/alerts.yaml` and the alert evaluator that reads it.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
import time
from functools import cache
from pathlib import Path
from typing import Any

import pytest
import yaml

from lib.repo_reading.hcl import load_hcl_file
from lib.ssot import machines_by_tier
from tests.design_fakes import alert_evaluator, healthy_report, private_module
from tests.guard_priors import priors

ROOT = Path(__file__).resolve().parents[1]
BACKUP = ROOT / "scripts/storage_backup.sh"
# The tiers whose disks hold data that no code can rebuild, and those that code rebuilds.
KEPT_TIERS = ("shared_data", "prod_app", "deploy_ctrl", "external_vps")
DISPOSABLE_TIERS = ("net_gateway", "nonprod_app", "bot_sandbox")
STATEFUL_TYPES = frozenset(
    """cloudflare_d1_database cloudflare_workers_kv_namespace vault_mount
    vault_auth_backend""".split()
)
STATELESS_TYPES = frozenset(
    """cloudflare_dns_record cloudflare_workers_cron_trigger cloudflare_workers_script
    cloudflare_workers_script_subdomain cloudflare_zero_trust_access_application
    cloudflare_zero_trust_access_service_token cloudflare_zero_trust_tunnel_cloudflared
    cloudflare_zero_trust_tunnel_cloudflared_config proxmox_virtual_environment_firewall_ipset
    proxmox_virtual_environment_firewall_options proxmox_virtual_environment_firewall_rules
    vault_approle_auth_backend_role vault_policy""".split()
)


@cache
def facts() -> dict[str, Any]:
    return yaml.safe_load((ROOT / "facts.yaml").read_text(encoding="utf-8"))


def policy() -> dict[str, int]:
    shown = subprocess.run(
        ["bash", str(BACKUP), "show-policy"], capture_output=True, text=True, check=True
    ).stdout
    return {key: int(value) for key, value in (line.split("=") for line in shown.split())}


def alerts() -> dict[str, int]:
    return yaml.safe_load((ROOT / "services/homer/alerts.yaml").read_text(encoding="utf-8"))


def backup_unit(name: str) -> str:
    """The unit text that `setup` writes, from running its own assignments and `printf` line."""
    lines = BACKUP.read_text(encoding="utf-8").splitlines()
    [assigned] = [line for line in lines if line.startswith("STALE_HOURS=")]
    [periods] = [line for line in lines if line.startswith("PROD_BACKUP_INTERVAL_HOURS=")]
    [write] = [
        line.strip()
        for line in lines
        if line.strip().startswith("printf") and line.strip().endswith(f'> "$TD/{name}"')
    ]
    script = f"""set -euo pipefail
{assigned}
{periods}
declare -A C=([script_install_path]=/s [job_config_path]=/j)
cg=""
TD="$1"
{write}
"""
    with tempfile.TemporaryDirectory() as directory:
        subprocess.run(["bash", "-c", script, "unit", directory], check=True)
        return (Path(directory) / name).read_text(encoding="utf-8")


def assert_the_daily_job_is_installed() -> None:
    """The one scheduled copy: a daily timer that `setup` enables."""
    timer = backup_unit("infra3-storage-backup.timer").splitlines()
    assert "OnCalendar=daily" in timer
    text = BACKUP.read_text(encoding="utf-8")
    assert "for un in rustfs-storage.service infra3-storage-backup.timer; do" in text
    assert 'systemctl enable --now "$un"' in text


def test_the_machines_that_hold_data_are_marked_to_keep() -> None:
    """The older formula is named after the mount guard, but it only ever read these flags."""
    machines = facts()["machines"]
    for tiers, keep in ((KEPT_TIERS, True), (DISPOSABLE_TIERS, False)):
        for tier in tiers:
            members = machines_by_tier(facts(), tier)
            assert members, tier
            for name in members:
                assert machines[name].get("keep") is keep, f"{name} ({tier}) must be keep: {keep}"
    unknown = {m["tier"] for m in machines.values()} - {*KEPT_TIERS, *DISPOSABLE_TIERS}
    assert not unknown, unknown


def test_a_kept_vm_is_protected_from_deletion_twice() -> None:
    local_values: dict[str, Any] = {}
    for block in load_hcl_file(ROOT / "stacks/00-foundation/locals.tf")["locals"]:
        local_values |= block
    assert "keep = machine.keep," in str(local_values["vm_specs"])
    assert local_values["persistent_vms"].endswith("name => spec if spec.keep}}")
    assert local_values["disposable_vms"].endswith("name => spec if !spec.keep}}")

    persistent = 0
    for file in sorted((ROOT / "stacks").rglob("*.tf")):
        for block in load_hcl_file(file).get("resource") or ():
            vms = block.get('"proxmox_virtual_environment_vm"') or {}
            for label, body in vms.items():
                if body.get("for_each") == "${local.disposable_vms}":
                    continue
                persistent += 1
                assert body.get("protection") is True, f"{label}: Proxmox protection is off"
                guards = [rule.get("prevent_destroy") for rule in body.get("lifecycle") or ()]
                assert guards == [True], f"{label}: OpenTofu may destroy it"
    assert persistent, "no VM resource for the kept machines"


def test_stateful_resources_refuse_destroy_and_every_type_is_classified() -> None:
    protected: set[str] = set()
    for file in sorted((ROOT / "stacks").rglob("*.tf")):
        for block in load_hcl_file(file).get("resource") or ():
            for quoted, entries in block.items():
                kind = quoted.strip('"')
                if quoted.startswith("__") or kind == "proxmox_virtual_environment_vm":
                    continue
                for label, body in entries.items():
                    if label.startswith("__"):
                        continue
                    name = f"{file.relative_to(ROOT)}: {kind}.{label.strip(chr(34))}"
                    if kind in STATEFUL_TYPES:
                        guards = [r.get("prevent_destroy") for r in body.get("lifecycle") or ()]
                        assert guards == [True], f"{name} holds state; OpenTofu may destroy it"
                        protected.add(kind)
                    else:
                        # `vault_kv_secret_v2` is in neither set: its first use needs rules here.
                        assert kind in STATELESS_TYPES, f"{name}: is it stateful? classify it"
    assert protected == STATEFUL_TYPES, f"not found: {STATEFUL_TYPES - protected}"


@pytest.mark.parametrize("actions", (["delete"], ["forget"], ["delete", "create"]))
@pytest.mark.parametrize(
    "address",
    (
        'proxmox_virtual_environment_vm.persistent["data00"]',
        "cloudflare_d1_database.watchdog[0]",
        "cloudflare_workers_kv_namespace.watchdog",
        "vault_mount.kv",
        "vault_auth_backend.approle",
    ),
)
def test_a_plan_that_destroys_state_needs_its_address_confirmed(
    tmp_path: Path, address: str, actions: list[str]
) -> None:
    """The apply gate. It can be confirmed by hand: it is not a block."""
    plan = tmp_path / "plan.json"
    change = {"address": address, "change": {"actions": actions}}
    plan.write_text(json.dumps({"resource_changes": [change]}), encoding="utf-8")
    gate = [
        "bash",
        str(ROOT / ".github/actions/iac/run_iac_stack.sh"),
        "verify-destroy-targets",
        str(plan),
    ]
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    refused = subprocess.run(gate, env=env, capture_output=True, text=True, timeout=60)
    assert refused.returncode != 0 and address in refused.stderr, refused.stderr
    confirmed = env | {"CONFIRM_DESTROY_TARGETS": address}
    subprocess.run(gate, env=confirmed, check=True, capture_output=True, timeout=60)


def test_production_data_is_copied_within_a_day() -> None:
    day = priors()["replication_topologies"]["workload_cycles"]["diurnal_settlement_hours"]
    assert 0 < policy()["PROD_BACKUP_INTERVAL_HOURS"] <= day
    assert_the_daily_job_is_installed()


def test_non_production_data_is_copied_within_a_week() -> None:
    week = priors()["replication_topologies"]["workload_cycles"]["weekly_nonprod_cycle_hours"]
    assert 0 < policy()["NONPROD_BACKUP_INTERVAL_HOURS"] <= week
    assert_the_daily_job_is_installed()


def assert_alerts_above(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, host: str, field: str, line: int
) -> None:
    """The evaluator reads the line from the file and alerts just above it, not at it."""
    runner = alert_evaluator(monkeypatch, tmp_path)
    thresholds = runner.load_thresholds(ROOT / "services/homer/alerts.yaml")

    def told(age: int) -> bool:
        report = healthy_report(host) | {"daily_backup_age_hours": None, field: age}
        faults = runner.evaluate_host_faults(
            {host: report}, thresholds, now_ts=int(time.time()), expected_hosts=(host,)
        )
        return any(fault["id"] == f"host:{host}:backup" for fault in faults)

    assert told(line + 1) and not told(line)


def test_a_late_daily_backup_alerts_only_after_a_full_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    line, code = alerts()["DAILY_BACKUP_STALE_ALERT_HOURS"], policy()
    assert code["PROD_BACKUP_INTERVAL_HOURS"] + code["PROD_BACKUP_MAX_RUN_HOURS"] < line
    timeout = f"TimeoutStartSec={code['PROD_BACKUP_MAX_RUN_HOURS']}h"
    assert timeout in backup_unit("infra3-storage-backup.service").splitlines()
    assert_alerts_above(monkeypatch, tmp_path, "dokploy00", "daily_backup_age_hours", line)


def test_a_late_daily_backup_alerts_within_two_periods(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    line = alerts()["DAILY_BACKUP_STALE_ALERT_HOURS"]
    assert line <= policy()["PROD_BACKUP_INTERVAL_HOURS"] * 2
    assert_alerts_above(monkeypatch, tmp_path, "dokploy00", "daily_backup_age_hours", line)


def test_a_late_weekly_backup_alerts_only_after_a_full_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    line, code = alerts()["WEEKLY_BACKUP_STALE_ALERT_HOURS"], policy()
    assert code["NONPROD_BACKUP_INTERVAL_HOURS"] + code["NONPROD_BACKUP_MAX_RUN_HOURS"] < line
    assert_alerts_above(monkeypatch, tmp_path, "ubuntu100", "weekly_backup_age_hours", line)


def test_a_late_weekly_backup_alerts_within_two_periods(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    line = alerts()["WEEKLY_BACKUP_STALE_ALERT_HOURS"]
    assert line <= policy()["NONPROD_BACKUP_INTERVAL_HOURS"] * 2
    assert_alerts_above(monkeypatch, tmp_path, "ubuntu100", "weekly_backup_age_hours", line)


def locked_hours() -> int:
    """The shorter of the declared retention and the one the live lock check accepts."""
    runner = private_module("services/otlp/alert_runner.py", "alert_runner_lock")
    return min(alerts()["WORM_RETENTION_DAYS"], runner.MIN_R2_LOCK_DAYS) * 24


def test_the_lock_outlasts_a_check_and_a_cold_restore() -> None:
    restore = priors()["measured_baselines"]["operations"]["cold_host_rebuild_restore"]
    seconds = restore["observed_override_sec"] or restore["measured_p50_sec"]
    hours = seconds * restore["jitter_multiplier"] / 3600
    assert locked_hours() > policy()["AUTO_INTEGRITY_VERIFY_HOURS"] + hours


def test_the_lock_outlasts_the_weekly_backup_alert() -> None:
    assert locked_hours() > alerts()["WEEKLY_BACKUP_STALE_ALERT_HOURS"]
