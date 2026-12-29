"""Stage 1 extractor for R-023 host storage guards, liveness telemetry, and ARP sysctl."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from formal.model.parsers import strict_yaml_load
from formal.model.probes.monitoring_probes import probe_python_monitoring_modules
from formal.model.probes.runtime_probes import probe_circuit_breaker_scripts

__all__ = ["extract_circuit_breaker_facts"]

_FALLBACK_GUARD_HOSTS = (
    "gateway00",
    "dokploy00",
    "data00",
    "prod00",
    "ubuntu100",
    "ubuntu102",
)
_ARP_SYSCTL_PATH = "/etc/sysctl.d/50-infra3-arp.conf"
_REQUIRED_ARP_SYSCTLS = {
    "net.ipv4.conf.all.arp_ignore": "1",
    "net.ipv4.conf.all.arp_announce": "2",
}


def _guard_hosts(root: Path, facts: dict[str, Any] | None = None) -> tuple[str, ...]:
    if isinstance(facts, dict):
        data: Any = facts
    else:
        facts_file = root / "facts.yaml"
        if not facts_file.is_file():
            return _FALLBACK_GUARD_HOSTS
        data = strict_yaml_load(facts_file.read_text(encoding="utf-8"), "facts.yaml", [])
    machines = data.get("machines") if isinstance(data, dict) else None
    if not isinstance(machines, dict) or not machines:
        return _FALLBACK_GUARD_HOSTS
    return tuple(
        sorted(
            name
            for name, spec in machines.items()
            if isinstance(spec, dict) and not spec.get("external")
        )
    )


def _check_arp_sysctl_task(tasks_yml: Path, errs: list[str]) -> bool:
    yerrs: list[str] = []
    doc = strict_yaml_load(tasks_yml.read_text(encoding="utf-8"), "tasks.yml", yerrs)
    errs.extend(yerrs)
    if yerrs or not isinstance(doc, list):
        return False
    found_values: dict[str, str] | None = None
    applies_sysctl = False
    stamp_tracks_arp = False
    for task in doc:
        if not isinstance(task, dict):
            continue
        copy_spec = task.get("ansible.builtin.copy")
        if isinstance(copy_spec, dict) and copy_spec.get("dest") == _ARP_SYSCTL_PATH:
            parsed: dict[str, str] = {}
            for raw in str(copy_spec.get("content") or "").splitlines():
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                parsed[k.strip()] = v.strip()
            found_values = parsed
        cmd_spec = task.get("ansible.builtin.command")
        if isinstance(cmd_spec, dict) and cmd_spec.get("cmd") == f"sysctl -p {_ARP_SYSCTL_PATH}":
            applies_sysctl = True
        elif isinstance(cmd_spec, str) and f"sysctl -p {_ARP_SYSCTL_PATH}" in cmd_spec:
            applies_sysctl = True
        shell_spec = task.get("ansible.builtin.shell")
        if isinstance(shell_spec, str) and _ARP_SYSCTL_PATH in shell_spec:
            stamp_tracks_arp = True
    if found_values is None:
        return False
    return (
        all(found_values.get(k) == v for k, v in _REQUIRED_ARP_SYSCTLS.items())
        and applies_sysctl
        and stamp_tracks_arp
    )


def extract_circuit_breaker_facts(
    root: Path, *, facts: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Verify R-023 storage guards, liveness telemetry, restart policies, and ARP sysctl."""
    guard_sh = root / "scripts" / "runtime_guards.sh"
    guard_yml = root / "hosts" / "common" / "runtime_guards.yml"
    tasks_yml = root / "hosts" / "common" / "tasks.yml"
    runner_py = root / "services" / "otlp" / "alert_runner.py"
    alerts_yaml = root / "services" / "homer" / "alerts.yaml"
    compose_files = (
        sorted((root / "services").glob("*/compose.yaml")) if (root / "services").is_dir() else []
    )
    if not compose_files or not all(
        p.is_file() for p in (guard_sh, guard_yml, tasks_yml, runner_py, alerts_yaml)
    ):
        return {"present": False}

    errs: list[str] = []
    guard_txt = guard_yml.read_text(encoding="utf-8")
    playbooks_ok = all(
        (root / "hosts" / h / "playbook.yml").is_file()
        and "../common/tasks.yml"
        in (root / "hosts" / h / "playbook.yml").read_text(encoding="utf-8")
        and "../common/runtime_guards.yml"
        in (root / "hosts" / h / "playbook.yml").read_text(encoding="utf-8")
        for h in _guard_hosts(root, facts)
    )
    if not playbooks_ok:
        errs.append(
            "not all managed hosts import ../common/tasks.yml and ../common/runtime_guards.yml"
        )

    probe = probe_circuit_breaker_scripts(guard_sh)
    storage_guard_ok = (
        probe["storage_prune_ok"]
        and probe["mount_ok"]
        and "--check-storage" in guard_txt
        and "OnUnitActiveSec=1min" in guard_txt
        and playbooks_ok
    )
    if not storage_guard_ok:
        errs.append("runtime_guards.sh storage prune/mountpoint guard or 1min timer wiring failed")

    bad_restart: list[str] = []
    for cf in compose_files:
        yerrs: list[str] = []
        cdoc = strict_yaml_load(cf.read_text(encoding="utf-8"), cf.name, yerrs)
        errs.extend(yerrs)
        svcs = (cdoc or {}).get("services") if isinstance(cdoc, dict) else {}
        for sname, sbody in (svcs or {}).items() if isinstance(svcs, dict) else ():
            if sname.startswith("init-") or sname.endswith("-init") or "migrator" in sname:
                continue
            rst = str((sbody or {}).get("restart") or "") if isinstance(sbody, dict) else ""
            if rst not in {"always", "unless-stopped"}:
                bad_restart.append(f"{cf.parent.name}:{sname}={rst!r}")
    if bad_restart:
        errs.append(f"non-oneshot services missing restart policy: {bad_restart}")

    py = probe_python_monitoring_modules(
        runner_py, root / "scripts" / "watchdog_report.py", alerts_yaml
    )
    if not py.get("ok"):
        errs.append(str(py.get("error") or "monitoring python probe failed"))
    fault_checks = py.get("fault_checks") or {}
    container_liveness_ok = (
        not bad_restart
        and "--check-systemd" in guard_txt
        and playbooks_ok
        and probe["snap_ok"]
        and bool(fault_checks.get("u102_disk") and fault_checks.get("u102_unit"))
    )
    if not container_liveness_ok:
        errs.append("runtime_guards -> alert_runner liveness telemetry or restart check failed")

    arp_sysctl_ok = (
        playbooks_ok
        and "--check-arp" not in guard_txt
        and _check_arp_sysctl_task(tasks_yml, errs)
    )
    if not arp_sysctl_ok:
        errs.append(
            "hosts/common/tasks.yml missing arp_ignore=1/arp_announce=2 sysctl "
            "or --check-arp still present"
        )

    return {
        "present": True,
        "storage_guard_ok": storage_guard_ok,
        "container_liveness_ok": container_liveness_ok,
        "arp_sysctl_ok": arp_sysctl_ok,
        "errors": errs,
    }
