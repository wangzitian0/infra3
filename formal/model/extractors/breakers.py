"""Stage 1 extractor for R-023 host storage guards, liveness telemetry, and ARP sysctl."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from formal.model.parsers import strict_yaml_load
from formal.model.probes import runtime_probes
from formal.model.probes.monitoring_probes import probe_python_monitoring_modules

__all__ = ["extract_circuit_breaker_facts"]

_GUARD_PROBE_CACHE: dict[tuple[str, str], dict[str, bool]] = {}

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
_PRUNE_SCAN_DIRS = ("hosts", "scripts", "services", "stacks", "modules", ".github")
_PRUNE_SCAN_SUFFIXES = frozenset({".sh", ".yml", ".yaml", ".tf"})
_PRUNE_CMD_RE = re.compile(r"\b(?:docker|podman)(?:\s+[a-z-]+)*\s+prune\b")
_SKIP_DIR_PARTS = frozenset({".git", ".venv", ".terraform", "__pycache__", ".pytest_cache"})


def _find_unauthorized_prune_commands(root: Path) -> list[str]:
    """Reject docker/podman prune outside runtime_guards.sh or missing image+until=72h filter."""
    violations: list[str] = []
    for sub in _PRUNE_SCAN_DIRS:
        base = root / sub
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file() or p.suffix not in _PRUNE_SCAN_SUFFIXES:
                continue
            rel = p.relative_to(root).as_posix()
            if any(part in _SKIP_DIR_PARTS for part in p.relative_to(root).parts):
                continue
            txt = p.read_text(encoding="utf-8", errors="ignore")
            for lineno, raw in enumerate(txt.splitlines(), 1):
                stripped = raw.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if not _PRUNE_CMD_RE.search(stripped):
                    continue
                if rel != "scripts/runtime_guards.sh":
                    violations.append(f"{rel}:{lineno}:unauthorized_prune")
                elif (
                    "docker image prune" not in stripped
                    or "--filter" not in stripped
                    or "until=72h" not in stripped
                ):
                    violations.append(f"{rel}:{lineno}:unfiltered_prune")
    return violations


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


def _is_disabled_when(when_val: Any) -> bool:
    if when_val is False:
        return True
    if isinstance(when_val, str) and when_val.strip().lower() == "false":
        return True
    if isinstance(when_val, list):
        return any(_is_disabled_when(item) for item in when_val)
    return False


def _iter_tasks(doc: Any) -> list[dict[str, Any]]:
    if not isinstance(doc, list):
        return []
    out: list[dict[str, Any]] = []
    for item in doc:
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("tasks"), list):
            out.extend(t for t in item["tasks"] if isinstance(t, dict))
        else:
            out.append(item)
    return out


def _playbook_imports_ok(root: Path, hosts: tuple[str, ...], errs: list[str]) -> bool:
    all_ok = True
    for h in hosts:
        pb = root / "hosts" / h / "playbook.yml"
        if not pb.is_file():
            all_ok = False
            continue
        yerrs: list[str] = []
        doc = strict_yaml_load(pb.read_text(encoding="utf-8"), f"{h}/playbook.yml", yerrs)
        errs.extend(yerrs)
        has_base_tasks = False
        has_guard_tasks = False
        for task in _iter_tasks(doc):
            if _is_disabled_when(task.get("when")):
                continue
            imp = task.get("ansible.builtin.import_tasks")
            if imp == "../common/tasks.yml":
                tvars = task.get("vars")
                reloads_only = isinstance(tvars, dict) and bool(
                    tvars.get("infra3_converge_reloads_phase")
                )
                if not reloads_only:
                    has_base_tasks = True
            elif imp == "../common/runtime_guards.yml":
                has_guard_tasks = True
        if not (has_base_tasks and has_guard_tasks):
            all_ok = False
    return all_ok


def _parse_guard_unit(guard_yml: Path, unit: str, errs: list[str]) -> tuple[str, str]:
    yerrs: list[str] = []
    doc = strict_yaml_load(guard_yml.read_text(encoding="utf-8"), "runtime_guards.yml", yerrs)
    errs.extend(yerrs)
    exec_start = ""
    timer_content = ""
    for task in _iter_tasks(doc):
        if _is_disabled_when(task.get("when")):
            continue
        copy_spec = task.get("ansible.builtin.copy")
        if not isinstance(copy_spec, dict):
            continue
        dest = copy_spec.get("dest")
        content = str(copy_spec.get("content") or "")
        if dest == f"/etc/systemd/system/{unit}.service":
            for raw in content.splitlines():
                line = raw.strip()
                if line.startswith("ExecStart="):
                    exec_start = line.split("=", 1)[1].strip()
        elif dest == f"/etc/systemd/system/{unit}.timer":
            timer_content = content
    return exec_start, timer_content


def _check_arp_sysctl_task(tasks_yml: Path, errs: list[str]) -> bool:
    yerrs: list[str] = []
    doc = strict_yaml_load(tasks_yml.read_text(encoding="utf-8"), "tasks.yml", yerrs)
    errs.extend(yerrs)
    if yerrs or not isinstance(doc, list):
        return False
    found_values: dict[str, str] | None = None
    reg_name = ""
    applies_sysctl = False
    stamp_tracks_arp = False
    tasks = _iter_tasks(doc)
    for task in tasks:
        if _is_disabled_when(task.get("when")):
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
            reg_name = str(task.get("register") or "").strip()
    if found_values is None or not reg_name:
        return False
    for task in tasks:
        when_val = task.get("when")
        if _is_disabled_when(when_val):
            continue
        cmd_spec = task.get("ansible.builtin.command")
        cmd_str = ""
        if isinstance(cmd_spec, dict):
            cmd_str = str(cmd_spec.get("cmd") or "").strip()
        elif isinstance(cmd_spec, str):
            cmd_str = cmd_spec.strip()
        if cmd_str == f"sysctl -p {_ARP_SYSCTL_PATH}":
            when_items = (
                when_val if isinstance(when_val, list) else ([when_val] if when_val else [])
            )
            if any(isinstance(w, str) and f"{reg_name}.changed" in w for w in when_items):
                applies_sysctl = True
        shell_spec = task.get("ansible.builtin.shell")
        if isinstance(shell_spec, str):
            for raw in shell_spec.splitlines():
                line = raw.strip()
                if line.startswith("#"):
                    continue
                if 'check_and_run sysctl "sysctl --system"' in line and _ARP_SYSCTL_PATH in line:
                    stamp_tracks_arp = True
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
    playbooks_ok = _playbook_imports_ok(root, _guard_hosts(root, facts), errs)
    if not playbooks_ok:
        errs.append(
            "not all managed hosts import base ../common/tasks.yml and ../common/runtime_guards.yml"
        )
    # The cleanup and the health report run as two units, so each check reads its own.
    exec_start, timer_content = _parse_guard_unit(guard_yml, "infra3-storage-guard", errs)
    report_start, _ = _parse_guard_unit(guard_yml, "infra3-runtime-guards", errs)
    exec_tokens = set(exec_start.split())

    probe_key = (hashlib.sha256(guard_sh.read_bytes()).hexdigest(), runtime_probes._probe_path())
    if probe_key not in _GUARD_PROBE_CACHE:
        _GUARD_PROBE_CACHE[probe_key] = dict(runtime_probes.probe_circuit_breaker_scripts(guard_sh))
    probe = dict(_GUARD_PROBE_CACHE[probe_key])
    bad_prunes = _find_unauthorized_prune_commands(root)
    if bad_prunes:
        errs.append(f"unauthorized or unfiltered prune commands: {bad_prunes}")
    storage_guard_ok = (
        probe["storage_prune_ok"]
        and probe["mount_ok"]
        and not bad_prunes
        and "--check-storage" in exec_tokens
        and "OnUnitActiveSec=1min" in timer_content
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
        and "--check-systemd" in report_start.split()
        and playbooks_ok
        and probe["systemd_ok"]
        and probe["snap_ok"]
        and bool(
            fault_checks.get("u102_disk")
            and fault_checks.get("u102_unit")
            and fault_checks.get("oom")
        )
    )
    if not container_liveness_ok:
        errs.append("runtime_guards -> alert_runner liveness telemetry or restart check failed")

    arp_sysctl_ok = (
        playbooks_ok
        and "--check-arp" not in {*exec_tokens, *report_start.split()}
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
