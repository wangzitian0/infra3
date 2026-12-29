"""Stage 1 extractor for R-023 storage watchdogs and L4 circuit breakers."""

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


def extract_circuit_breaker_facts(
    root: Path, *, facts: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Verify R-023 runtime guards, compose restart policies, and breaker paging behavior."""
    guard_sh = root / "scripts" / "runtime_guards.sh"
    guard_yml = root / "hosts" / "common" / "runtime_guards.yml"
    guardian_py = root / "scripts" / "bot_os_guardian.py"
    runner_py = root / "services" / "otlp" / "alert_runner.py"
    alerts_yaml = root / "services" / "homer" / "alerts.yaml"
    compose_files = (
        sorted((root / "services").glob("*/compose.yaml")) if (root / "services").is_dir() else []
    )
    if not compose_files or not all(
        p.is_file() for p in (guard_sh, guard_yml, guardian_py, runner_py, alerts_yaml)
    ):
        return {"present": False}

    errs: list[str] = []
    guard_txt = guard_yml.read_text(encoding="utf-8")
    playbooks_ok = all(
        (root / "hosts" / h / "playbook.yml").is_file()
        and "../common/runtime_guards.yml"
        in (root / "hosts" / h / "playbook.yml").read_text(encoding="utf-8")
        for h in _guard_hosts(root, facts)
    )
    if not playbooks_ok:
        errs.append("not all managed hosts import ../common/runtime_guards.yml")

    probe = probe_circuit_breaker_scripts(guard_sh, guardian_py)
    storage_halt_ok = (
        probe["storage_toggle_ok"]
        and "--check-storage" in guard_txt
        and "OnUnitActiveSec=1min" in guard_txt
        and playbooks_ok
    )
    if not storage_halt_ok:
        errs.append("runtime_guards.sh storage halt toggle or 1min timer wiring failed")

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
    autostart_arp_ok = (
        not bad_restart and probe["arp_ok"] and "--check-arp" in guard_txt and playbooks_ok
    )
    if bad_restart:
        errs.append(f"non-oneshot services missing restart policy: {bad_restart}")
    if not probe["arp_ok"]:
        errs.append("runtime_guards.sh failed ARP conflict detection")

    py = probe_python_monitoring_modules(
        runner_py, root / "scripts" / "watchdog_report.py", alerts_yaml
    )
    if not py.get("ok"):
        errs.append(str(py.get("error") or "monitoring python probe failed"))
    breaker_paging_ok = probe["snap_ok"] and bool((py.get("fault_checks") or {}).get("breaker"))
    if not breaker_paging_ok:
        errs.append("bot_os_guardian -> runtime_guards -> alert_runner breaker paging failed")

    return {
        "present": True,
        "storage_halt_ok": storage_halt_ok,
        "autostart_arp_ok": autostart_arp_ok,
        "breaker_paging_ok": breaker_paging_ok,
        "errors": errs,
    }
