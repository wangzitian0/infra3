"""Stage 1 behavioral extractor for R-023 storage watchdogs and L4 circuit breakers."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from lib.formal.domains.monitoring import probe_python_monitoring_modules
from lib.formal.parsers import strict_yaml_load

__all__ = ["extract_circuit_breaker_facts"]

_FALLBACK_GUARD_HOSTS = (
    "gateway00",
    "dokploy00",
    "data00",
    "prod00",
    "ubuntu100",
    "ubuntu102",
)


def _guard_hosts(root: Path) -> tuple[str, ...]:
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


def _run_cmd(
    cmd: list[str], *, timeout: int = 15, check: bool = False, **kw: Any
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=check, timeout=timeout, **kw)


def extract_circuit_breaker_facts(root: Path) -> dict[str, Any]:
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
        for h in _guard_hosts(root)
    )
    if not playbooks_ok:
        errs.append("not all managed hosts import ../common/runtime_guards.yml")

    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        halt_flag = tdir / "halt.flag"
        r_hi = _run_cmd(
            ["bash", str(guard_sh), "--check-storage", "--mock-pct", "90", "--halt-flag",
             str(halt_flag)]
        )
        created = r_hi.returncode == 0 and halt_flag.is_file()
        r_lo = _run_cmd(
            ["bash", str(guard_sh), "--check-storage", "--mock-pct", "40", "--halt-flag",
             str(halt_flag)]
        )
        storage_halt_ok = (
            created
            and r_lo.returncode == 0
            and not halt_flag.exists()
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
        neigh = tdir / "neigh.txt"
        neigh.write_text(
            "198.51.100.10 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n"
            "198.51.100.10 dev eth0 lladdr aa:bb:cc:dd:ee:02 STALE\n",
            encoding="utf-8",
        )
        r_arp = _run_cmd(["bash", str(guard_sh), "--check-arp", "--neigh-file", str(neigh)])
        arp_ok = r_arp.returncode == 0 and "ARP_CONFLICTS=1" in r_arp.stdout
        autostart_arp_ok = (
            not bad_restart and arp_ok and "--check-arp" in guard_txt and playbooks_ok
        )
        if bad_restart:
            errs.append(f"non-oneshot services missing restart policy: {bad_restart}")
        if not arp_ok:
            errs.append("runtime_guards.sh failed ARP conflict detection")

        g_state = tdir / "guardian.json"
        for _ in range(3):
            _run_cmd([
                sys.executable, str(guardian_py), "--state-file", str(g_state),
                "record-error", "--task", "t", "--error", "boom",
            ])
        snap_file = tdir / "snap.json"
        r_snap = _run_cmd([
            "bash", str(guard_sh), "--mock-pct", "20", "--no-backup",
            "--guardian-state-file", str(g_state), "--snapshot-out", str(snap_file),
        ])
        snap_ok = (
            r_snap.returncode == 0
            and snap_file.is_file()
            and json.loads(snap_file.read_text(encoding="utf-8")).get("open_breakers") == 1
        )
        py = probe_python_monitoring_modules(
            runner_py, root / "scripts" / "watchdog_report.py", alerts_yaml
        )
        if not py.get("ok"):
            errs.append(str(py.get("error") or "monitoring python probe failed"))
        breaker_paging_ok = snap_ok and bool((py.get("fault_checks") or {}).get("breaker"))
        if not breaker_paging_ok:
            errs.append("bot_os_guardian -> runtime_guards -> alert_runner breaker paging failed")

    return {
        "present": True,
        "storage_halt_ok": storage_halt_ok,
        "autostart_arp_ok": autostart_arp_ok,
        "breaker_paging_ok": breaker_paging_ok,
        "errors": errs,
    }
