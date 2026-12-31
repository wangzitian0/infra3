"""Stage 1 extractors over ansible_pull_run.sh and hosts/*/playbook.yml."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path
from typing import Any

from dotenv import dotenv_values

from formal.engine.paths import REPO_ROOT
from formal.model.parsers import strict_yaml_load, yaml_installs_tailscale
from formal.model.probes.runtime_probes import probe_openbao_unseal_behavior
from lib.hygiene import _COPY_MODULES, _SVC_MODULES, iter_ansible_tasks


def extract_ansible_pull_script_errors(root: Path) -> list[str]:
    """Verify required scripts/ansible_pull_run.sh exists (behavior covered by pytest)."""
    script = root / "scripts" / "ansible_pull_run.sh"
    if not (root == REPO_ROOT or (root / "scripts").is_dir()):
        return []
    if not script.is_file():
        return ["missing required scripts/ansible_pull_run.sh"]
    return []


_UNSEAL_SERVICE_NAMES = frozenset({"infra3-openbao-unseal", "infra3-openbao-unseal.service"})
_TRUTHY_ENABLED = frozenset({"true", "yes", "1"})
_FALSY_BOOL = frozenset({"false", "no", "0"})


def _load_dokploy_unseal_playbook(
    root: Path,
) -> tuple[str, Any | None, str]:
    pb = root / "hosts" / "dokploy00" / "playbook.yml"
    if not pb.is_file():
        return "PENDING", None, "hosts/dokploy00/playbook.yml missing for OpenBao unseal check"
    errs: list[str] = []
    try:
        data = strict_yaml_load(pb.read_text(encoding="utf-8"), pb.name, errs)
    except Exception as exc:
        return "FAIL", None, f"invalid dokploy00 playbook YAML: {exc}"
    if errs:
        return "FAIL", None, str(errs)
    return "OK", data, ""


def extract_dokploy_unseal_timers(root: Path) -> dict[str, int] | None:
    """Return parsed integer unseal timer settings from dokploy00 playbook, or None if absent."""
    status, data, _detail = _load_dokploy_unseal_playbook(root)
    if status != "OK":
        return None
    copy_tasks: list[dict[str, Any]] = []
    for task in iter_ansible_tasks(data):
        for mod in _COPY_MODULES & set(task):
            args = task.get(mod)
            if isinstance(args, dict) and str(args.get("dest") or "") == "/etc/openbao/unseal.env":
                copy_tasks.append(args)
    if len(copy_tasks) != 1 or not isinstance(copy_tasks[0].get("content"), str):
        return None
    env_vals = dotenv_values(stream=io.StringIO(copy_tasks[0]["content"]))
    parsed: dict[str, int] = {}
    for key in (
        "UNSEAL_WAN_PROBE_INTERVAL_SEC",
        "UNSEAL_BACKOFF_INITIAL_SEC",
        "UNSEAL_BACKOFF_MULTIPLIER",
        "UNSEAL_BACKOFF_CAP_SEC",
    ):
        raw = env_vals.get(key)
        if raw is None:
            continue
        try:
            parsed[key] = int(str(raw).strip())
        except ValueError:
            continue
    return parsed


def extract_dokploy_unseal_fact(
    root: Path, op_quota: dict[str, Any] | None = None
) -> tuple[str, str]:
    """Verify dokploy00 declares enabled infra3-openbao-unseal service and valid unseal.env."""
    status, data, detail = _load_dokploy_unseal_playbook(root)
    if status != "OK":
        return status, detail

    svc_tasks: list[dict[str, Any]] = []
    copy_tasks: list[dict[str, Any]] = []
    for task in iter_ansible_tasks(data):
        for mod in _SVC_MODULES & set(task):
            args = task.get(mod)
            if isinstance(args, dict) and str(args.get("name") or "") in _UNSEAL_SERVICE_NAMES:
                svc_tasks.append({"args": args, "when": task.get("when")})
        for mod in _COPY_MODULES & set(task):
            args = task.get(mod)
            if isinstance(args, dict) and str(args.get("dest") or "") == "/etc/openbao/unseal.env":
                copy_tasks.append({"args": args, "when": task.get("when")})

    if not svc_tasks and not copy_tasks:
        return "PENDING", "dokploy00 OpenBao unseal unit not yet declared in playbook"
    if len(svc_tasks) < 1 or len(copy_tasks) != 1:
        return (
            "FAIL",
            f"dokploy00 playbook must declare at least 1 infra3-openbao-unseal service "
            f"(got {len(svc_tasks)}) and exactly 1 /etc/openbao/unseal.env copy task "
            f"(got {len(copy_tasks)})",
        )
    copy_entry = copy_tasks[0]
    if copy_entry["when"] is False:
        return "FAIL", "dokploy00 OpenBao unseal task must not be disabled with when: false"
    force_val = copy_entry["args"].get("force")
    if force_val is False or (
        isinstance(force_val, str) and force_val.strip().lower() in _FALSY_BOOL
    ):
        return (
            "FAIL",
            "dokploy00 /etc/openbao/unseal.env copy task must not set force: false",
        )
    has_enabled_svc = False
    for svc_entry in svc_tasks:
        if svc_entry["when"] is False:
            return "FAIL", "dokploy00 OpenBao unseal task must not be disabled with when: false"
        sargs = svc_entry["args"]
        en = sargs.get("enabled")
        svc_enabled_true = en is True or (
            isinstance(en, str) and en.strip().lower() in _TRUTHY_ENABLED
        )
        svc_enabled_false = en is False or (
            isinstance(en, str) and en.strip().lower() in _FALSY_BOOL
        )
        masked = sargs.get("masked")
        svc_masked = masked is True or (
            isinstance(masked, str) and masked.strip().lower() in _TRUTHY_ENABLED
        )
        svc_state = str(sargs.get("state") or "").strip().lower()
        if svc_enabled_false or svc_masked or svc_state == "stopped":
            return (
                "FAIL",
                "dokploy00 infra3-openbao-unseal must be enabled, unmasked, and not stopped",
            )
        if svc_enabled_true:
            has_enabled_svc = True
    if not has_enabled_svc:
        return (
            "FAIL",
            "dokploy00 infra3-openbao-unseal service must include an enabled task",
        )
    unseal_env_content = copy_entry["args"].get("content")
    if not isinstance(unseal_env_content, str):
        return "FAIL", "dokploy00 /etc/openbao/unseal.env copy task must define string content"

    env_vals = dotenv_values(stream=io.StringIO(unseal_env_content))
    del op_quota
    domain_mins = {
        "UNSEAL_WAN_PROBE_INTERVAL_SEC": 0,
        "UNSEAL_BACKOFF_INITIAL_SEC": 1,
        "UNSEAL_BACKOFF_MULTIPLIER": 1,
        "UNSEAL_BACKOFF_CAP_SEC": 1,
    }
    bad: list[str] = []
    for key, min_domain in domain_mins.items():
        raw = env_vals.get(key)
        if raw is None:
            bad.append(f"missing {key}")
            continue
        try:
            parsed = int(str(raw).strip())
        except ValueError:
            bad.append(f"non-integer {key}={raw!r}")
            continue
        if parsed < min_domain:
            bad.append(f"{key}={parsed} < {min_domain}")
    if bad:
        return "FAIL", f"dokploy00 unseal.env schema violations: {', '.join(bad)}"
    return "PASS", "dokploy00 OpenBao unseal service and unseal.env parameters extracted"


def _load_playbook_tasks(pb: Path, host: str, errs: list[str]) -> list[dict[str, Any]] | None:
    perrs: list[str] = []
    try:
        data = strict_yaml_load(pb.read_text(encoding="utf-8"), pb.name, perrs)
    except Exception as exc:
        errs.append(f"hosts/{host}/playbook.yml: invalid YAML: {exc}")
        return None
    if perrs:
        errs.extend(f"hosts/{host}/playbook.yml:{e}" for e in perrs)
        return None
    return list(iter_ansible_tasks(data))


def extract_host_backup_timer_errors(root: Path) -> list[str]:
    """Verify dokploy00 Raft snapshot timer, source-host exports, and storage_backup timer."""
    hosts_dir = root / "hosts"
    req_pbs = ("dokploy00", "data00", "prod00", "ubuntu100")
    if root != REPO_ROOT and not all((hosts_dir / h / "playbook.yml").is_file() for h in req_pbs):
        return []
    errs: list[str] = []

    # 1. dokploy00 keeps its OpenBao Raft snapshot timer with mandatory bao agent pre-steps.
    dk_pb = hosts_dir / "dokploy00" / "playbook.yml"
    if not dk_pb.is_file():
        errs.append("missing hosts/dokploy00/playbook.yml for backup timer check")
    elif (tasks := _load_playbook_tasks(dk_pb, "dokploy00", errs)) is not None:
        svc_bodies: list[str] = []
        timer_bodies: list[str] = []
        enabled_ok = False
        for task in tasks:
            for mod in _COPY_MODULES & set(task):
                args = task.get(mod)
                if not isinstance(args, dict):
                    continue
                dest, content = str(args.get("dest") or ""), args.get("content")
                if dest == "/etc/systemd/system/infra3-backup-verify.service":
                    if task.get("when") is False or not isinstance(content, str):
                        errs.append("hosts/dokploy00: invalid infra3-backup-verify.service task")
                    else:
                        svc_bodies.append(content)
                elif dest == "/etc/systemd/system/infra3-backup-verify.timer":
                    if task.get("when") is False or not isinstance(content, str):
                        errs.append("hosts/dokploy00: invalid infra3-backup-verify.timer task")
                    else:
                        timer_bodies.append(content)
            for mod in _SVC_MODULES & set(task):
                args = task.get(mod)
                if not isinstance(args, dict):
                    continue
                name = str(args.get("name") or "")
                loop = task.get("loop") or []
                targets_timer = name == "infra3-backup-verify.timer" or (
                    "item" in name and "infra3-backup-verify.timer" in loop
                )
                if not targets_timer:
                    continue
                if task.get("when") is False:
                    errs.append("hosts/dokploy00: backup timer task disabled with when: false")
                    continue
                en, masked = args.get("enabled"), args.get("masked")
                is_true = en is True or (
                    isinstance(en, str) and en.strip().lower() in _TRUTHY_ENABLED
                )
                is_false = en is False or (
                    isinstance(en, str) and en.strip().lower() in _FALSY_BOOL
                )
                is_masked = masked is True or (
                    isinstance(masked, str) and masked.strip().lower() in _TRUTHY_ENABLED
                )
                state = str(args.get("state") or "").strip().lower()
                if is_false or is_masked or state == "stopped":
                    errs.append(
                        "hosts/dokploy00: infra3-backup-verify.timer disabled/masked/stopped"
                    )
                elif is_true:
                    enabled_ok = True
        if len(svc_bodies) != 1:
            errs.append(
                f"hosts/dokploy00: expected 1 infra3-backup-verify.service (got {len(svc_bodies)})"
            )
        else:
            sbody = svc_bodies[0]
            if "/usr/local/sbin/infra3-openbao-snapshot run" not in sbody:
                errs.append("hosts/dokploy00: service missing infra3-openbao-snapshot run")
            if "EnvironmentFile=-" in sbody:
                errs.append("hosts/dokploy00: service must not use optional EnvironmentFile=-")
            if "bao agent" not in sbody:
                errs.append("hosts/dokploy00: service missing bao agent ExecStartPre")
        if len(timer_bodies) != 1:
            errs.append(
                f"hosts/dokploy00: expected 1 infra3-backup-verify.timer (got {len(timer_bodies)})"
            )
        elif "OnCalendar=*-*-* 01:40:00 UTC" not in timer_bodies[0]:
            errs.append("hosts/dokploy00: timer missing OnCalendar=*-*-* 01:40:00 UTC")
        if not enabled_ok:
            errs.append("hosts/dokploy00: infra3-backup-verify.timer not enabled")

    # 2. Retired #240 hosts must not install backup_and_verify.sh or enable the old timer;
    #    data00 and prod00 must expose hardened infra3-export ForceCommand SSH drop-ins.
    for host in ("data00", "prod00", "ubuntu100"):
        pb = hosts_dir / host / "playbook.yml"
        if not pb.is_file():
            errs.append(f"missing hosts/{host}/playbook.yml for backup timer check")
            continue
        raw = pb.read_text(encoding="utf-8")
        if "backup_and_verify.sh" in raw:
            errs.append(f"hosts/{host}: still references retired backup_and_verify.sh")
        tasks = _load_playbook_tasks(pb, host, errs)
        if tasks is None:
            continue
        has_export_sshd = False
        for task in tasks:
            for mod in _COPY_MODULES & set(task):
                args = task.get(mod)
                is_sshd = (
                    isinstance(args, dict)
                    and str(args.get("dest") or "")
                    == "/etc/ssh/sshd_config.d/60-infra3-export.conf"
                )
                if is_sshd:
                    content = args.get("content")
                    if (
                        task.get("when") is not False
                        and isinstance(content, str)
                        and "ForceCommand" in content
                    ):
                        has_export_sshd = True
            for mod in _SVC_MODULES & set(task):
                args = task.get(mod)
                if not isinstance(args, dict):
                    continue
                name = str(args.get("name") or "")
                loop = task.get("loop") or []
                targets_timer = name == "infra3-backup-verify.timer" or (
                    "item" in name and "infra3-backup-verify.timer" in loop
                )
                if targets_timer:
                    en = args.get("enabled")
                    state = str(args.get("state") or "").strip().lower()
                    is_true = en is True or (
                        isinstance(en, str) and en.strip().lower() in _TRUTHY_ENABLED
                    )
                    if is_true or state == "started":
                        errs.append(
                            f"hosts/{host}: retired infra3-backup-verify.timer must not be enabled"
                        )
        if host in ("data00", "prod00") and not has_export_sshd:
            errs.append(
                f"hosts/{host}: missing hardened 60-infra3-export.conf ForceCommand drop-in"
            )

    # 3. storage_backup.sh must define the daily pull-based timer and wired run bound.
    sb_sh = root / "scripts" / "storage_backup.sh"
    if not sb_sh.is_file():
        errs.append("missing scripts/storage_backup.sh")
    else:
        sb_raw = sb_sh.read_text(encoding="utf-8")
        has_timeout = any(
            "TimeoutStartSec=%sh" in line and '"$PROD_BACKUP_MAX_RUN_HOURS"' in line
            for line in sb_raw.splitlines()
        )
        if "OnCalendar=daily" not in sb_raw or not has_timeout:
            errs.append(
                "scripts/storage_backup.sh: missing OnCalendar=daily or "
                "wired PROD_BACKUP_MAX_RUN_HOURS TimeoutStartSec"
            )
    return errs


def extract_non_gw_tailscale_hits(root: Path, gw_names: set[str]) -> list[str]:
    """Check declarative host YAML package/service tasks for Tailscale outside net_gateway."""
    hosts_root = root / "hosts"
    if not hosts_root.is_dir():
        return []
    hits: list[str] = []
    for base in sorted(hosts_root.iterdir()):
        if not base.is_dir() or base.name in gw_names:
            continue
        for p in sorted(base.rglob("*")):
            if p.is_file() and p.suffix in {".yml", ".yaml"}:
                rel = p.relative_to(root).as_posix()
                hits.extend(f"{rel}->{h}" for h in yaml_installs_tailscale(p))
    return hits


_UNSEAL_PROBE_CACHE: dict[str, list[str]] = {}


def extract_openbao_retry_loop_errors(root: Path) -> list[str]:
    """Verify scripts/openbao_unseal.sh retries unboundedly behind a WAN probe before op read."""
    script_path = root / "scripts" / "openbao_unseal.sh"
    if not script_path.is_file():
        return ["missing scripts/openbao_unseal.sh"]
    errs: list[str] = []
    dk_status, dk_detail = extract_dokploy_unseal_fact(root)
    if dk_status != "PASS":
        errs.append(f"dokploy_unseal_fact={dk_status}:{dk_detail}")
    digest = hashlib.sha256(script_path.read_bytes()).hexdigest()
    if digest not in _UNSEAL_PROBE_CACHE:
        _UNSEAL_PROBE_CACHE[digest] = probe_openbao_unseal_behavior(script_path)
    errs.extend(_UNSEAL_PROBE_CACHE[digest])
    return errs
