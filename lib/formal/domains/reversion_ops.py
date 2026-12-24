"""Rapid reversion SLA, cold-boot recovery, WORM backups, circuit breakers, and VM expansion."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml
import z3

from lib.formal.domains.capacity_ssot import _strip_hcl_comments
from lib.formal.registry import register_clauses, register_gate_b, register_predicate
from lib.formal.world import ClauseSpec, GateBFinding, RepoCheckContext, SymbolicWorld
from lib.ssot import machines_by_tier

_VM_RESOURCE_RE = re.compile(
    r'resource\s+"proxmox_virtual_environment_vm"\s+"([^"]+)"\s*\{'
)
_RUSTFS_IMAGE_RE = re.compile(r"rustfs(?:/rustfs)?:v?(\d+)\.(\d+)\.(\d+)", re.IGNORECASE)
_DOCKER_OVERLAY_RE = re.compile(r'["\']?storage-driver["\']?\s*[:=]\s*["\']?overlay["\']?(?!2)\b')
_TS_SHELL_INSTALL_RE = re.compile(
    r"\b(?:apt(?:-get)?\s+install[^\n]*(?:tailscale|tailscaled)"
    r"|curl[^\n]*tailscale\.com/install\.sh"
    r"|systemctl\s+(?:enable|start|restart)[^\n]*tailscaled"
    r"|tailscale\s+up\b)",
    re.IGNORECASE,
)
_PKG_MODULES = (
    "ansible.builtin.apt",
    "apt",
    "ansible.builtin.package",
    "package",
    "ansible.builtin.dnf",
    "dnf",
    "ansible.builtin.yum",
    "yum",
)
_SVC_MODULES = (
    "ansible.builtin.service",
    "service",
    "ansible.builtin.systemd",
    "systemd",
    "ansible.builtin.systemd_service",
    "systemd_service",
)
_SHELL_MODULES = (
    "ansible.builtin.shell",
    "shell",
    "ansible.builtin.command",
    "command",
)
_EXPECTED_BOOT_ORDER_TIERS = (
    ("net_gateway", "deploy_ctrl"),
    ("deploy_ctrl", "shared_data"),
    ("shared_data", "prod_app"),
    ("prod_app", "nonprod_app"),
    ("prod_app", "bot_sandbox"),
)

register_clauses(
    "R-002",
    (
        ClauseSpec(1, "live_probe", "V-M2-08"),
        ClauseSpec(2, "live_probe", "V-M2-08"),
        ClauseSpec(3, "live_probe", "V-M2-07"),
        ClauseSpec(4, "live_probe", "V-M2-08"),
    ),
)
register_clauses(
    "R-019",
    (
        ClauseSpec(1, "repo_ast", "V-M2-01"),
        ClauseSpec(2, "live_probe", "V-M2-10"),
        ClauseSpec(3, "live_probe", "V-M2-10"),
    ),
)
register_clauses(
    "R-021",
    (
        ClauseSpec(1, "live_probe", "V-M3-03"),
        ClauseSpec(2, "repo_ast", "V-M2-02"),
        ClauseSpec(3, "live_probe", "V-M3-03"),
        ClauseSpec(4, "repo_ast", "V-M2-01"),
    ),
)
register_clauses(
    "R-023",
    (
        ClauseSpec(1, "repo_ast", "V-M2-09"),
        ClauseSpec(2, "live_probe", "V-M2-09"),
        ClauseSpec(3, "live_probe", "V-M2-08"),
    ),
)
register_clauses(
    "R-024",
    (
        ClauseSpec(1, "repo_ast", "V-M2-02"),
        ClauseSpec(2, "repo_ast", "V-M2-02"),
        ClauseSpec(3, "live_probe", "V-M2-02"),
    ),
)


@register_predicate("r002_reversion_sla")
def r002_reversion_sla(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        w.bot_snapshot_rollback_sec <= w.bot_snapshot_rollback_max_sec,
        w.bot_memory_external_preserved,
        w.bot_memory_and_r2_versioned,
        w.staging_reset_sec <= w.staging_reset_max_sec,
        w.external_action_recall_window_sec >= w.external_action_recall_min_sec,
    )


@register_predicate("r019_cold_boot_self_healing")
def r019_cold_boot_self_healing(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        w.all_vms_onboot_and_ordered,
        w.openbao_boot_retries_until_wan,
        w.cold_boot_drill_cycles >= w.cold_boot_min_drill_cycles,
        w.cold_boot_ont_delay_cycles >= w.cold_boot_min_ont_delay_cycles,
    )


@register_predicate("r021_worm_backup_protection")
def r021_worm_backup_protection(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        w.prod_rpo_hours <= w.prod_rpo_max_hours,
        w.nonprod_rpo_hours <= w.nonprod_rpo_max_hours,
        w.keep_vms_dual_delete_protected,
        w.worm_lock_enabled,
        w.worm_retention_days >= w.worm_retention_min_days,
        z3.Not(w.worm_machine_token_can_delete),
        w.backup_mount_verified_before_write,
        w.rustfs_strict_on_dedicated_xfs,
        w.daily_backup_alert_hours <= w.daily_backup_alert_max_hours,
        w.weekly_backup_alert_hours <= w.weekly_backup_alert_max_hours,
        w.quarterly_restore_drill_days <= w.quarterly_restore_max_days,
    )


@register_predicate("r023_circuit_breakers")
def r023_circuit_breakers(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        w.storage_warn_pct < w.storage_halt_crawl_pct,
        w.storage_halt_crawl_pct <= w.thin_pool_max_pct,
        w.storage_watchdog_auto_halt,
        w.container_autostart_and_arp_check,
        w.l4_upstream_hard_quota_enforced,
        w.same_error_retry_limit >= 1,
        w.same_error_retry_limit <= w.same_error_breaker_max,
        w.stranger_egress_delay_sec >= w.external_action_recall_min_sec,
    )


@register_predicate("r024_zero_intrusion_vm_expansion")
def r024_zero_intrusion_vm_expansion(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        z3.Not(w.new_internal_vm_installs_tailscale),
        z3.Not(w.new_internal_vm_modifies_public_dns),
        z3.Not(w.bot_sandbox_installs_tailscale),
        w.internal_vm_single_control_via_gateway,
    )


def _strip_shell_comments(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def _extract_hcl_resource_blocks(raw_text: str) -> dict[str, str]:
    """Extract proxmox_virtual_environment_vm resource bodies keyed by resource label."""
    text = _strip_hcl_comments(raw_text)
    blocks: dict[str, str] = {}
    for m in _VM_RESOURCE_RE.finditer(text):
        label = m.group(1)
        depth = 1
        idx = m.end()
        in_str = False
        while idx < len(text) and depth > 0:
            ch = text[idx]
            if in_str:
                if ch == "\\" and idx + 1 < len(text):
                    idx += 2
                    continue
                if ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            idx += 1
        blocks[label] = text[m.end() : idx - 1] if depth == 0 else text[m.end() :]
    return blocks


def _iter_tasks(obj: Any) -> list[dict[str, Any]]:
    """Collect Ansible task mappings recursively across plays, blocks, and rescues."""
    tasks: list[dict[str, Any]] = []
    if isinstance(obj, list):
        for item in obj:
            tasks.extend(_iter_tasks(item))
    elif isinstance(obj, dict):
        for key in ("pre_tasks", "tasks", "post_tasks", "handlers", "block", "rescue", "always"):
            if key in obj:
                tasks.extend(_iter_tasks(obj[key]))
        if any(k in obj for k in (*_PKG_MODULES, *_SVC_MODULES, *_SHELL_MODULES)):
            tasks.append(obj)
    return tasks


def _names_include_tailscale(val: Any) -> bool:
    if isinstance(val, str):
        return "tailscale" in val.lower()
    if isinstance(val, list):
        return any("tailscale" in str(x).lower() for x in val)
    return False


def _yaml_installs_tailscale(path: Path) -> list[str]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return [f"{path.name}:unparseable_yaml"]
    hits: list[str] = []
    for task in _iter_tasks(data):
        for mod in _PKG_MODULES:
            args = task.get(mod)
            if isinstance(args, dict) and _names_include_tailscale(args.get("name")):
                state = str(args.get("state", "present")).lower()
                if state != "absent":
                    hits.append(f"{path.name}:{mod}(state={state})")
        for mod in _SVC_MODULES:
            args = task.get(mod)
            if isinstance(args, dict) and _names_include_tailscale(args.get("name")):
                state = str(args.get("state", "")).lower()
                enabled = args.get("enabled")
                if state in {"started", "restarted", "reloaded"} or enabled is True:
                    hits.append(f"{path.name}:{mod}(enabled={enabled},state={state})")
        for mod in _SHELL_MODULES:
            args = task.get(mod)
            cmd = args if isinstance(args, str) else (args or {}).get("cmd", "")
            if isinstance(cmd, str) and _TS_SHELL_INSTALL_RE.search(cmd):
                hits.append(f"{path.name}:{mod}(tailscale_cmd)")
    return hits


@register_gate_b("R-002")
def check_r002(ctx: RepoCheckContext) -> list[GateBFinding]:
    rev = ctx.priors["vendor_and_platform_priors"]["reversion_worm_and_circuit_breakers"]
    rb_ok = rev["bot_snapshot_rollback_max_sec"] <= 10
    sr_ok = rev["staging_reset_max_sec"] <= 180
    rc_ok = rev["external_action_recall_window_sec"] >= 600
    priors_ok = rb_ok and sr_ok and rc_ok
    findings = [
        GateBFinding(
            "PASS" if priors_ok else "FAIL",
            f"reversion SLA bounds: bot_rollback<={rev['bot_snapshot_rollback_max_sec']}s, "
            + f"staging_reset<={rev['staging_reset_max_sec']}s, "
            + f"recall>={rev['external_action_recall_window_sec']}s"
            if priors_ok
            else f"R-002 SLA priors out of bounds: rb={rb_ok} sr={sr_ok} rc={rc_ok}",
            gate="V-M2-08",
        )
    ]
    reset_script = ctx.root / "scripts" / "staging_reset.sh"
    if not reset_script.is_file():
        findings.append(
            GateBFinding(
                "PENDING",
                "scripts/staging_reset.sh not yet present for <=3m staging reset verification",
                gate="V-M2-07",
            )
        )
    else:
        findings.append(
            GateBFinding("PASS", "scripts/staging_reset.sh present", gate="V-M2-07")
        )
    return findings


@register_gate_b("R-019")
def check_r019(ctx: RepoCheckContext) -> list[GateBFinding]:
    machines = ctx.facts.get("machines") or {}
    errs: list[str] = []
    for name, spec in sorted(machines.items()):
        if not isinstance(spec, dict) or spec.get("external"):
            continue
        bo = spec.get("boot_order")
        if not isinstance(bo, int) or isinstance(bo, bool) or bo <= 0:
            errs.append(f"{name}: missing positive int boot_order")
    for earlier_tier, later_tier in _EXPECTED_BOOT_ORDER_TIERS:
        earlier = machines_by_tier(ctx.facts, earlier_tier)
        later = machines_by_tier(ctx.facts, later_tier)
        for u in earlier:
            for v in later:
                bo_u = machines[u].get("boot_order")
                bo_v = machines[v].get("boot_order")
                if not all(isinstance(x, int) and not isinstance(x, bool) for x in (bo_u, bo_v)):
                    continue
                if earlier_tier == "prod_app":
                    if bo_u > bo_v:
                        errs.append(f"boot_order violation: {u}({bo_u}) > {v}({bo_v})")
                elif bo_u >= bo_v:
                    errs.append(f"boot_order violation: {u}({bo_u}) >= {v}({bo_v})")
    findings = [
        GateBFinding(
            "PASS" if not errs else "FAIL",
            "all internal pool VMs declare monotonic boot_order from gateway00 to burst tiers"
            if not errs
            else f"boot_order violations: {errs}",
            gate="V-M2-01",
        )
    ]
    tf_files = sorted((ctx.root / "stacks" / "00-foundation").glob("*.tf"))
    if not tf_files:
        findings.append(
            GateBFinding(
                "PENDING",
                "stacks/00-foundation/*.tf not yet present to verify VM on_boot = true",
                gate="V-M2-10",
            )
        )
    else:
        bad_onboot: list[str] = []
        found_vm = False
        for tf in tf_files:
            for label, body in _extract_hcl_resource_blocks(tf.read_text(encoding="utf-8")).items():
                found_vm = True
                if not re.search(r"\bon_boot\s*=\s*true\b", body):
                    bad_onboot.append(f"{tf.name}:{label}:missing_on_boot_true")
        if not found_vm:
            bad_onboot.append("no proxmox_virtual_environment_vm resource found")
        findings.append(
            GateBFinding(
                "PASS" if not bad_onboot else "FAIL",
                "all OpenTofu pool VM resources explicitly set on_boot = true"
                if not bad_onboot
                else f"R-019 on_boot violations: {bad_onboot}",
                gate="V-M2-10",
            )
        )
    return findings


@register_gate_b("R-021")
def check_r021(ctx: RepoCheckContext) -> list[GateBFinding]:
    rev = ctx.priors["vendor_and_platform_priors"]["reversion_worm_and_circuit_breakers"]
    cap = ctx.facts.get("capacity") or {}
    backup_gib = cap.get("host_backup_disk_gib")
    machines = ctx.facts.get("machines") or {}
    errs: list[str] = []
    if (
        not isinstance(backup_gib, int)
        or isinstance(backup_gib, bool)
        or backup_gib < rev["min_backup_disk_gib"]
    ):
        errs.append(f"host_backup_disk_gib={backup_gib} < {rev['min_backup_disk_gib']}")
    for name, spec in sorted(machines.items()):
        if not isinstance(spec, dict):
            continue
        if not isinstance(spec.get("keep"), bool):
            errs.append(f"{name}: missing boolean keep flag")
    for tier in ("deploy_ctrl", "shared_data", "prod_app", "external_vps"):
        for name in machines_by_tier(ctx.facts, tier):
            if machines[name].get("keep") is not True:
                errs.append(f"{name} ({tier}) must declare keep: true")
    for tier in ("net_gateway", "nonprod_app", "bot_sandbox"):
        for name in machines_by_tier(ctx.facts, tier):
            if machines[name].get("keep") is not False:
                errs.append(f"{name} ({tier}) must declare keep: false")
    # Scan compose/host configs for forbidden RustFS < 1.0.7 or legacy overlay driver.
    min_ver = (rev["rustfs_min_major"], 0, rev["rustfs_min_patch"])
    for sub in ("services", "hosts"):
        base = ctx.root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file() or p.suffix not in {".yml", ".yaml", ".json", ".toml"}:
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for m in _RUSTFS_IMAGE_RE.finditer(text):
                ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
                if ver < min_ver:
                    errs.append(f"{p.relative_to(ctx.root).as_posix()}:rustfs<{min_ver} ({ver})")
            cleaned = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
            if _DOCKER_OVERLAY_RE.search(cleaned):
                errs.append(f"{p.relative_to(ctx.root).as_posix()}:legacy_docker_overlay_driver")
    findings = [
        GateBFinding(
            "PASS" if not errs else "FAIL",
            f"keep flags verified, host_backup_disk_gib={backup_gib}, "
            + "no RustFS<1.0.7 or legacy overlay driver found"
            if not errs
            else f"R-021 violations: {errs}",
            gate="V-M2-01",
        )
    ]

    tf_files = sorted((ctx.root / "stacks" / "00-foundation").glob("*.tf"))
    if not tf_files:
        findings.append(
            GateBFinding(
                "PENDING",
                "stacks/00-foundation/*.tf not yet present to verify persistent VM delete locks",
                gate="V-M2-02",
            )
        )
    else:
        bad_tf: list[str] = []
        found_persistent = False
        for tf in tf_files:
            blocks = _extract_hcl_resource_blocks(tf.read_text(encoding="utf-8"))
            if "persistent" in blocks:
                found_persistent = True
                body = blocks["persistent"]
                if not re.search(r"\bprotection\s*=\s*true\b", body):
                    bad_tf.append(f"{tf.name}:persistent:missing_protection_true")
                if not re.search(r"\bprevent_destroy\s*=\s*true\b", body):
                    bad_tf.append(f"{tf.name}:persistent:missing_prevent_destroy_true")
        if not found_persistent:
            bad_tf.append("missing persistent proxmox_virtual_environment_vm resource")
        findings.append(
            GateBFinding(
                "PASS" if not bad_tf else "FAIL",
                "persistent VM resource locks protection=true and prevent_destroy=true"
                if not bad_tf
                else f"R-021 persistent VM delete-lock violations: {bad_tf}",
                gate="V-M2-02",
            )
        )
    return findings


@register_gate_b("R-023")
def check_r023(ctx: RepoCheckContext) -> list[GateBFinding]:
    rev = ctx.priors["vendor_and_platform_priors"]["reversion_worm_and_circuit_breakers"]
    pool_max = ctx.priors["vendor_and_platform_priors"]["proxmox_memory_and_lvm_thin"][
        "thin_pool_max_pct"
    ]
    warn = rev["storage_warn_pct"]
    halt = rev["storage_halt_crawl_pct"]
    breaker = rev["same_error_retry_breaker_limit"]
    recall = rev["external_action_recall_window_sec"]
    ok = warn < halt <= pool_max and 1 <= breaker <= 3 and recall >= 600
    detail = (
        f"circuit breakers: warn={warn}% < halt={halt}% <= pool_max={pool_max}%, "
        + f"retry_breaker={breaker}, recall={recall}s"
        if ok
        else f"R-023 threshold breach: warn={warn} halt={halt} pool_max={pool_max} "
        + f"breaker={breaker} recall={recall}"
    )
    return [GateBFinding("PASS" if ok else "FAIL", detail, gate="V-M2-09")]


@register_gate_b("R-024")
def check_r024(ctx: RepoCheckContext) -> list[GateBFinding]:
    ts_p = ctx.priors["vendor_and_platform_priors"]["tailscale_free_plan"]
    hits: list[str] = []
    for sub in ("hosts/ubuntu102", "hosts/common", "scripts"):
        base = ctx.root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(ctx.root).as_posix()
            if p.suffix in {".yml", ".yaml"}:
                hits.extend(f"{rel}->{h}" for h in _yaml_installs_tailscale(p))
            elif p.suffix == ".sh":
                try:
                    active = _strip_shell_comments(p.read_text(encoding="utf-8"))
                except UnicodeDecodeError:
                    continue
                if _TS_SHELL_INSTALL_RE.search(active):
                    hits.append(f"{rel}:shell_tailscale_install_or_start")
    ok = not hits and ts_p["max_rescue_mgmt_nodes"] <= 3
    detail = (
        "zero Tailscale installs/enables in ubuntu102, common, or scripts; "
        + f"max_rescue_mgmt_nodes={ts_p['max_rescue_mgmt_nodes']}<=3"
        if ok
        else f"R-024 violations: hits={hits} max_nodes={ts_p['max_rescue_mgmt_nodes']}"
    )
    return [GateBFinding("PASS" if ok else "FAIL", detail, gate="V-M2-02")]
