"""Rapid reversion SLA, cold-boot recovery, WORM backups, circuit breakers, and VM expansion."""

from __future__ import annotations

import re
from pathlib import Path

import z3

from lib.formal.domains._parsers import (
    extract_hcl_vm_blocks,
    shell_installs_tailscale,
    yaml_installs_tailscale,
)
from lib.formal.registry import register_clauses, register_gate_b, register_predicate
from lib.formal.world import ClauseSpec, GateBFinding, RepoCheckContext, SymbolicWorld
from lib.ssot import machines_by_tier

_RUSTFS_TAG_RE = re.compile(r"rustfs(?:/rustfs)?:([^\s\"',\]}]+)", re.IGNORECASE)
_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
_DOCKER_OVERLAY_RE = re.compile(
    r'(?:["\']?storage[-_]driver["\']?\s*[:=]\s*|--storage-driver(?:=|\s+))'
    r'["\']?overlay(?=["\']|\s|,|}|$)',
    re.IGNORECASE,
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
    tf_files = sorted((ctx.root / "stacks" / "00-foundation").rglob("*.tf"))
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
            blocks, dups = extract_hcl_vm_blocks(tf.read_text(encoding="utf-8"))
            if dups:
                bad_onboot.append(f"{tf.name}:duplicate_vm_labels:{dups}")
            for label, body in blocks:
                found_vm = True
                if not re.search(r"\bon_boot\s*=\s*true\b", body) or re.search(
                    r"\bon_boot\s*=\s*false\b", body
                ):
                    bad_onboot.append(f"{tf.name}:{label}:invalid_on_boot")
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
    min_ver = (rev["rustfs_min_major"], 0, rev["rustfs_min_patch"])
    if rev["min_backup_disk_gib"] < 200:
        errs.append(f"prior min_backup_disk_gib={rev['min_backup_disk_gib']} < 200")
    if rev["worm_retention_min_days"] < 30:
        errs.append(f"prior worm_retention_min_days={rev['worm_retention_min_days']} < 30")
    if rev["quarterly_restore_drill_max_days"] > 90:
        errs.append(
            f"prior quarterly_restore_drill_max_days={rev['quarterly_restore_drill_max_days']} > 90"
        )
    if rev["prod_rpo_max_hours"] > 24 or rev["nonprod_rpo_max_hours"] > 168:
        errs.append("prior RPO exceeds law bounds (prod<=24h, nonprod<=168h)")
    if min_ver < (1, 0, 7):
        errs.append(f"prior rustfs min_ver={min_ver} < (1, 0, 7)")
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
            cleaned = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
            rel = p.relative_to(ctx.root).as_posix()
            for m in _RUSTFS_TAG_RE.finditer(cleaned):
                tag = m.group(1)
                sm = _SEMVER_RE.match(tag)
                if not sm:
                    errs.append(f"{rel}:unpinned_or_prerelease_rustfs_tag({tag})")
                else:
                    ver = (int(sm.group(1)), int(sm.group(2)), int(sm.group(3)))
                    if ver < min_ver:
                        errs.append(f"{rel}:rustfs<{min_ver} ({ver})")
            if _DOCKER_OVERLAY_RE.search(cleaned):
                errs.append(f"{rel}:legacy_docker_overlay_driver")
    min_ver_s = ".".join(str(x) for x in min_ver)
    findings = [
        GateBFinding(
            "PASS" if not errs else "FAIL",
            f"keep flags verified, host_backup_disk_gib={backup_gib}, "
            + f"no RustFS<{min_ver_s} or legacy overlay driver found"
            if not errs
            else f"R-021 violations: {errs}",
            gate="V-M2-01",
        )
    ]

    tf_files = sorted((ctx.root / "stacks" / "00-foundation").rglob("*.tf"))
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
            blocks, dups = extract_hcl_vm_blocks(tf.read_text(encoding="utf-8"))
            if dups:
                bad_tf.append(f"{tf.name}:duplicate_vm_labels:{dups}")
            for label, body in blocks:
                if label == "disposable":
                    continue
                found_persistent = True
                if not re.search(r"\bprotection\s*=\s*true\b", body) or re.search(
                    r"\bprotection\s*=\s*false\b", body
                ):
                    bad_tf.append(f"{tf.name}:{label}:invalid_protection")
                if not re.search(r"\bprevent_destroy\s*=\s*true\b", body) or re.search(
                    r"\bprevent_destroy\s*=\s*false\b", body
                ):
                    bad_tf.append(f"{tf.name}:{label}:invalid_prevent_destroy")
        if not found_persistent:
            bad_tf.append("missing persistent proxmox_virtual_environment_vm resource")
        findings.append(
            GateBFinding(
                "PASS" if not bad_tf else "FAIL",
                "all non-disposable VM resources lock protection=true and prevent_destroy=true"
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
    gw_names = set(machines_by_tier(ctx.facts, "net_gateway"))
    scan_dirs: list[Path] = []
    hosts_root = ctx.root / "hosts"
    if hosts_root.is_dir():
        scan_dirs.extend(
            p for p in sorted(hosts_root.iterdir()) if p.is_dir() and p.name not in gw_names
        )
    scripts_dir = ctx.root / "scripts"
    if scripts_dir.is_dir():
        scan_dirs.append(scripts_dir)
    hits: list[str] = []
    for base in scan_dirs:
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(ctx.root).as_posix()
            if p.suffix in {".yml", ".yaml"}:
                hits.extend(f"{rel}->{h}" for h in yaml_installs_tailscale(p))
            elif p.suffix == ".sh":
                try:
                    raw_sh = p.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    continue
                if shell_installs_tailscale(raw_sh):
                    hits.append(f"{rel}:shell_tailscale_install_or_start")
    ok = not hits and ts_p["max_rescue_mgmt_nodes"] <= 3
    detail = (
        "zero Tailscale installs/enables in non-gateway hosts/ or scripts/; "
        + f"max_rescue_mgmt_nodes={ts_p['max_rescue_mgmt_nodes']}<=3"
        if ok
        else f"R-024 violations: hits={hits} max_nodes={ts_p['max_rescue_mgmt_nodes']}"
    )
    return [GateBFinding("PASS" if ok else "FAIL", detail, gate="V-M2-02")]
