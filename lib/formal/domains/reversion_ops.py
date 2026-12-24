"""Rapid reversion SLA, cold-boot recovery, WORM backups, circuit breakers, and VM expansion."""

from __future__ import annotations

import re
from pathlib import Path

import z3

from lib.formal.domains._parsers import (
    extract_code_and_alert_facts,
    extract_hcl_vm_blocks,
    extract_rustfs_image_tags,
    shell_installs_tailscale,
    yaml_installs_tailscale,
)
from lib.formal.priors import (
    compute_backoff_11th_call_sec,
    derive_retry_breaker_k,
    derived_min_backup_disk_gib,
    derived_operation_bound_sec,
    version_in_capability_interval,
)
from lib.formal.registry import register_clauses, register_gate_b, register_predicate
from lib.formal.world import (
    ClauseSpec,
    GateBFinding,
    RepoCheckContext,
    SymbolicWorld,
    build_world,
    domain_axioms,
)
from lib.ssot import machines_by_tier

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
        ClauseSpec(3, "repo_ast", "V-M2-10"),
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
        w.bot_snapshot_rollback_sec <= w.derived_rollback_sla_sec,
        w.bot_memory_external_preserved,
        w.bot_memory_and_r2_versioned,
        w.staging_reset_sec <= w.derived_staging_reset_sla_sec,
        w.code_egress_recall_delay_sec >= w.derived_recall_min_sec,
    )


@register_predicate("r019_cold_boot_self_healing")
def r019_cold_boot_self_healing(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        w.all_vms_onboot_and_ordered,
        w.openbao_boot_retries_until_wan,
        w.unseal_11th_call_elapsed_sec > w.ont_cold_sync_derived_sec,
    )


@register_predicate("r021_worm_backup_protection")
def r021_worm_backup_protection(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        w.reject_wan_write_coupling,
        z3.Implies(
            w.prod_data_reproducible_in_diurnal_cycle,
            w.prod_derived_rpo_hours <= w.diurnal_cycle_hours,
        ),
        w.nonprod_derived_rpo_hours <= w.weekly_cycle_hours,
        w.code_prod_backup_period_hours + w.code_prod_backup_max_run_hours
        < w.alert_daily_backup_stale_hours,
        w.alert_daily_backup_stale_hours <= w.code_prod_backup_period_hours * 2,
        w.code_nonprod_backup_period_hours + w.code_nonprod_backup_max_run_hours
        < w.alert_weekly_backup_stale_hours,
        w.alert_weekly_backup_stale_hours <= w.code_nonprod_backup_period_hours * 2,
        w.keep_vms_dual_delete_protected,
        w.worm_lock_enabled,
        z3.Not(w.worm_machine_token_can_delete),
        w.worm_retention_days * 24
        > w.code_auto_integrity_verify_hours + w.cold_restore_derived_hours,
        w.worm_retention_days * 24 > w.alert_weekly_backup_stale_hours,
        w.backup_mount_verified_before_write,
        w.host_backup_disk_gib >= w.derived_min_backup_disk_gib,
        w.object_store_has_disk_full_safety,
        w.docker_driver_has_cgroupv2_xfs_safety,
        w.deploy_zero_trust_authenticated,
    )


@register_predicate("r023_circuit_breakers")
def r023_circuit_breakers(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        w.code_storage_halt_pct <= w.thin_pool_max_pct,
        w.alert_storage_warn_pct + w.max_daily_ingest_growth_pct * w.operator_reaction_days
        <= w.code_storage_halt_pct,
        w.storage_watchdog_auto_halt,
        w.container_autostart_and_arp_check,
        w.l4_upstream_hard_quota_enforced,
        w.code_same_error_retry_max <= w.derived_retry_breaker_k,
        w.alert_error_page_threshold >= w.code_same_error_retry_max,
        w.alert_pages_on_breaker_open,
        w.code_egress_recall_delay_sec >= w.derived_recall_min_sec,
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
    ops = ctx.priors["measured_baselines"]["operations"]
    rb_op = ops["lvm_thin_snapshot_rollback"]
    sr_op = ops["staging_clean_seed_reset"]
    rc_op = ops["human_async_interception"]
    rb = derived_operation_bound_sec(rb_op)
    sr = derived_operation_bound_sec(sr_op)
    rc = derived_operation_bound_sec(rc_op)
    ok = (
        rb <= rb_op["sync_wait_ceiling_sec"]
        and sr <= sr_op["sync_wait_ceiling_sec"]
        and rc <= rc_op["sync_wait_ceiling_sec"]
    )
    findings = [
        GateBFinding(
            "PASS" if ok else "FAIL",
            f"derived bounds: rollback={rb}s<={rb_op['sync_wait_ceiling_sec']}s, "
            + f"staging_reset={sr}s<={sr_op['sync_wait_ceiling_sec']}s, "
            + f"recall={rc}s<={rc_op['sync_wait_ceiling_sec']}s"
            if ok
            else f"R-002 derived bound exceeds ceiling: rb={rb} sr={sr} rc={rc}",
            gate="V-M2-08",
        )
    ]
    reset_script = ctx.root / "scripts" / "staging_reset.sh"
    if not reset_script.is_file():
        findings.append(
            GateBFinding(
                "PENDING",
                "scripts/staging_reset.sh not yet present for derived reset SLA verification",
                gate="V-M2-07",
            )
        )
    else:
        findings.append(GateBFinding("PASS", "scripts/staging_reset.sh present", gate="V-M2-07"))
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
        for u in machines_by_tier(ctx.facts, earlier_tier):
            for v in machines_by_tier(ctx.facts, later_tier):
                bo_u, bo_v = machines[u].get("boot_order"), machines[v].get("boot_order")
                if not all(isinstance(x, int) and not isinstance(x, bool) for x in (bo_u, bo_v)):
                    continue
                if (earlier_tier == "prod_app" and bo_u > bo_v) or (
                    earlier_tier != "prod_app" and bo_u >= bo_v
                ):
                    errs.append(f"boot_order violation: {u}({bo_u}) vs {v}({bo_v})")
    op_q = ctx.priors["vendor_and_platform_priors"]["onepassword_individual_quota"]
    t11 = compute_backoff_11th_call_sec(
        op_q["unseal_backoff_initial_sec"],
        op_q["unseal_backoff_multiplier"],
        op_q["unseal_backoff_cap_sec"],
    )
    ont_bound = derived_operation_bound_sec(
        ctx.priors["measured_baselines"]["operations"]["ont_optical_cold_sync"]
    )
    if t11 <= ont_bound:
        errs.append(f"unseal retry horizon {t11}s <= ONT cold sync bound {ont_bound}s")
    findings = [
        GateBFinding(
            "PASS" if not errs else "FAIL",
            f"monotonic boot_order holds and unseal horizon {t11}s > ONT sync {ont_bound}s"
            if not errs
            else f"R-019 violations: {errs}",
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


def _check_r021_code_alert_schedule(ctx: RepoCheckContext) -> GateBFinding:
    code_f, alert_f, ext_errs = extract_code_and_alert_facts(ctx.root)
    if ext_errs:
        return GateBFinding("FAIL", f"R-021 config extraction errors: {ext_errs}", gate="V-M3-03")
    req_c = (
        "PROD_BACKUP_INTERVAL_HOURS",
        "PROD_BACKUP_MAX_RUN_HOURS",
        "NONPROD_BACKUP_INTERVAL_HOURS",
        "NONPROD_BACKUP_MAX_RUN_HOURS",
        "AUTO_INTEGRITY_VERIFY_HOURS",
    )
    req_a = (
        "DAILY_BACKUP_STALE_ALERT_HOURS",
        "WEEKLY_BACKUP_STALE_ALERT_HOURS",
        "WORM_RETENTION_DAYS",
    )
    if any(v <= 0 for k, v in {**code_f, **alert_f}.items() if k in (*req_c, *req_a)):
        return GateBFinding(
            "FAIL", f"R-021 non-positive backup config value (code={code_f}, alert={alert_f})",
            gate="V-M3-03",
        )
    missing = [k for k in req_c if k not in code_f] + [k for k in req_a if k not in alert_f]
    if missing:
        return GateBFinding(
            "PENDING",
            f"backup schedule/alert configs pending ({missing})",
            gate="V-M3-03",
        )
    w = build_world("b21ca_")
    s = z3.Solver()
    s.add(
        *domain_axioms(w, facts=ctx.facts, priors=ctx.priors),
        w.reject_wan_write_coupling == z3.BoolVal(True),
        w.prod_data_reproducible_in_diurnal_cycle == z3.BoolVal(True),
        w.code_prod_backup_period_hours == code_f["PROD_BACKUP_INTERVAL_HOURS"],
        w.code_prod_backup_max_run_hours == code_f["PROD_BACKUP_MAX_RUN_HOURS"],
        w.code_nonprod_backup_period_hours == code_f["NONPROD_BACKUP_INTERVAL_HOURS"],
        w.code_nonprod_backup_max_run_hours == code_f["NONPROD_BACKUP_MAX_RUN_HOURS"],
        w.code_auto_integrity_verify_hours == code_f["AUTO_INTEGRITY_VERIFY_HOURS"],
        w.alert_daily_backup_stale_hours == alert_f["DAILY_BACKUP_STALE_ALERT_HOURS"],
        w.alert_weekly_backup_stale_hours == alert_f["WEEKLY_BACKUP_STALE_ALERT_HOURS"],
        w.worm_retention_days == alert_f["WORM_RETENTION_DAYS"],
        w.keep_vms_dual_delete_protected == z3.BoolVal(True),
        w.worm_lock_enabled == z3.BoolVal(True),
        w.worm_machine_token_can_delete == z3.BoolVal(False),
        w.backup_mount_verified_before_write == z3.BoolVal(True),
        w.host_backup_disk_gib == ctx.facts["capacity"]["host_backup_disk_gib"],
        w.object_store_has_disk_full_safety == z3.BoolVal(True),
        w.docker_driver_has_cgroupv2_xfs_safety == z3.BoolVal(True),
        w.deploy_uses_cf_tcp_tunnel_forwarder == z3.BoolVal(True),
        r021_worm_backup_protection(w),
    )
    ok = s.check() == z3.sat
    return GateBFinding(
        "PASS" if ok else "FAIL",
        f"backup code/alert ordering and WORM retention hold (code={code_f}, alert={alert_f})"
        if ok
        else f"R-021 code-vs-alert/WORM violation (code={code_f}, alert={alert_f})",
        gate="V-M3-03",
    )


@register_gate_b("R-021")
def check_r021(ctx: RepoCheckContext) -> list[GateBFinding]:
    caps = ctx.priors["component_capabilities"]
    rustfs_cap = caps["rustfs_strict_full_disk_safety"]
    docker_cap = caps["docker_overlay2_cgroupv2_xfs"]
    min_bkp = derived_min_backup_disk_gib(
        ctx.priors["measured_baselines"]["backup_staging_footprint"]
    )
    forbidden_drivers = [str(d).lower() for d in docker_cap.get("forbidden_drivers") or ()]
    driver_re = (
        re.compile(
            r'(?:["\']?storage[-_]driver["\']?\s*[:=]\s*|--storage-driver(?:=|\s+))'
            r'["\']?(?:' + "|".join(re.escape(d) for d in forbidden_drivers) + r')'
            r'(?=["\']|\s|,|}|$)',
            re.IGNORECASE,
        )
        if forbidden_drivers
        else None
    )
    cap = ctx.facts.get("capacity") or {}
    backup_gib = cap.get("host_backup_disk_gib")
    machines = ctx.facts.get("machines") or {}
    errs: list[str] = []
    if not isinstance(backup_gib, int) or isinstance(backup_gib, bool) or backup_gib < min_bkp:
        errs.append(f"host_backup_disk_gib={backup_gib} < derived {min_bkp}")
    for name, spec in sorted(machines.items()):
        if isinstance(spec, dict) and not isinstance(spec.get("keep"), bool):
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
            for tag in extract_rustfs_image_tags(cleaned):
                if not version_in_capability_interval(tag, rustfs_cap):
                    errs.append(
                        f"{rel}:rustfs_outside_interval({tag},"
                        + f"[{rustfs_cap['min_version']},{rustfs_cap['max_version_exclusive']}))"
                    )
            if driver_re is not None and driver_re.search(cleaned):
                errs.append(f"{rel}:forbidden_docker_storage_driver")
    interval = f"[{rustfs_cap['min_version']}, {rustfs_cap['max_version_exclusive']})"
    findings = [
        GateBFinding(
            "PASS" if not errs else "FAIL",
            f"keep flags verified, host_backup_disk_gib={backup_gib}>={min_bkp}, "
            + f"RustFS interval {interval} and docker driver clean"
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
    findings.append(_check_r021_code_alert_schedule(ctx))
    return findings


@register_gate_b("R-023")
def check_r023(ctx: RepoCheckContext) -> list[GateBFinding]:
    glitch = ctx.priors["measured_baselines"]["statistical_breakers"]["transient_api_glitch"]
    k = derive_retry_breaker_k(glitch)
    recall = derived_operation_bound_sec(
        ctx.priors["measured_baselines"]["operations"]["human_async_interception"]
    )
    findings = [
        GateBFinding(
            "PASS",
            f"derived retry breaker k={k} (p={glitch['single_fault_prob_pct']}%, "
            + f"<= {glitch['max_false_trip_per_mille']}/1000 false-trip) and recall={recall}s",
            gate="V-M2-09",
        )
    ]
    code_f, alert_f, ext_errs = extract_code_and_alert_facts(ctx.root)
    if ext_errs:
        findings.append(
            GateBFinding("FAIL", f"R-023 config extraction errors: {ext_errs}", gate="V-M2-09")
        )
        return findings
    req_c = (
        "STORAGE_HALT_PCT",
        "MAX_DAILY_INGEST_GROWTH_PCT",
        "RETRY_BREAKER_LIMIT",
        "EGRESS_RECALL_DELAY_SEC",
    )
    req_a = ("STORAGE_WARN_PCT", "OPERATOR_REACTION_DAYS", "ERROR_PAGE_THRESHOLD")
    thin_max = ctx.priors["vendor_and_platform_priors"]["proxmox_memory_and_lvm_thin"][
        "thin_pool_max_pct"
    ]
    partial_bad: list[str] = []
    if any(v <= 0 for k, v in {**code_f, **alert_f}.items() if k in (*req_c, *req_a)):
        partial_bad.append("non-positive threshold")
    if "STORAGE_HALT_PCT" in code_f and code_f["STORAGE_HALT_PCT"] > thin_max:
        partial_bad.append(f"STORAGE_HALT_PCT={code_f['STORAGE_HALT_PCT']}>{thin_max}")
    if "RETRY_BREAKER_LIMIT" in code_f and code_f["RETRY_BREAKER_LIMIT"] > k:
        partial_bad.append(f"RETRY_BREAKER_LIMIT={code_f['RETRY_BREAKER_LIMIT']}>{k}")
    if "EGRESS_RECALL_DELAY_SEC" in code_f and code_f["EGRESS_RECALL_DELAY_SEC"] < recall:
        partial_bad.append(f"EGRESS_RECALL_DELAY_SEC={code_f['EGRESS_RECALL_DELAY_SEC']}<{recall}")
    if partial_bad:
        findings.append(
            GateBFinding("FAIL", f"R-023 threshold violation: {partial_bad}", gate="V-M2-09")
        )
        return findings
    missing = [x for x in req_c if x not in code_f] + [x for x in req_a if x not in alert_f]
    if missing:
        findings.append(
            GateBFinding(
                "PENDING",
                f"storage/retry code-vs-alert configs pending ({missing})",
                gate="V-M2-09",
            )
        )
        return findings
    w = build_world("b23ca_")
    s = z3.Solver()
    s.add(
        *domain_axioms(w, facts=ctx.facts, priors=ctx.priors),
        w.code_storage_halt_pct == code_f["STORAGE_HALT_PCT"],
        w.max_daily_ingest_growth_pct == code_f["MAX_DAILY_INGEST_GROWTH_PCT"],
        w.code_same_error_retry_max == code_f["RETRY_BREAKER_LIMIT"],
        w.alert_storage_warn_pct == alert_f["STORAGE_WARN_PCT"],
        w.operator_reaction_days == alert_f["OPERATOR_REACTION_DAYS"],
        w.alert_error_page_threshold == alert_f["ERROR_PAGE_THRESHOLD"],
        w.storage_watchdog_auto_halt == z3.BoolVal(True),
        w.container_autostart_and_arp_check == z3.BoolVal(True),
        w.l4_upstream_hard_quota_enforced == z3.BoolVal(True),
        w.alert_pages_on_breaker_open == z3.BoolVal(True),
        w.code_egress_recall_delay_sec == code_f["EGRESS_RECALL_DELAY_SEC"],
        r023_circuit_breakers(w),
    )
    ok = s.check() == z3.sat
    findings.append(
        GateBFinding(
            "PASS" if ok else "FAIL",
            f"storage/retry alerts respect code facts (code={code_f}, alert={alert_f})"
            if ok
            else f"R-023 code-vs-alert violation (code={code_f}, alert={alert_f})",
            gate="V-M2-09",
        )
    )
    return findings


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
