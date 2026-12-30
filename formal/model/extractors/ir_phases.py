"""Stage 1 RepoIR binding phases split out of formal/model/ir.py."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from formal.engine.derivation import (
    BACKUP_L2_KEYS,
    BACKUP_L3_KEYS,
    BREAKER_L2_KEYS,
    BREAKER_L3_KEYS,
)
from formal.engine.paths import REPO_ROOT
from formal.model.config_extract import extract_code_and_alert_facts
from formal.model.extractors.ansible_hosts import (
    extract_dokploy_unseal_fact,
    extract_dokploy_unseal_timers,
    extract_host_backup_timer_errors,
    extract_non_gw_tailscale_hits,
    extract_openbao_retry_loop_errors,
)
from formal.model.extractors.base_dns import extract_vm_public_dns_coupling_errors
from formal.model.extractors.breakers import extract_circuit_breaker_facts
from formal.model.extractors.common import (
    extract_glue_to_compose_ratio_facts,
    find_authentik_hits,
    find_substring_hits,
)
from formal.model.extractors.compose_and_stack import (
    extract_compose_db_swap_errors,
    extract_module_stack_facts,
    extract_non_tmpfs_secret_mount_errors,
    extract_rustfs_and_driver_errors,
)
from formal.model.extractors.deploy_name_codec import extract_handbuilt_env_name_errors
from formal.model.extractors.m3_cutover import extract_m3_gate_facts
from formal.model.extractors.monitoring import (
    bind_r022_monitoring_ir,
    extract_monitoring_and_watchdog_facts,
)
from formal.model.extractors.prod_dokploy_isolation import extract_prod_dokploy_refusal_errors
from formal.model.extractors.release_train import (
    RELEASE_TASKS,
    extract_release_train_facts,
    extract_staging_reset_sla_sec,
)
from formal.model.ir_inventory import (
    KEEP_TRUE_TIERS,
    VALID_TIERS,
    RepoIR,
    extract_capacity,
    record_ir_error,
)
from formal.model.modules_ir import extract_module_contracts
from formal.model.probes.runtime_probes import PROBE_CANNOT_RUN
from lib.ssot import is_strict_int, machines_by_tier

__all__ = ["bind_operations_and_lifecycle_ir", "bind_runtime_and_monitoring_ir"]

_EXPECTED_BOOT_ORDER_TIERS = (
    ("net_gateway", "deploy_ctrl"),
    ("deploy_ctrl", "shared_data"),
    ("shared_data", "prod_app"),
    ("prod_app", "nonprod_app"),
    ("prod_app", "bot_sandbox"),
)
_CODE_TO_WORLD = {
    "PROD_BACKUP_INTERVAL_HOURS": "code_prod_backup_period_hours",
    "PROD_BACKUP_MAX_RUN_HOURS": "code_prod_backup_max_run_hours",
    "NONPROD_BACKUP_INTERVAL_HOURS": "code_nonprod_backup_period_hours",
    "NONPROD_BACKUP_MAX_RUN_HOURS": "code_nonprod_backup_max_run_hours",
    "AUTO_INTEGRITY_VERIFY_HOURS": "code_auto_integrity_verify_hours",
    "STORAGE_HALT_PCT": "code_storage_halt_pct",
    "MAX_DAILY_INGEST_GROWTH_PCT": "max_daily_ingest_growth_pct",
}
_ALERT_TO_WORLD = {
    "DAILY_BACKUP_STALE_ALERT_HOURS": "alert_daily_backup_stale_hours",
    "WEEKLY_BACKUP_STALE_ALERT_HOURS": "alert_weekly_backup_stale_hours",
    "WORM_RETENTION_DAYS": "worm_retention_days",
    "STORAGE_WARN_PCT": "alert_storage_warn_pct",
    "OPERATOR_REACTION_DAYS": "operator_reaction_days",
}


def bind_operations_and_lifecycle_ir(
    ir: RepoIR,
    *,
    facts: dict[str, Any],
    root: Path,
    machines: dict[str, Any],
) -> float | int | None:
    """Bind secrets, capacity, staging reset, module stack, and cold-boot facts into `ir`."""
    b = ir.scalar_bindings
    connect_hits = find_substring_hits(
        root,
        ("hosts", "services", "scripts", "stacks", "modules"),
        ("1password/connect",),
        case_insensitive=True,
    )
    b["connect_server_deployed"] = bool(connect_hits)
    ir.assume(
        "reusable_ts_auth_key_in_op",
        False,
        "1Password vault item contents verified out-of-band (R-013)",
    )
    ir.assume(
        "runtime_op_qps",
        0,
        "steady-state runtime 1Password CLI absence pending runtime probe (R-013)",
    )
    ir.assume(
        "daily_op_cli_calls",
        200,
        "account-wide 24h 1Password CLI call volume pending runtime telemetry (R-013)",
    )
    has_sec_compose = (root / "services").is_dir() and any(
        [*((root / "services").rglob("compose.yaml")), *((root / "services").rglob("compose.yml"))]
    )
    if not has_sec_compose and root != REPO_ROOT:
        ir.pending_gates[("R-013", "V-M2-01")] = "services/*/compose.yaml not yet present"
        secret_mount_errs: list[str] = []
    else:
        secret_mount_errs = extract_non_tmpfs_secret_mount_errors(root)
        b["secrets_tmpfs_only"] = not secret_mount_errs
    if connect_hits or secret_mount_errs:
        ir.fail_context[("R-013", "V-M2-01")] = (
            f"1password/connect={connect_hits} secret_mounts={secret_mount_errs}"
        )
    dokploy_refusal_errs = extract_prod_dokploy_refusal_errors(root)
    for err in dokploy_refusal_errs:
        record_ir_error(ir, "R-011", "V-M2-01", f"staging secret/control escalation: {err}")
    ir.fail_context.setdefault(("R-013", "V-M2-03"), "R-013 backoff quota breach")
    dk_status, dk_detail = extract_dokploy_unseal_fact(root)
    dk_timers = extract_dokploy_unseal_timers(root) if dk_status == "PASS" else None
    if dk_timers is not None:
        probe_sec = dk_timers.get("UNSEAL_WAN_PROBE_INTERVAL_SEC", 0)
        init_sec = dk_timers.get("UNSEAL_BACKOFF_INITIAL_SEC", 0)
        mult_val = dk_timers.get("UNSEAL_BACKOFF_MULTIPLIER", 0)
        cap_sec = dk_timers.get("UNSEAL_BACKOFF_CAP_SEC", 0)
        b["host_unseal_wan_probe_sec"] = probe_sec
        b["unseal_backoff_initial_sec"] = init_sec
        b["unseal_backoff_multiplier"] = mult_val
        b["unseal_backoff_cap_sec"] = cap_sec
        ir.fail_context[("R-013", "V-M2-03")] = (
            f"R-013 backoff quota breach (initial={init_sec}, mult={mult_val}, cap={cap_sec})"
        )
        ir.fail_context[("R-019", "V-M2-03")] = (
            f"R-019 post-WAN recovery breach (UNSEAL_WAN_PROBE_INTERVAL_SEC={probe_sec})"
        )
    if dk_status == "PENDING":
        ir.pending_gates[("R-013", "V-M2-03")] = dk_detail
        ir.pending_gates[("R-019", "V-M2-03")] = dk_detail
    elif dk_status == "FAIL":
        record_ir_error(ir, "R-013", "V-M2-03", dk_detail)
        record_ir_error(ir, "R-019", "V-M2-03", dk_detail)

    extract_capacity(ir)
    has_compose, bad_swap = extract_compose_db_swap_errors(root)
    if not has_compose:
        ir.pending_gates[("R-026", "V-M2-06")] = "services/*/compose.yaml not yet present"
    else:
        b["data_db_container_swap"] = bool(bad_swap)
        if bad_swap:
            ir.fail_context[("R-026", "V-M2-06")] = f"compose DB swap violations: {bad_swap}"

    reset_sla_sec, reset_err = extract_staging_reset_sla_sec(root)
    if reset_err:
        record_ir_error(ir, "R-002", "V-M2-07", reset_err)
        record_ir_error(ir, "R-020", "V-M2-07", reset_err)
    elif reset_sla_sec is None:
        ir.pending_gates[("R-002", "V-M2-07")] = "scripts/staging_reset.sh not yet present"
        ir.pending_gates[("R-020", "V-M3-04")] = "scripts/staging_reset.sh not yet present"
    else:
        b["staging_reset_sec"] = reset_sla_sec
    ir.assume(
        "bot_memory_external_preserved",
        True,
        "externalized bot memory Git repository verified by V-M2-08 drill (R-002)",
    )
    ir.assume(
        "bot_memory_and_r2_versioned",
        True,
        "$R2_BOT_BUCKET immutable object-key policy pending #60 probe (R-002)",
    )
    auth_hits = find_authentik_hits(root)
    b["authentik_deployed"] = bool(auth_hits)
    ir.assume(
        "app_releases_require_infra_ledger",
        False,
        "upstream application repositories release vX.Y.Z tags independently (R-015)",
    )
    ir.assume(
        "telemetry_outage_breaks_health",
        False,
        "application /health decoupling from OTLP verified by app_verify smoke (R-015)",
    )
    if auth_hits:
        ir.fail_context[("R-015", "V-M2-01")] = f"retired authentik reference(s): {auth_hits}"
    mod = extract_module_stack_facts(root)
    if mod["leaks"]:
        b["dokploy_provider_outside_stack_module"] = len(mod["leaks"])
        ir.fail_context[("R-016", "V-M2-04")] = (
            f"Dokploy declared outside modules/stack/: {mod['leaks']}"
        )
    else:
        b["dokploy_provider_outside_stack_module"] = 0
    if not mod["present"]:
        ir.pending_gates[("R-015", "V-M2-07")] = "modules/stack/*.tf pending"
        ir.pending_gates[("R-016", "V-M2-04")] = "modules/stack/*.tf pending"
        ir.pending_gates[("R-016", "V-M2-07")] = "modules/stack/*.tf pending"
    else:
        b["sdk_requires_app_code_rewrite"] = bool(mod["sdk_missing"] or mod["sdk_errs"])
        if mod["sdk_missing"] or mod["sdk_errs"]:
            ir.fail_context[("R-015", "V-M2-07")] = (
                f"SDK errs={mod['sdk_errs']} missing={mod['sdk_missing']}"
            )
        if not mod["mod_ok"]:
            detail = f"modules/stack/*.tf Dokploy err: {mod['mod_err']}"
            if mod["leaks"]:
                detail = (
                    f"Dokploy declared outside modules/stack/: {mod['leaks']}; {detail}"
                )
            record_ir_error(ir, "R-016", "V-M2-04", detail)
        b["sidecar_configs_inlined_in_compose"] = bool(mod["cfg_ok"])
        if not mod["cfg_ok"]:
            ir.fail_context[("R-016", "V-M2-07")] = "modules/stack/*.tf missing inline configs/$$"
    ir.assume(
        "component_swap_touch_points",
        2,
        "two-touch component swap audit verified by architecture review (R-016)",
    )
    ir.assume(
        "platform_swap_exceptions",
        3,
        "declared platform swap exception count (OpenBao, Traefik, OpenPanel) (R-016)",
    )
    ir.assume(
        "external_rebuild_source_count",
        3,
        "bare-metal rebuild authority count (GitHub, 1Password, Drive/R2) (R-016)",
    )
    ir.assume(
        "irreplaceable_local_only_state",
        False,
        "absence of unbacked local VM state verified by V-M2-10 rebuild drill (R-016)",
    )

    bo_errs = [
        f"{n}: missing positive int boot_order"
        for n, s in sorted(machines.items())
        if isinstance(s, dict)
        and not s.get("external")
        and (not is_strict_int(s.get("boot_order")) or s["boot_order"] <= 0)
    ]
    for earlier_t, later_t in _EXPECTED_BOOT_ORDER_TIERS:
        for u in machines_by_tier(facts, earlier_t):
            for v in machines_by_tier(facts, later_t):
                bu, bv = machines[u].get("boot_order"), machines[v].get("boot_order")
                if all(is_strict_int(x) for x in (bu, bv)) and (
                    (earlier_t == "prod_app" and bu > bv) or (earlier_t != "prod_app" and bu >= bv)
                ):
                    bo_errs.append(f"boot_order violation: {u}({bu}) vs {v}({bv})")
    if not (root / "scripts" / "openbao_unseal.sh").is_file() and root != REPO_ROOT and not bo_errs:
        ir.pending_gates[("R-019", "V-M2-01")] = "scripts/openbao_unseal.sh not yet present"
    else:
        retry_errs = extract_openbao_retry_loop_errors(root)
        # No answer is not a violation, but only when nothing else was found wrong.
        unanswered = not bo_errs and all(e.startswith(PROBE_CANNOT_RUN) for e in retry_errs)
        if retry_errs and unanswered:
            # Leave the fact unbound and fail the gate by name.
            record_ir_error(ir, "R-019", "V-M2-01", retry_errs[0])
        else:
            b["openbao_boot_retries_until_wan"] = not (bo_errs or retry_errs)
            if bo_errs or retry_errs:
                ir.fail_context[("R-019", "V-M2-01")] = (
                    f"R-019 cold-boot violations: boot_order={bo_errs} retry_loop={retry_errs}"
                )
    return reset_sla_sec if reset_err is None else -1


def bind_runtime_and_monitoring_ir(
    ir: RepoIR,
    *,
    facts: dict[str, Any],
    priors: dict[str, Any],
    laws: list[dict[str, Any]],
    by_id: dict[str, dict[str, Any]],
    production_path: Path,
    root: Path,
    machines: dict[str, Any],
    net_gws: set[str],
    reset_sla_state: float | int | None,
) -> None:
    """Bind backup/WORM, circuit breakers, DNS, release train, monitoring, and M3 gates."""
    b = ir.scalar_bindings
    keep_errs = (
        [
            f"{n}: missing boolean keep flag"
            for n, s in sorted(machines.items())
            if isinstance(s, dict) and not isinstance(s.get("keep"), bool)
        ]
        + [
            f"{n} ({t}) must declare keep: true"
            for t in sorted(KEEP_TRUE_TIERS)
            for n in machines_by_tier(facts, t)
            if machines[n].get("keep") is not True
        ]
        + [
            f"{n} ({t}) must declare keep: false"
            for t in sorted(VALID_TIERS - KEEP_TRUE_TIERS)
            for n in machines_by_tier(facts, t)
            if machines[n].get("keep") is not False
        ]
    )
    img_errs = extract_rustfs_and_driver_errors(root, priors)
    b["object_store_has_disk_full_safety"] = not any(
        "rustfs_outside_interval" in e for e in img_errs
    )
    b["docker_driver_has_cgroupv2_xfs_safety"] = not any(
        "forbidden_docker_storage_driver" in e for e in img_errs
    )
    ir.proxy(
        "backup_mount_verified_before_write",
        not keep_errs,
        "only the keep flags are checked, not the mount guard (#116, R-021)",
    )
    if keep_errs or img_errs:
        ir.fail_context[("R-021", "V-M2-01")] = f"R-021 violations: {[*keep_errs, *img_errs]}"
    ir.assume(
        "reject_wan_write_coupling",
        True,
        "architectural selection of asynchronous scheduled offsite backup (R-021)",
    )
    ir.assume(
        "prod_data_reproducible_in_diurnal_cycle",
        True,
        "workload diurnal reproducibility property of hosted apps (R-021)",
    )
    ir.assume(
        "worm_lock_enabled",
        True,
        "$R2_BACKUPS_BUCKET lock policy pending live bucket probe (#60, R-021)",
    )
    ir.assume(
        "worm_machine_token_can_delete",
        False,
        "runtime backup token delete denial pending live bucket probe (#60, R-021)",
    )
    ir.assume(
        "deploy_uses_cf_tcp_tunnel_forwarder",
        True,
        "cloudflared access tcp compensation exercised at CI deploy runtime (R-021)",
    )
    ir.assume(
        "l4_upstream_hard_quota_enforced",
        True,
        "upstream LLM/API provider spend caps configured in vendor consoles (R-023)",
    )
    cb = extract_circuit_breaker_facts(root, facts=facts)
    if not cb["present"]:
        ir.pending_gates[("R-023", "V-M2-09")] = (
            "runtime guard / alert runner artifacts not yet present"
        )
    else:
        b["host_storage_guard_active"] = cb["storage_guard_ok"]
        b["container_autostart_and_liveness_guard"] = cb["container_liveness_ok"]
        b["host_kernel_arp_isolation_configured"] = cb["arp_sysctl_ok"]
        if cb["errors"]:
            ir.fail_context[("R-023", "V-M2-09")] = (
                f"R-023 runtime guard violations: {cb['errors']}"
            )

    code_f, alert_f, ext_errs = extract_code_and_alert_facts(root)
    if ext_errs:
        record_ir_error(ir, "R-021", "V-M3-03", f"R-021 config extraction errors: {ext_errs}")
        record_ir_error(ir, "R-023", "V-M2-09", f"R-023 config extraction errors: {ext_errs}")
    else:
        for k, v in code_f.items():
            if k in _CODE_TO_WORLD:
                b[_CODE_TO_WORLD[k]] = v
        for k, v in alert_f.items():
            if k in _ALERT_TO_WORLD:
                b[_ALERT_TO_WORLD[k]] = v
        bkp_neg = [
            k for k in (*BACKUP_L2_KEYS, *BACKUP_L3_KEYS) if code_f.get(k, alert_f.get(k, 1)) <= 0
        ]
        brk_neg = [
            k for k in (*BREAKER_L2_KEYS, *BREAKER_L3_KEYS) if code_f.get(k, alert_f.get(k, 1)) <= 0
        ]
        bkp_timer_errs = extract_host_backup_timer_errors(root)
        if bkp_neg:
            record_ir_error(
                ir, "R-021", "V-M3-03", f"R-021 non-positive backup config value: {bkp_neg}"
            )
        elif bkp_timer_errs:
            record_ir_error(
                ir, "R-021", "V-M3-03", f"R-021 host backup timer violations: {bkp_timer_errs}"
            )
        else:
            missing_b = [k for k in BACKUP_L2_KEYS if k not in code_f] + [
                k for k in BACKUP_L3_KEYS if k not in alert_f
            ]
            if missing_b:
                ir.pending_gates[("R-021", "V-M3-03")] = (
                    f"backup schedule/alert configs pending ({missing_b})"
                )
            else:
                ir.pass_summaries[("R-021", "V-M3-03")] = (
                    "backup timers, code/alert ordering, and WORM retention hold "
                    + f"(code={code_f}, alert={alert_f})"
                )
        if brk_neg:
            record_ir_error(ir, "R-023", "V-M2-09", f"R-023 non-positive threshold: {brk_neg}")
        else:
            missing_k = [k for k in BREAKER_L2_KEYS if k not in code_f] + [
                k for k in BREAKER_L3_KEYS if k not in alert_f
            ]
            if missing_k:
                ir.pending_gates[("R-023", "V-M2-09")] = (
                    f"storage/retry code-vs-alert configs pending ({missing_k})"
                )
            else:
                ir.pass_summaries[("R-023", "V-M2-09")] = (
                    f"storage/retry alerts respect code facts (code={code_f}, alert={alert_f})"
                )

    ts_hits = extract_non_gw_tailscale_hits(root, net_gws)
    b["new_internal_vm_installs_tailscale"] = bool(ts_hits)
    b["bot_sandbox_installs_tailscale"] = bool(ts_hits)
    if not (root / "stacks" / "10-base").is_dir() and root != REPO_ROOT:
        ir.pending_gates[("R-024", "V-M2-02")] = (
            "stacks/10-base/*.tf DNS resources not yet present"
        )
        vm_dns_errs: list[str] = []
    else:
        vm_dns_errs = extract_vm_public_dns_coupling_errors(root)
        b["new_internal_vm_modifies_public_dns"] = bool(vm_dns_errs)
    b["internal_vm_single_control_via_gateway"] = len(net_gws) == 1 and all(
        m.get("lan_ip") is None
        for n, m in machines.items()
        if isinstance(m, dict) and not m.get("external") and n not in net_gws
    )
    if ts_hits or vm_dns_errs:
        ir.fail_context[("R-024", "V-M2-02")] = (
            f"R-024 violations: tailscale_hits={ts_hits} vm_dns={vm_dns_errs}"
        )

    rt = extract_release_train_facts(root, production_path)
    if not rt["present"]:
        ir.pending_gates[("R-020", "V-M2-07")] = (
            ".github/workflows/iac.yml release-train workflow not yet present"
        )
        ir.pending_gates[("R-020", "V-M3-04")] = (
            ".github/workflows/iac.yml release-train workflow not yet present"
        )
    else:
        b["release_train_max_active_runs"] = rt["max_active_runs"]
        b["release_train_cancel_in_progress"] = rt["cancel_in_progress"]
        if rt["preview_workflow_present"]:
            b["dual_mode_triggers_all_envs"] = rt["dual_mode_triggers_all_envs"]
        else:
            ir.proxy(
                "dual_mode_triggers_all_envs",
                rt["dual_mode_triggers_all_envs"],
                "preview serial train trigger pending V-M2-07 workflow delivery (R-020)",
            )
        b["preview_ephemeral_destroyed_after_run"] = bool(
            rt["preview_ephemeral_destroyed_after_run"] and rt["preview_teardown_wired"]
        )
        b["red_or_empty_preview_mints_train"] = bool(rt["red_or_empty_preview_mints_train"])
        b["red_candidate_rollback_ge_prod"] = rt["red_candidate_rollback_ge_prod"]
        b["train_manifest_digest_identical_across_envs"] = rt[
            "train_manifest_digest_identical_across_envs"
        ]
        b["staging_holds_full_prod_dump"] = rt["staging_holds_full_prod_dump"]
        b["prod_hook_mutating_task_count"] = rt["prod_hook_mutating_task_count"]
        if rt["max_reset_task_timeout"] > b.get("staging_reset_sec", 0):
            b["staging_reset_sec"] = rt["max_reset_task_timeout"]
        if rt["errors"]:
            ir.fail_context[("R-020", "V-M2-07")] = f"R-020 violations: {rt['errors']}"
        elif reset_sla_state is None:
            ir.pending_gates[("R-020", "V-M2-07")] = "scripts/staging_reset.sh not yet present"
            ir.pending_gates[("R-020", "V-M3-04")] = "scripts/staging_reset.sh not yet present"

    mon = extract_monitoring_and_watchdog_facts(root, facts, production_path=production_path)
    if not mon["present"]:
        ir.pending_gates[("R-022", "V-M2-09")] = (
            "Monitoring and Cloudflare watchdog artifacts not yet present"
        )
    else:
        bind_r022_monitoring_ir(ir, mon)
        if mon["errors"]:
            ir.fail_context[("R-022", "V-M2-09")] = f"R-022 violations: {mon['errors']}"

    app_owners_ok = all(
        RELEASE_TASKS[k].owner == "MOD-06" for k in ("app_verify", "app_benchmark")
    )
    gr = extract_glue_to_compose_ratio_facts(root, app_task_owners_ok=app_owners_ok)
    if not gr["present"]:
        ir.pending_gates[("R-025", "V-M3-07")] = (
            "services/*/compose.yaml manifests not yet populated for glue-ratio check"
        )
    elif gr["raw_compose_lines"] <= 0:
        record_ir_error(ir, "R-025", "V-M3-07", "declarative services/ line count is 0")
    else:
        b["control_plane_glue_lines"] = gr["glue_lines"]
        b["declarative_compose_lines"] = gr["compose_lines"]
        b["infra_duplicates_app_test_glue"] = gr["duplicates_app_glue"]
        max_ratio = int(
            ((by_id.get("R-025") or {}).get("params") or {}).get(
                "max_glue_to_compose_ratio", 3
            )
        )
        ratio_str = f"{gr['glue_lines']}/{gr['compose_lines']}"
        ir.pass_summaries[("R-025", "V-M3-07")] = (
            f"control-plane glue ratio {ratio_str} "
            + f"({gr['glue_lines'] / gr['compose_lines']:.2f}:1 <= {max_ratio}:1)"
        )
        ir.fail_context[("R-025", "V-M3-07")] = (
            f"R-025 violations: glue/compose={ratio_str} (max {max_ratio}:1), "
            + f"dup_app_glue={gr['dup_files']}"
        )
    for err in extract_handbuilt_env_name_errors(root):
        record_ir_error(ir, "R-012", "V-M1-01", f"hand-built env name outside lib/names.py: {err}")
    extract_module_contracts(ir, root=root, laws=laws)
    extract_m3_gate_facts(ir, root=root, production_path=production_path)
