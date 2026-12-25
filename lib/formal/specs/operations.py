"""L3-L5 reversion SLA, cold-boot, WORM backups, circuit breakers, and VM expansion specs."""

from __future__ import annotations

from typing import Any

import z3

from lib.formal.prove import law_assertions, prove_non_vacuous
from lib.formal.registry import build_axioms, register_spec, register_theorems
from lib.formal.world import World, build_world


@register_spec("R-002", "r002_reversion_sla")
def r002_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        (
            "V-M2-08",
            "bot_rollback_le_derived",
            w.bot_snapshot_rollback_sec <= w.derived_rollback_sla_sec,
        ),
        ("V-M2-08", "bot_memory_external", w.bot_memory_external_preserved),
        ("V-M2-08", "bot_memory_versioned", w.bot_memory_and_r2_versioned),
        (
            "V-M2-08",
            "egress_recall_ge_derived",
            w.code_egress_recall_delay_sec >= w.derived_recall_min_sec,
        ),
        (
            "V-M2-07",
            "staging_reset_le_derived",
            w.staging_reset_sec <= w.derived_staging_reset_sla_sec,
        ),
    ]


@register_spec("R-015", "r015_sdk_contract_compat")
def r015_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M2-01", "no_authentik_deployed", z3.Not(w.authentik_deployed)),
        ("V-M2-01", "no_cross_repo_ledger", z3.Not(w.app_releases_require_infra_ledger)),
        ("V-M2-01", "telemetry_no_health_break", z3.Not(w.telemetry_outage_breaks_health)),
        ("V-M2-07", "sdk_no_code_rewrite", z3.Not(w.sdk_requires_app_code_rewrite)),
    ]


@register_spec("R-016", "r016_replaceability_and_rebuild")
def r016_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M2-04", "dokploy_only_in_stack_module", w.dokploy_provider_outside_stack_module == 0),
        (
            "V-M2-04",
            "swap_touch_points_bounded",
            w.component_swap_touch_points <= w.max_swap_touch_points,
        ),
        (
            "V-M2-04",
            "platform_exceptions_bounded",
            w.platform_swap_exceptions <= w.max_platform_exceptions,
        ),
        (
            "V-M2-04",
            "external_rebuild_sources_bounded",
            w.external_rebuild_source_count <= w.max_external_rebuild_sources,
        ),
        ("V-M2-04", "no_irreplaceable_local_state", z3.Not(w.irreplaceable_local_only_state)),
        ("V-M2-07", "sidecar_configs_inlined", w.sidecar_configs_inlined_in_compose),
    ]


@register_spec("R-019", "r019_cold_boot_self_healing")
def r019_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M2-01", "openbao_retries_until_wan", w.openbao_boot_retries_until_wan),
        (
            "V-M2-03",
            "unseal_horizon_gt_ont_sync",
            w.unseal_11th_call_elapsed_sec > w.ont_cold_sync_derived_sec,
        ),
        (
            "V-M2-03",
            "post_wan_unseal_lag_within_ceiling",
            w.post_wan_unseal_lag_sec <= w.post_wan_recovery_ceiling_sec,
        ),
        ("V-M2-10", "all_vms_onboot_and_ordered", w.all_vms_onboot_and_ordered),
    ]


@register_spec("R-021", "r021_worm_backup_protection")
def r021_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M2-01", "reject_wan_write_coupling", w.reject_wan_write_coupling),
        ("V-M2-01", "worm_lock_enabled", w.worm_lock_enabled),
        ("V-M2-01", "worm_token_no_delete", z3.Not(w.worm_machine_token_can_delete)),
        ("V-M2-01", "backup_mount_verified", w.backup_mount_verified_before_write),
        (
            "V-M2-01",
            "host_backup_disk_ge_derived",
            w.host_backup_disk_gib >= w.derived_min_backup_disk_gib,
        ),
        ("V-M2-01", "rustfs_disk_full_safety", w.object_store_has_disk_full_safety),
        ("V-M2-01", "docker_driver_safety", w.docker_driver_has_cgroupv2_xfs_safety),
        ("V-M2-01", "deploy_zero_trust_auth", w.deploy_zero_trust_authenticated),
        ("V-M2-02", "keep_vms_dual_delete_protected", w.keep_vms_dual_delete_protected),
        (
            "V-M3-03",
            "prod_rpo_within_diurnal",
            z3.Implies(
                w.prod_data_reproducible_in_diurnal_cycle,
                w.prod_derived_rpo_hours <= w.diurnal_cycle_hours,
            ),
        ),
        (
            "V-M3-03",
            "nonprod_rpo_within_weekly",
            w.nonprod_derived_rpo_hours <= w.weekly_cycle_hours,
        ),
        (
            "V-M3-03",
            "daily_alert_gt_period_plus_run",
            w.code_prod_backup_period_hours + w.code_prod_backup_max_run_hours
            < w.alert_daily_backup_stale_hours,
        ),
        (
            "V-M3-03",
            "daily_alert_le_2x_period",
            w.alert_daily_backup_stale_hours <= w.code_prod_backup_period_hours * 2,
        ),
        (
            "V-M3-03",
            "weekly_alert_gt_period_plus_run",
            w.code_nonprod_backup_period_hours + w.code_nonprod_backup_max_run_hours
            < w.alert_weekly_backup_stale_hours,
        ),
        (
            "V-M3-03",
            "weekly_alert_le_2x_period",
            w.alert_weekly_backup_stale_hours <= w.code_nonprod_backup_period_hours * 2,
        ),
        (
            "V-M3-03",
            "worm_retention_gt_verify_plus_restore",
            w.worm_retention_days * 24
            > w.code_auto_integrity_verify_hours + w.cold_restore_derived_hours,
        ),
        (
            "V-M3-03",
            "worm_retention_gt_weekly_alert",
            w.worm_retention_days * 24 > w.alert_weekly_backup_stale_hours,
        ),
    ]


@register_spec("R-022", "r022_single_page_status_and_watchdog")
def r022_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M2-09", "homer_eight_summary_sections", w.homer_dashboard_sections_count >= 8),
        ("V-M2-09", "homer_seven_alert_codes", w.homer_evaluator_alert_code_count >= 7),
        ("V-M2-09", "homer_max_age_positive", w.homer_snapshot_max_age_sec >= 1),
        ("V-M2-09", "homer_max_age_le_900s", w.homer_snapshot_max_age_sec <= 900),
        ("V-M2-09", "homer_stale_renders_unknown", w.homer_stale_renders_unknown),
        ("V-M2-09", "oob_watchdog_independent_of_home", w.oob_watchdog_independent_of_home),
        ("V-M2-09", "im_alerts_only_on_real_fault", w.im_channel_alerts_only_on_real_fault),
    ]


@register_spec("R-023", "r023_circuit_breakers")
def r023_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M2-09", "storage_halt_le_thin_max", w.code_storage_halt_pct <= w.thin_pool_max_pct),
        (
            "V-M2-09",
            "storage_warn_lead_time",
            w.alert_storage_warn_pct + w.max_daily_ingest_growth_pct * w.operator_reaction_days
            <= w.code_storage_halt_pct,
        ),
        ("V-M2-09", "storage_watchdog_auto_halt", w.storage_watchdog_auto_halt),
        ("V-M2-09", "container_autostart_and_arp", w.container_autostart_and_arp_check),
        ("V-M2-09", "l4_upstream_hard_quota", w.l4_upstream_hard_quota_enforced),
        ("V-M2-09", "retry_breaker_le_k", w.code_same_error_retry_max <= w.derived_retry_breaker_k),
        (
            "V-M2-09",
            "error_page_ge_retry_max",
            w.alert_error_page_threshold >= w.code_same_error_retry_max,
        ),
        ("V-M2-09", "alert_pages_on_breaker_open", w.alert_pages_on_breaker_open),
        (
            "V-M2-09",
            "egress_recall_ge_derived",
            w.code_egress_recall_delay_sec >= w.derived_recall_min_sec,
        ),
    ]


@register_spec("R-024", "r024_zero_intrusion_vm_expansion")
def r024_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M2-02", "new_vm_no_tailscale", z3.Not(w.new_internal_vm_installs_tailscale)),
        ("V-M2-02", "new_vm_no_public_dns", z3.Not(w.new_internal_vm_modifies_public_dns)),
        ("V-M2-02", "bot_sandbox_no_tailscale", z3.Not(w.bot_sandbox_installs_tailscale)),
        ("V-M2-02", "ts_max_nodes_le_3", w.ts_max_nodes <= 3),
        ("V-M2-02", "single_control_via_gateway", w.internal_vm_single_control_via_gateway),
    ]


@register_spec("R-025", "r025_control_plane_glue_ratio")
def r025_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        (
            "V-M3-07",
            "glue_to_compose_ratio_le_bound",
            w.control_plane_glue_lines
            <= w.declarative_compose_lines * w.max_glue_to_compose_ratio,
        ),
        ("V-M3-07", "no_duplicate_app_test_glue", z3.Not(w.infra_duplicates_app_test_glue)),
    ]


@register_theorems
def operations_theorems(
    laws: list[dict[str, Any]],
    facts: dict[str, Any],
    priors: dict[str, Any],
    ctx: z3.Context | None = None,
) -> dict[str, dict[str, Any]]:
    confirmed = [law for law in laws if law.get("status") == "Confirmed"]
    out: dict[str, dict[str, Any]] = {}

    w11 = build_world("t_r21_", facts=facts, ctx=ctx)
    ax11 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w11, facts, priors, laws))]
    out["F-R021-RANSOMWARE-AND-UNMOUNTED-BACKUP-SURVIVAL"] = prove_non_vacuous(
        [
            *ax11,
            *law_assertions(w11, confirmed, {"R-021"}),
            ("fault_ransomware", w11.fault_root_compromised_ransomware),
            ("fault_unmounted_lv", w11.fault_backup_lv_unmounted),
        ],
        (
            "neg_backup_survival",
            z3.Or(w11.offsite_worm_backup_destroyed, w11.host_root_fs_filled_by_backup),
        ),
        required_laws={"R-021"},
        world=w11,
    )

    w12 = build_world("t_r02_r23_", facts=facts, ctx=ctx)
    ax12 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w12, facts, priors, laws))]
    out["F-R002-R023-BOT-PROMPT-INJECTION-CONTAINED"] = prove_non_vacuous(
        [
            *ax12,
            *law_assertions(w12, confirmed, {"R-002", "R-023"}),
            ("fault_prompt_injection", w12.fault_bot_prompt_injection),
        ],
        (
            "neg_containment",
            z3.Or(w12.unbounded_wallet_or_egress_damage, w12.bot_reversion_exceeds_sync_ceiling),
        ),
        required_laws={"R-002", "R-023"},
        world=w12,
    )

    w13 = build_world("t_r13_r19_", facts=facts, ctx=ctx)
    ax13 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w13, facts, priors, laws))]
    out["F-R013-R019-POWER-CUT-SLOW-ONT-ZERO-TOUCH-BOOT"] = prove_non_vacuous(
        [
            *ax13,
            *law_assertions(w13, confirmed, {"R-013", "R-019"}),
            ("fault_power_cut", w13.fault_power_cut_slow_ont),
        ],
        ("neg_zero_touch", w13.cold_boot_requires_human_or_hits_op_ban),
        required_laws={"R-013", "R-019"},
        world=w13,
    )

    w15 = build_world("t_r15_16_", facts=facts, ctx=ctx)
    ax15 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w15, facts, priors, laws))]
    out["F-R015-R016-ZERO-REWRITE-SWAP-AND-BARE-REBUILD"] = prove_non_vacuous(
        [
            *ax15,
            *law_assertions(w15, confirmed, {"R-012", "R-013", "R-015", "R-016"}),
            ("fault_wipe_and_swap", w15.fault_host_wiped_and_component_swapped),
        ],
        ("neg_swap_or_rebuild", w15.rebuild_or_swap_blocked),
        required_laws={"R-012", "R-013", "R-015", "R-016"},
        world=w15,
    )

    w22 = build_world("t_r22_r23_", facts=facts, ctx=ctx)
    ax22 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w22, facts, priors, laws))]
    out["F-R022-R023-BLACKOUT-AND-STALE-COLLECTOR-DETECTION"] = prove_non_vacuous(
        [
            *ax22,
            *law_assertions(w22, confirmed, {"R-022", "R-023"}),
            ("fault_blackout_or_hung", w22.fault_home_wan_blackout_or_collector_hung),
        ],
        ("neg_visibility", w22.silent_blind_outage_or_false_green),
        required_laws={"R-022", "R-023"},
        world=w22,
    )

    w25 = build_world("t_r16_r25_", facts=facts, ctx=ctx)
    ax25 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w25, facts, priors, laws))]
    out["F-R016-R025-CONTROL-PLANE-GLUE-BLOAT-BOUNDED"] = prove_non_vacuous(
        [
            *ax25,
            *law_assertions(w25, confirmed, {"R-016", "R-025"}),
            ("compose_baseline", w25.declarative_compose_lines == 1000),
            ("fault_glue_sprawl", w25.fault_imperative_glue_sprawl),
        ],
        ("neg_glue_ceiling", w25.unmaintainable_control_plane_glue),
        required_laws={"R-016", "R-025"},
        world=w25,
    )
    return out
