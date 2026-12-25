"""L3-L5 reversion SLA, cold-boot, WORM backups, circuit breakers, and VM expansion Z3 models."""

from __future__ import annotations

from typing import Any

import z3

from lib.formal.priors import (
    derive_retry_breaker_k,
    derived_min_backup_disk_gib,
    derived_operation_bound_sec,
)
from lib.formal.prove import law_assertions, prove_non_vacuous
from lib.formal.registry import (
    register_axioms,
    register_clauses,
    register_predicate,
    register_theorems,
)
from lib.formal.world import ClauseSpec, World, build_axioms, build_world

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
        ClauseSpec(1, "repo_check", "V-M2-01"),
        ClauseSpec(2, "live_probe", "V-M2-10"),
        ClauseSpec(3, "repo_check", "V-M2-10"),
    ),
)
register_clauses(
    "R-021",
    (
        ClauseSpec(1, "live_probe", "V-M3-03"),
        ClauseSpec(2, "repo_check", "V-M2-02"),
        ClauseSpec(3, "live_probe", "V-M3-03"),
        ClauseSpec(4, "repo_check", "V-M2-01"),
    ),
)
register_clauses(
    "R-023",
    (
        ClauseSpec(1, "repo_check", "V-M2-09"),
        ClauseSpec(2, "live_probe", "V-M2-09"),
        ClauseSpec(3, "live_probe", "V-M2-08"),
    ),
)
register_clauses(
    "R-024",
    (
        ClauseSpec(1, "repo_check", "V-M2-02"),
        ClauseSpec(2, "repo_check", "V-M2-02"),
        ClauseSpec(3, "live_probe", "V-M2-02"),
    ),
)


@register_axioms
def operations_axioms(
    w: World,
    facts: dict[str, Any],
    priors: dict[str, Any],
    laws: list[dict[str, Any]],
) -> list[z3.BoolRef]:
    del facts, laws
    cycles = priors["replication_topologies"]["workload_cycles"]
    caps = priors["component_capabilities"]
    mb = priors["measured_baselines"]
    ops = mb["operations"]
    glitch = mb["statistical_breakers"]["transient_api_glitch"]
    footprint = mb["backup_staging_footprint"]

    rollback_sec = derived_operation_bound_sec(ops["lvm_thin_snapshot_rollback"])
    staging_reset_sec = derived_operation_bound_sec(ops["staging_clean_seed_reset"])
    ont_sync_sec = derived_operation_bound_sec(ops["ont_optical_cold_sync"])
    recall_min_sec = derived_operation_bound_sec(ops["human_async_interception"])
    cold_restore_hours = derived_operation_bound_sec(ops["cold_host_rebuild_restore"]) // 3600
    retry_k = derive_retry_breaker_k(glitch)
    min_backup_gib = derived_min_backup_disk_gib(footprint)
    provider_supports_cf = bool(caps["dokploy_provider_native_cf_headers"]["supported"])

    return [
        w.bot_snapshot_rollback_sec >= 0,
        w.derived_rollback_sla_sec == rollback_sec,
        w.staging_reset_sec >= 0,
        w.derived_staging_reset_sla_sec == staging_reset_sec,
        w.code_egress_recall_delay_sec >= 0,
        w.derived_recall_min_sec == recall_min_sec,
        w.ont_cold_sync_derived_sec == ont_sync_sec,
        w.cold_restore_derived_hours == cold_restore_hours,
        w.derived_retry_breaker_k == retry_k,
        w.derived_min_backup_disk_gib == min_backup_gib,
        w.diurnal_cycle_hours == cycles["diurnal_settlement_hours"],
        w.weekly_cycle_hours == cycles["weekly_nonprod_cycle_hours"],
        w.dokploy_provider_supports_cf_headers == z3.BoolVal(provider_supports_cf),
        w.code_prod_backup_period_hours >= 1,
        w.code_prod_backup_max_run_hours >= 1,
        w.code_nonprod_backup_period_hours >= 1,
        w.code_nonprod_backup_max_run_hours >= 1,
        w.alert_daily_backup_stale_hours >= 1,
        w.alert_weekly_backup_stale_hours >= 1,
        w.code_auto_integrity_verify_hours >= 1,
        w.worm_retention_days >= 0,
        w.host_backup_disk_gib >= 0,
        w.code_storage_halt_pct >= 1,
        w.alert_storage_warn_pct >= 1,
        w.max_daily_ingest_growth_pct >= 1,
        w.operator_reaction_days >= 1,
        w.code_same_error_retry_max >= 1,
        w.alert_error_page_threshold >= 1,
        z3.Implies(
            z3.And(w.reject_wan_write_coupling, w.prod_data_reproducible_in_diurnal_cycle),
            z3.Not(w.prod_uses_sync_replication),
        ),
        z3.Implies(
            z3.Not(w.prod_data_reproducible_in_diurnal_cycle),
            w.prod_uses_sync_replication,
        ),
        w.prod_derived_rpo_hours
        == z3.If(w.prod_uses_sync_replication, 0, w.code_prod_backup_period_hours),
        w.nonprod_derived_rpo_hours == w.code_nonprod_backup_period_hours,
        w.deploy_zero_trust_authenticated
        == z3.Or(w.dokploy_provider_supports_cf_headers, w.deploy_uses_cf_tcp_tunnel_forwarder),
        w.worm_backup_destroyed
        == z3.And(
            w.fault_ransomware_wipes_accessible_storage,
            z3.Or(
                z3.Not(w.worm_lock_enabled),
                w.worm_machine_token_can_delete,
                w.worm_retention_days * 24
                <= w.code_auto_integrity_verify_hours + w.cold_restore_derived_hours,
            ),
        ),
        w.host_rootfs_filled_by_unmounted_backup
        == z3.And(
            w.fault_backup_disk_unmounted,
            z3.Or(
                z3.Not(w.backup_mount_verified_before_write),
                w.host_backup_disk_gib < w.derived_min_backup_disk_gib,
            ),
        ),
        w.bot_unbounded_external_damage
        == z3.And(
            w.fault_bot_prompt_injected,
            z3.Or(
                z3.Not(w.l4_upstream_hard_quota_enforced),
                w.code_same_error_retry_max > w.derived_retry_breaker_k,
                w.alert_error_page_threshold < w.code_same_error_retry_max,
                z3.Not(w.alert_pages_on_breaker_open),
                w.code_egress_recall_delay_sec < w.derived_recall_min_sec,
                w.bot_snapshot_rollback_sec > w.derived_rollback_sla_sec,
                z3.Not(w.bot_memory_external_preserved),
                w.staging_reset_sec > w.derived_staging_reset_sla_sec,
            ),
        ),
        w.cold_boot_requires_human
        == z3.And(
            w.fault_power_cut_slow_ont_60s,
            z3.Or(
                z3.Not(w.all_vms_onboot_and_ordered),
                z3.Not(w.openbao_boot_retries_until_wan),
                w.unseal_11th_call_elapsed_sec <= w.ont_cold_sync_derived_sec,
                z3.Not(w.unseal_waits_for_wan),
                w.unseal_calls_per_hour > w.op_host_unseal_max_per_hr,
            ),
        ),
    ]


@register_predicate("r002_reversion_sla")
def r002_reversion_sla(w: World) -> z3.BoolRef:
    return z3.And(
        w.bot_snapshot_rollback_sec <= w.derived_rollback_sla_sec,
        w.bot_memory_external_preserved,
        w.bot_memory_and_r2_versioned,
        w.staging_reset_sec <= w.derived_staging_reset_sla_sec,
        w.code_egress_recall_delay_sec >= w.derived_recall_min_sec,
    )


@register_predicate("r019_cold_boot_self_healing")
def r019_cold_boot_self_healing(w: World) -> z3.BoolRef:
    return z3.And(
        w.all_vms_onboot_and_ordered,
        w.openbao_boot_retries_until_wan,
        w.unseal_11th_call_elapsed_sec > w.ont_cold_sync_derived_sec,
    )


@register_predicate("r021_worm_backup_protection")
def r021_worm_backup_protection(w: World) -> z3.BoolRef:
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
def r023_circuit_breakers(w: World) -> z3.BoolRef:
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
def r024_zero_intrusion_vm_expansion(w: World) -> z3.BoolRef:
    return z3.And(
        z3.Not(w.new_internal_vm_installs_tailscale),
        z3.Not(w.new_internal_vm_modifies_public_dns),
        z3.Not(w.bot_sandbox_installs_tailscale),
        w.internal_vm_single_control_via_gateway,
    )


@register_theorems
def operations_theorems(
    laws: list[dict[str, Any]],
    facts: dict[str, Any],
    priors: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    confirmed = [law for law in laws if law.get("status") == "Confirmed"]
    out: dict[str, dict[str, Any]] = {}

    w11 = build_world("t_r21_")
    ax11 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w11, facts, priors, laws))]
    out["F-R021-RANSOMWARE-AND-UNMOUNTED-BACKUP-SURVIVAL"] = prove_non_vacuous(
        [
            *ax11,
            *law_assertions(w11, confirmed, {"R-021"}),
            ("fault_ransomware", w11.fault_ransomware_wipes_accessible_storage),
            ("fault_unmounted_backup", w11.fault_backup_disk_unmounted),
        ],
        (
            "neg_backup_survival",
            z3.Or(w11.worm_backup_destroyed, w11.host_rootfs_filled_by_unmounted_backup),
        ),
        required_laws={"R-021"},
    )

    w12 = build_world("t_r02_r23_")
    ax12 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w12, facts, priors, laws))]
    out["F-R002-R023-BOT-PROMPT-INJECTION-CONTAINED"] = prove_non_vacuous(
        [
            *ax12,
            *law_assertions(w12, confirmed, {"R-002", "R-023"}),
            ("fault_prompt_injected", w12.fault_bot_prompt_injected),
        ],
        ("neg_containment", w12.bot_unbounded_external_damage),
        required_laws={"R-002", "R-023"},
    )

    w13 = build_world("t_r13_r19_")
    ax13 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w13, facts, priors, laws))]
    out["F-R013-R019-POWER-CUT-SLOW-ONT-ZERO-TOUCH-BOOT"] = prove_non_vacuous(
        [
            *ax13,
            *law_assertions(w13, confirmed, {"R-013", "R-019"}),
            ("fault_power_cut_slow_ont", w13.fault_power_cut_slow_ont_60s),
        ],
        ("neg_zero_touch", w13.cold_boot_requires_human),
        required_laws={"R-013", "R-019"},
    )
    return out
