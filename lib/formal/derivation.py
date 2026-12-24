"""L1 deductive Z3 axioms deriving bounds, RPO, compensating controls, and causal faults."""

from __future__ import annotations

from typing import Any

import z3

from lib.formal.priors import (
    derive_retry_breaker_k,
    derived_min_backup_disk_gib,
    derived_operation_bound_sec,
)


def batch3_derivation_axioms(
    w: Any,
    facts: dict[str, Any],
    priors: dict[str, Any],
) -> list[z3.BoolRef]:
    """Derive Batch 3 operational bounds, RPO, capability compensations, and fault semantics."""
    del facts
    topo = priors["replication_topologies"]
    cycles = topo["workload_cycles"]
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
        # L0 -> L1 empirical bound bindings.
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
        # L1 positivity bounds for L2 code and L3 alert parameters.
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
        # Deductive replication topology -> RPO axioms.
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
        # Deductive capability compensation: missing native header support requires TCP forwarder.
        w.deploy_zero_trust_authenticated
        == z3.Or(w.dokploy_provider_supports_cf_headers, w.deploy_uses_cf_tcp_tunnel_forwarder),
        # Causal fault-to-outcome equivalences (load-bearing proofs).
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
