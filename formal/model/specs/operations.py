"""L3-L5 reversion SLA, cold-boot, WORM backups, circuit breakers, and VM expansion specs."""

from __future__ import annotations

from typing import Any

import z3

from formal.engine.modules import compute_stratum_poset, load_modules
from formal.engine.prove import law_assertions, prove_non_vacuous
from formal.engine.registry import build_axioms, register_spec, register_theorems
from formal.model.specs.env_clauses import env_contract_clauses
from formal.model.world import World, build_world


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
        (
            "V-M3-02",
            "portal_access_replaces_authentik",
            z3.And(w.portal_uses_cloudflare_access, z3.Not(w.authentik_deployed)),
        ),
        *env_contract_clauses(w),
    ]


@register_spec("R-016", "r016_replaceability_and_rebuild")
def r016_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    import networkx as nx

    mods_doc = load_modules()
    poset = compute_stratum_poset(mods_doc)
    immunity_terms: list[z3.BoolRef] = []
    # Exact cycle-free poset homomorphism with zero free rank symbols:
    # (1) no self-edges, (2) no edge leaves below_or_eq, (3) no simple cycle inside any stratum.
    for d_name in w.unit_names:
        d = w.units[d_name]
        immunity_terms.append(z3.Not(w.unit_run_dep(d, d)))
        immunity_terms.append(z3.Not(w.unit_converge_dep(d, d)))
        immunity_terms.append(z3.Not(w.unit_can_damage(d, d)))
        allowed_below = poset.get(d_name, {d_name})
        for u_name in w.unit_names:
            if u_name == d_name or u_name in allowed_below:
                continue
            u = w.units[u_name]
            immunity_terms.append(z3.Not(w.unit_run_dep(d, u)))
            immunity_terms.append(z3.Not(w.unit_converge_dep(d, u)))
            immunity_terms.append(z3.Not(w.unit_can_damage(u, d)))

    by_stratum: dict[str, list[str]] = {}
    for u in mods_doc.get("units") or ():
        by_stratum.setdefault(str(u["stratum"]), []).append(str(u["id"]))
    for _, peers in sorted(by_stratum.items()):
        if len(peers) < 2:
            continue
        kg = nx.complete_graph(sorted(peers), create_using=nx.DiGraph)
        canon_cycles = sorted(
            {
                (*cyc[min_i:], *cyc[:min_i])
                for cyc in nx.simple_cycles(kg)
                for min_i in (min(range(len(cyc)), key=cyc.__getitem__),)
            }
        )
        for cyc in canon_cycles:
            k = len(cyc)
            step_terms = [
                z3.Or(
                    w.unit_run_dep(w.units[cyc[i]], w.units[cyc[(i + 1) % k]]),
                    w.unit_converge_dep(w.units[cyc[i]], w.units[cyc[(i + 1) % k]]),
                    w.unit_can_damage(w.units[cyc[(i + 1) % k]], w.units[cyc[i]]),
                )
                for i in range(k)
            ]
            immunity_terms.append(z3.Not(z3.And(*step_terms)))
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
        ("V-M2-07", "module_partition_clean", w.module_partition_clean),
        ("V-M2-07", "module_encapsulation_clean", w.module_encapsulation_clean),
        ("V-M2-07", "stratified_downward_fault_immunity", z3.And(*immunity_terms)),
        ("V-M2-10", "machines_have_converge_code", z3.Not(w.machine_without_converge_code)),
        ("V-M2-10", "planes_rebuild_demonstrated", w.plane_rebuild_demonstrated),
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


@register_spec("R-022", "r022_topological_monitoring_and_watchdog")
def r022_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        (
            "V-M1-01",
            "l1_rescue_roots_monitored_out_of_band",
            z3.And(w.host_outbound_cf, w.host_outbound_ts),
        ),
        ("V-M2-09", "dag_roots_monitored", w.unmonitored_dag_root_count == 0),
        ("V-M2-09", "dag_terminals_monitored", w.unmonitored_dag_terminal_count == 0),
        (
            "V-M2-09",
            "inactive_vps_no_false_prod_alert",
            z3.Implies(
                z3.Not(w.vps_federation_enabled_in_facts),
                z3.Not(w.vps_offline_triggers_home_prod_alert),
            ),
        ),
        ("V-M2-09", "all_eight_modules_monitored", w.unmonitored_module_count == 0),
        (
            "V-M2-09",
            "in_domain_monitors_heartbeat_guarded",
            w.in_domain_monitor_unguarded_count == 0,
        ),
        ("V-M2-09", "oob_deadman_chain_verified", w.oob_deadman_chain_live_verified),
        ("V-M2-09", "p0_detect_positive", w.p0_worst_case_detect_sec >= 1),
        (
            "V-M2-09",
            "p0_detect_plus_human_le_recovery",
            w.p0_worst_case_detect_sec + w.derived_human_intercept_sec
            <= w.derived_operator_recovery_budget_sec,
        ),
        (
            "V-M2-09",
            "tri_state_missing_or_stale_never_green",
            z3.Not(w.missing_or_stale_signal_evaluates_green),
        ),
        ("V-M2-09", "single_status_surface_aggregated", w.single_status_surface_present),
        (
            "V-M2-09",
            "sla_ledger_no_coalesce_backdating",
            z3.Not(w.sla_ledger_backdates_coalesce_window),
        ),
        (
            "V-M2-09",
            "channels_isolated_by_env_and_kind",
            w.alert_channels_isolated_by_env_and_kind,
        ),
        (
            "V-M2-09",
            "probe_debounce_ge_derived_k",
            w.monitor_probe_debounce_count >= w.derived_retry_breaker_k,
        ),
        ("V-M2-09", "im_alerts_only_on_real_fault", w.im_channel_alerts_only_on_real_fault),
        (
            "V-M2-09",
            "dag_root_cause_suppresses_cascades",
            w.monitor_suppresses_dag_child_cascades,
        ),
        ("V-M2-09", "heterogeneous_delivery_fallback", w.alert_fallback_channel_independent),
        (
            "V-M2-09",
            "monitor_zero_prod_write_creds",
            z3.Not(w.monitor_holds_prod_write_creds),
        ),
        (
            "V-M2-09",
            "monitor_daily_writes_within_quota",
            w.monitor_daily_writes <= w.monitor_platform_daily_write_quota,
        ),
        (
            "V-M2-09",
            "monitor_daily_invocations_within_quota",
            w.monitor_daily_invocations <= w.monitor_platform_daily_invocation_quota,
        ),
        (
            "V-M2-09",
            "public_fallback_enum_sanitized",
            z3.Not(w.monitor_public_surface_leaks_raw_detail),
        ),
        (
            "V-M2-09",
            "d1_three_table_decouples_kv_pool",
            z3.And(
                w.monitor_uses_d1_backend,
                z3.Not(w.monitor_kv_bound_to_worker),
                w.d1_three_table_schema_complete,
            ),
        ),
        (
            "V-M2-09",
            "hb_closed_loop_k_under_cron",
            z3.And(
                w.watchdog_hb_interval_sec >= 1,
                w.watchdog_hb_miss_multiplier >= w.derived_retry_breaker_k,
                w.watchdog_hb_stale_sec >= w.min_k_hb_stale_sec,
                w.watchdog_hb_stale_sec < w.watchdog_cron_interval_sec,
            ),
        ),
        (
            "V-M2-09",
            "sla_hourly_bucket_accounting",
            z3.And(
                w.sla_bucket_width_sec == 3600,
                w.sla_dark_hour_expected >= 1,
                w.sla_dark_hour_received == 0,
                w.sla_dark_hour_healthy == 0,
                w.sla_bad_hb_healthy_count == 0,
                w.sla_burst_received <= w.sla_burst_expected,
                w.sla_burst_healthy >= 1,
                w.sla_burst_healthy <= w.sla_burst_received,
            ),
        ),
        (
            "V-M2-09",
            "sla_hundred_year_footprint_within_d1",
            z3.And(
                w.monitored_sla_source_count >= 1,
                w.d1_sla_hourly_row_bytes >= 1,
                w.d1_sla_hourly_row_bytes <= w.max_sla_hourly_row_bytes,
                w.sla_hundred_year_projected_bytes <= w.d1_single_db_byte_quota,
            ),
        ),
        (
            "V-M2-09",
            "monitor_daily_reads_within_quota",
            w.monitor_daily_reads <= w.monitor_platform_daily_read_quota,
        ),
        (
            "V-M2-09",
            "watchdog_cron_triggers_within_quota",
            z3.And(
                w.watchdog_cron_trigger_count >= 1,
                w.watchdog_cron_trigger_count <= w.monitor_platform_cron_quota,
            ),
        ),
        (
            "V-M2-09",
            "watchdog_subrequests_within_quota",
            z3.And(
                w.watchdog_max_subrequests_per_run >= 1,
                w.watchdog_max_subrequests_per_run <= w.monitor_platform_subrequest_quota,
            ),
        ),
        (
            "V-M2-09",
            "weekly_email_channel_heartbeat_active",
            z3.And(
                w.email_heartbeat_period_sec >= w.diurnal_cycle_hours * 3600,
                w.email_heartbeat_period_sec <= w.weekly_cycle_hours * 3600,
                w.email_heartbeat_failure_surfaces_fault,
                w.email_daily_send_cap >= 1,
                w.email_daily_send_cap <= w.resend_daily_email_quota,
            ),
        ),
        (
            "V-M2-09",
            "schedule_table_governs_ephemeral_reports",
            z3.And(
                w.schedule_table_tracks_report_cadences,
                z3.Not(w.watchdog_workflow_writes_git_contents),
            ),
        ),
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


@register_spec("R-020", "r020_declarative_release_train")
def r020_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        (
            "V-M2-07",
            "one_service_one_stack_module",
            w.dokploy_provider_outside_stack_module == 0,
        ),
        ("V-M2-07", "dual_mode_triggers_all_envs", w.dual_mode_triggers_all_envs),
        ("V-M2-07", "serial_single_lane_runs", w.release_train_max_active_runs <= 1),
        ("V-M2-07", "no_cancel_in_progress", z3.Not(w.release_train_cancel_in_progress)),
        ("V-M2-07", "preview_destroyed_after_run", w.preview_ephemeral_destroyed_after_run),
        ("V-M2-07", "no_red_or_empty_train_minted", z3.Not(w.red_or_empty_preview_mints_train)),
        ("V-M2-07", "red_rollback_ge_prod_pin", w.red_candidate_rollback_ge_prod),
        (
            "V-M2-07",
            "same_manifest_and_digest_across_envs",
            w.train_manifest_digest_identical_across_envs,
        ),
        ("V-M2-07", "staging_no_full_prod_dump", z3.Not(w.staging_holds_full_prod_dump)),
        (
            "V-M2-07",
            "staging_reset_le_derived_sla",
            w.staging_reset_sec <= w.derived_staging_reset_sla_sec,
        ),
        ("V-M2-07", "prod_hooks_strictly_readonly", w.prod_hook_mutating_task_count == 0),
        ("V-M2-10", "agent_runs_todo_routine", w.agent_todo_routine_demonstrated),
        (
            "V-M3-04",
            "staging_seed_benchmark_and_reset_ready",
            z3.And(
                w.staging_benchmark_hook_wired,
                z3.Not(w.staging_holds_full_prod_dump),
                w.staging_reset_sec <= w.derived_staging_reset_sla_sec,
            ),
        ),
    ]


@register_theorems
def operations_theorems(
    laws: list[dict[str, Any]],
    facts: dict[str, Any],
    priors: dict[str, Any],
    ctx: z3.Context | None = None,
) -> dict[str, dict[str, Any]]:
    confirmed = [law for law in laws if law.get("status") == "Confirmed"]
    w = build_world("t_strata_", facts=facts, ctx=ctx)
    poset = compute_stratum_poset(load_modules())
    ax = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w, facts, priors, laws))]
    # Cut: L0_Cloud, L1_Rescue, and L2_CloudEdge base units are fault-free;
    # L2_HomeNet, every home-pool runtime unit (L3+), and parallel branches crash.
    protected = ("MOD-02", "MOD-04.edge", "MOD-08.watchdog")
    intact_strata = {u for d in protected for u in poset[d]}
    fault_assertions: list[tuple[str, z3.BoolRef]] = []
    for uname in w.unit_names:
        u = w.units[uname]
        if uname in intact_strata:
            fault_assertions.append((f"base_ok_{uname}", z3.Not(w.unit_self_fault(u))))
        else:
            fault_assertions.append((f"upper_fault_{uname}", w.unit_self_fault(u)))
            fault_assertions.append((f"upper_down_{uname}", z3.Not(w.unit_up(u))))
    survival = z3.And(
        *[
            z3.And(w.unit_healthy(w.units[d]), w.unit_convergeable(w.units[d]))
            for d in protected
        ]
    )
    w_mon = build_world("t_mon_", facts=facts, ctx=ctx)
    ax_mon = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w_mon, facts, priors, laws))]
    mon_survival = z3.And(
        z3.Not(w_mon.p0_fault_silently_missed),
        z3.Not(w_mon.vps_offline_triggers_home_prod_alert),
    )
    return {
        "F-STRATA-UPPER-CRASH-LOWER-UNAFFECTED": prove_non_vacuous(
            [*ax, *law_assertions(w, confirmed, {"R-016"}), *fault_assertions],
            ("neg_lower_survival", z3.Not(survival)),
            required_laws={"R-016"},
            world=w,
        ),
        "F-MONITOR-UPPER-CRASH-NO-SILENT-FAILURE": prove_non_vacuous(
            [
                *ax_mon,
                *law_assertions(w_mon, confirmed, {"R-009", "R-022"}),
                ("home_inband_down", w_mon.home_inband_monitor_down),
            ],
            ("neg_no_silent_or_vps_false_alarm", z3.Not(mon_survival)),
            required_laws={"R-009", "R-022"},
            world=w_mon,
        ),
    }


