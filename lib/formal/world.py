"""Symbolic Z3 world schema with dynamic EnumSort + TransitiveClosure network graph."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, fields
from typing import Any

import z3

from lib.engine.modules import load_modules
from lib.engine.paths import load_facts

__all__ = [
    "GRAPH_EDGE_FIELDS",
    "UNIT_GRAPH_EDGE_FIELDS",
    "World",
    "build_world",
    "eval_true_graph_edges",
    "reaches_via_ssh_pivots",
    "scalar_world_field_names",
    "z3_backoff_elapsed",
]
_GRAPH_CACHE: dict[tuple[str, tuple[str, ...], tuple[str, ...]], tuple[Any, ...]] = {}
_NON_SCALAR_FIELDS = frozenset(
    {
        "prefix",
        "machine_names",
        "node_names",
        "node_sort",
        "nodes",
        "ssh_edge",
        "tc_ssh",
        "any_flow_edge",
        "prod_s3_edge",
        "bao_edge",
        "ctrl_edge",
        "non_telemetry_data_edge",
        "unit_names",
        "unit_sort",
        "units",
        "unit_run_dep",
        "unit_converge_dep",
        "unit_can_damage",
        "unit_self_fault",
        "unit_up",
        "unit_healthy",
        "unit_convergeable",
    }
)
GRAPH_EDGE_FIELDS = (
    "ssh_edge",
    "any_flow_edge",
    "prod_s3_edge",
    "bao_edge",
    "ctrl_edge",
    "non_telemetry_data_edge",
)
UNIT_GRAPH_EDGE_FIELDS = (
    "unit_run_dep",
    "unit_converge_dep",
    "unit_can_damage",
)


@dataclass(frozen=True)
class World:
    """Single Z3 architectural state: principals, nodes, dynamic graph, SLAs, and faults."""

    # 1. L0 Principals, Custody & Trust Root (R-001, R-017, R-018)
    owner_identity_count: z3.ArithRef
    judicial_identity_count: z3.ArithRef
    bot_identity_count: z3.ArithRef
    entry_only_identity_count: z3.ArithRef
    total_identity_count: z3.ArithRef
    owner_cred_on_any_machine: z3.BoolRef
    ai_holds_infra_custody: z3.BoolRef
    bot_access_ai_or_prod_vault: z3.BoolRef
    bot_access_prod_or_backup_r2: z3.BoolRef
    bot_access_ops_shared_chrome: z3.BoolRef
    staging_access_prod_vault_or_dokploy: z3.BoolRef
    staging_access_prod_or_backup_r2: z3.BoolRef
    owner_pr_includes_causal_closure: z3.BoolRef
    ruleset_requires_codeowner: z3.BoolRef
    owner_in_bypass_actors: z3.BoolRef
    owner_can_self_merge: z3.BoolRef
    collaborators_only_pr: z3.BoolRef
    external_wf_approval_required: z3.BoolRef
    gh_prod_env_requires_owner_on_main: z3.BoolRef
    repo_secrets_hold_prod_creds: z3.BoolRef
    public_hygiene_clean: z3.BoolRef
    actions_sha_pinned: z3.BoolRef
    codeowners_locks_trust_root: z3.BoolRef
    retired_runner_present: z3.BoolRef
    ai_can_weaken_own_gate: z3.BoolRef
    main_merge_mutates_prod: z3.BoolRef
    single_iac_pointer: z3.BoolRef
    unapproved_main_facts_read: z3.BoolRef
    prod_uses_train_tag_and_dual_approval: z3.BoolRef
    ci_holds_rescue_or_pve_creds: z3.BoolRef
    plan_deps_covered_by_pr_trigger: z3.BoolRef
    gh_ruleset_requires_ci_and_iac_gate: z3.BoolRef
    iac_gate_fails_unless_plan_succeeds: z3.BoolRef
    pr_plan_gate_blocks_broken_plan: z3.BoolRef
    push_without_pin_runs_prod_job: z3.BoolRef
    apply_rechecks_approved_pr_head_plan: z3.BoolRef

    # 2. L1-L2 Nodes, Quotas & Unified Capacity (R-003, R-019, R-024, R-026)
    host_usable_ram_gb: z3.ArithRef
    prior_host_usable_ram_gb: z3.ArithRef
    host_cluster_vcpu: z3.ArithRef
    prior_host_cluster_vcpu: z3.ArithRef
    max_vm_vcpu: z3.ArithRef
    prod_cpu_weight: z3.ArithRef
    nonprod_cpu_weight: z3.ArithRef
    net_gw_balloon: z3.BoolRef
    net_gw_swap_gb: z3.ArithRef
    data_ctrl_balloon: z3.BoolRef
    data_db_container_swap: z3.BoolRef
    burst_balloon: z3.BoolRef
    burst_swap_gb: z3.ArithRef
    burst_container_dynamic_overcommit: z3.BoolRef
    host_reserved_ram_gb: z3.ArithRef
    ops00_ram_gb: z3.ArithRef
    pool_ram_budget_gb: z3.ArithRef
    pool_min_ram_gb: z3.ArithRef
    pool_max_ram_gb: z3.ArithRef
    guest_min_ram_gb: z3.ArithRef
    guest_max_ram_gb: z3.ArithRef
    total_min_ram_gb: z3.ArithRef
    total_max_ram_gb: z3.ArithRef
    total_disk_gib: z3.ArithRef
    thin_pool_gib: z3.ArithRef
    thin_pool_max_pct: z3.ArithRef
    all_disks_discard_enabled: z3.BoolRef
    vps_restore_drills_before_wipe: z3.ArithRef
    vps_min_restore_drills: z3.ArithRef
    all_vms_onboot_and_ordered: z3.BoolRef
    keep_vms_dual_delete_protected: z3.BoolRef
    new_internal_vm_installs_tailscale: z3.BoolRef
    new_internal_vm_modifies_public_dns: z3.BoolRef
    bot_sandbox_installs_tailscale: z3.BoolRef
    internal_vm_single_control_via_gateway: z3.BoolRef
    ops00_is_physical_workstation: z3.BoolRef
    ops00_host_ram_footprint_gb: z3.ArithRef
    ops00_freed_host_ram_gb: z3.ArithRef

    # 3. L1-L2 Topology, Rescue & Multi-Hop Reachability (R-004, R-005, R-008..R-012, R-028)
    inbound_wan_port_count: z3.ArithRef
    host_accepts_public_ipv6_ra: z3.BoolRef
    pool_outbound_tcp25_allowed: z3.BoolRef
    host_outbound_cf: z3.BoolRef
    host_outbound_ts: z3.BoolRef
    cf_up: z3.BoolRef
    ts_up: z3.BoolRef
    gw_up: z3.BoolRef
    cf_edge_policy_present: z3.BoolRef
    cf_local_audtag_enforced: z3.BoolRef
    cf_rescue_unauthed_exposed: z3.BoolRef
    rescue_via_cf: z3.BoolRef
    rescue_via_ts: z3.BoolRef
    rescue_survives: z3.BoolRef
    root_ssh_disabled: z3.BoolRef
    ts_node_count: z3.ArithRef
    ts_max_nodes: z3.ArithRef
    rescue_managed_by_iac: z3.BoolRef
    iac_token_scoped_to_pool: z3.BoolRef
    workstation_fw_restricted_to_host: z3.BoolRef
    host_rollback_timer_minutes: z3.ArithRef
    host_rollback_max_minutes: z3.ArithRef
    host_manual_edit_logged_to_drive: z3.BoolRef
    non_gw_ipfilter_enabled: z3.BoolRef
    gw_inner_ipfilter_enabled: z3.BoolRef
    gw_outer_ipfilter_enabled: z3.BoolRef
    ts_gw_reaches_host_or_ops: z3.BoolRef
    home_lan_device_reaches_ops: z3.BoolRef
    pool_reaches_home_lan_multihop: z3.BoolRef
    nonprod_reaches_prod_multihop: z3.BoolRef
    nonprod_reaches_prod_s3_multihop: z3.BoolRef
    bot_reaches_prod_multihop: z3.BoolRef
    bot_reaches_prod_s3_multihop: z3.BoolRef
    bot_reaches_openbao_or_dokploy_multihop: z3.BoolRef
    nonprod_reaches_non_telemetry_data_multihop: z3.BoolRef
    reverse_prod_or_data_to_nonprod: z3.BoolRef
    inbound_to_bot_sandbox: z3.BoolRef
    vps_flow_exceeds_canary_allowlist: z3.BoolRef
    single_editable_facts_source: z3.BoolRef
    derived_files_parity_checked: z3.BoolRef
    names_bijective: z3.BoolRef
    internal_dns_public_records: z3.ArithRef
    wg_home_initiated_only: z3.BoolRef
    vps_public_non_wg_open_ports: z3.ArithRef
    vps_initiates_to_home_or_ctrl: z3.BoolRef
    web_desktop_and_tty_available: z3.BoolRef
    https_browser_rescue_proxy_up: z3.BoolRef
    alt_https_idp_rescue_up: z3.BoolRef
    browser_rescue_locally_verified: z3.BoolRef
    unauthed_browser_rescue_exposed: z3.BoolRef
    access_browser_app_count: z3.ArithRef
    min_rescue_browser_apps: z3.ArithRef
    access_bypass_outside_vnc_ws: z3.BoolRef
    home_runtime_depends_on_vps: z3.BoolRef
    vps_offline_days: z3.ArithRef
    vps_min_offline_autonomy_days: z3.ArithRef
    vps_federation_enabled_in_facts: z3.BoolRef
    vps_coupled_extra_downtime_c_hr: z3.ArithRef
    total_expected_downtime_c_hr: z3.ArithRef
    egress_vm_slot_reserved_and_disjoint: z3.BoolRef
    node2_subnet_reserved_and_disjoint: z3.BoolRef
    egress_vm_outbound_via_vps_only: z3.BoolRef
    egress_vm_reaches_prod_or_ctrl_or_lan: z3.BoolRef

    # 4. L3-L5 Configs, Secrets, Backups & Recovery SLAs (R-002, R-003, R-013, R-019, R-021, R-023)
    annual_downtime_budget_c_hr: z3.ArithRef
    baseline_expected_downtime_c_hr: z3.ArithRef
    black_swan_fiber_c_hr: z3.ArithRef
    mitigation_min_saved_c_hr: z3.ArithRef
    mitigation_has_cost: z3.BoolRef
    mitigation_downtime_only: z3.BoolRef
    mitigation_saved_c_hr: z3.ArithRef
    unpruned_rejected_mitigation_count: z3.ArithRef
    connect_server_deployed: z3.BoolRef
    reusable_ts_auth_key_in_op: z3.BoolRef
    runtime_op_qps: z3.ArithRef
    host_unseal_wan_probe_sec: z3.ArithRef
    post_wan_unseal_lag_sec: z3.ArithRef
    post_wan_recovery_ceiling_sec: z3.ArithRef
    unseal_backoff_initial_sec: z3.ArithRef
    unseal_backoff_multiplier: z3.ArithRef
    unseal_backoff_cap_sec: z3.ArithRef
    unseal_11th_call_elapsed_sec: z3.ArithRef
    unseal_calls_per_hour: z3.ArithRef
    op_host_unseal_max_per_hr: z3.ArithRef
    daily_op_cli_calls: z3.ArithRef
    op_system_max_cli_per_day: z3.ArithRef
    op_cli_http_fanout: z3.ArithRef
    op_account_daily_http_limit: z3.ArithRef
    secrets_tmpfs_only: z3.BoolRef
    bot_snapshot_rollback_sec: z3.ArithRef
    derived_rollback_sla_sec: z3.ArithRef
    bot_memory_external_preserved: z3.BoolRef
    bot_memory_and_r2_versioned: z3.BoolRef
    staging_reset_sec: z3.ArithRef
    derived_staging_reset_sla_sec: z3.ArithRef
    code_egress_recall_delay_sec: z3.ArithRef
    derived_recall_min_sec: z3.ArithRef
    openbao_boot_retries_until_wan: z3.BoolRef
    ont_cold_sync_derived_sec: z3.ArithRef
    reject_wan_write_coupling: z3.BoolRef
    prod_data_reproducible_in_diurnal_cycle: z3.BoolRef
    prod_uses_sync_replication: z3.BoolRef
    diurnal_cycle_hours: z3.ArithRef
    weekly_cycle_hours: z3.ArithRef
    code_prod_backup_period_hours: z3.ArithRef
    code_prod_backup_max_run_hours: z3.ArithRef
    code_nonprod_backup_period_hours: z3.ArithRef
    code_nonprod_backup_max_run_hours: z3.ArithRef
    prod_derived_rpo_hours: z3.ArithRef
    nonprod_derived_rpo_hours: z3.ArithRef
    alert_daily_backup_stale_hours: z3.ArithRef
    alert_weekly_backup_stale_hours: z3.ArithRef
    code_auto_integrity_verify_hours: z3.ArithRef
    cold_restore_derived_hours: z3.ArithRef
    worm_lock_enabled: z3.BoolRef
    worm_retention_days: z3.ArithRef
    worm_machine_token_can_delete: z3.BoolRef
    backup_mount_verified_before_write: z3.BoolRef
    host_backup_disk_gib: z3.ArithRef
    derived_min_backup_disk_gib: z3.ArithRef
    object_store_has_disk_full_safety: z3.BoolRef
    docker_driver_has_cgroupv2_xfs_safety: z3.BoolRef
    dokploy_provider_supports_cf_headers: z3.BoolRef
    deploy_uses_cf_tcp_tunnel_forwarder: z3.BoolRef
    deploy_zero_trust_authenticated: z3.BoolRef
    code_storage_halt_pct: z3.ArithRef
    alert_storage_warn_pct: z3.ArithRef
    max_daily_ingest_growth_pct: z3.ArithRef
    operator_reaction_days: z3.ArithRef
    storage_watchdog_auto_halt: z3.BoolRef
    container_autostart_and_arp_check: z3.BoolRef
    l4_upstream_hard_quota_enforced: z3.BoolRef
    code_same_error_retry_max: z3.ArithRef
    derived_retry_breaker_k: z3.ArithRef
    alert_error_page_threshold: z3.ArithRef
    alert_pages_on_breaker_open: z3.BoolRef
    sdk_requires_app_code_rewrite: z3.BoolRef
    app_releases_require_infra_ledger: z3.BoolRef
    authentik_deployed: z3.BoolRef
    telemetry_outage_breaks_health: z3.BoolRef
    component_swap_touch_points: z3.ArithRef
    max_swap_touch_points: z3.ArithRef
    platform_swap_exceptions: z3.ArithRef
    max_platform_exceptions: z3.ArithRef
    dokploy_provider_outside_stack_module: z3.ArithRef
    sidecar_configs_inlined_in_compose: z3.BoolRef
    external_rebuild_source_count: z3.ArithRef
    max_external_rebuild_sources: z3.ArithRef
    irreplaceable_local_only_state: z3.BoolRef
    release_train_max_active_runs: z3.ArithRef
    release_train_cancel_in_progress: z3.BoolRef
    dual_mode_triggers_all_envs: z3.BoolRef
    preview_ephemeral_destroyed_after_run: z3.BoolRef
    red_or_empty_preview_mints_train: z3.BoolRef
    red_candidate_rollback_ge_prod: z3.BoolRef
    train_manifest_digest_identical_across_envs: z3.BoolRef
    staging_holds_full_prod_dump: z3.BoolRef
    prod_hook_mutating_task_count: z3.ArithRef
    unmonitored_dag_root_count: z3.ArithRef
    unmonitored_dag_terminal_count: z3.ArithRef
    unmonitored_module_count: z3.ArithRef
    vps_offline_triggers_home_prod_alert: z3.BoolRef
    in_domain_monitor_unguarded_count: z3.ArithRef
    oob_deadman_chain_live_verified: z3.BoolRef
    p0_worst_case_detect_sec: z3.ArithRef
    derived_human_intercept_sec: z3.ArithRef
    derived_operator_recovery_budget_sec: z3.ArithRef
    missing_or_stale_signal_evaluates_green: z3.BoolRef
    single_status_surface_present: z3.BoolRef
    sla_ledger_backdates_coalesce_window: z3.BoolRef
    alert_channels_isolated_by_env_and_kind: z3.BoolRef
    monitor_probe_debounce_count: z3.ArithRef
    im_channel_alerts_only_on_real_fault: z3.BoolRef
    monitor_suppresses_dag_child_cascades: z3.BoolRef
    alert_fallback_channel_independent: z3.BoolRef
    monitor_holds_prod_write_creds: z3.BoolRef
    monitor_uses_d1_backend: z3.BoolRef
    monitor_quota_tier_is_d1: z3.BoolRef
    monitor_kv_bound_to_worker: z3.BoolRef
    d1_three_table_schema_complete: z3.BoolRef
    watchdog_cron_interval_sec: z3.ArithRef
    watchdog_hb_interval_sec: z3.ArithRef
    watchdog_hb_miss_multiplier: z3.ArithRef
    watchdog_hb_stale_sec: z3.ArithRef
    min_k_hb_stale_sec: z3.ArithRef
    sla_bucket_width_sec: z3.ArithRef
    monitored_sla_source_count: z3.ArithRef
    sla_hourly_tracks_expected_received_healthy: z3.BoolRef
    sla_hundred_year_projected_bytes: z3.ArithRef
    d1_single_db_byte_quota: z3.ArithRef
    monitor_daily_writes: z3.ArithRef
    monitor_platform_daily_write_quota: z3.ArithRef
    monitor_daily_reads: z3.ArithRef
    monitor_platform_daily_read_quota: z3.ArithRef
    watchdog_cron_trigger_count: z3.ArithRef
    monitor_platform_cron_quota: z3.ArithRef
    watchdog_max_subrequests_per_run: z3.ArithRef
    monitor_platform_subrequest_quota: z3.ArithRef
    email_heartbeat_period_sec: z3.ArithRef
    email_heartbeat_failure_surfaces_fault: z3.BoolRef
    email_daily_send_cap: z3.ArithRef
    resend_daily_email_quota: z3.ArithRef
    schedule_table_tracks_report_cadences: z3.BoolRef
    monitor_daily_invocations: z3.ArithRef
    monitor_platform_daily_invocation_quota: z3.ArithRef
    monitor_public_surface_leaks_raw_detail: z3.BoolRef
    home_inband_monitor_down: z3.BoolRef
    p0_fault_silently_missed: z3.BoolRef
    control_plane_glue_lines: z3.ArithRef
    declarative_compose_lines: z3.ArithRef
    max_glue_to_compose_ratio: z3.ArithRef
    infra_duplicates_app_test_glue: z3.BoolRef
    large_online_objects_direct_r2: z3.BoolRef
    large_object_threshold_mb: z3.ArithRef
    large_object_hairpins_home_uplink: z3.BoolRef

    # 5. Module 6-Facet Contract & Stratified CI Controls (R-013, R-016, R-017)
    module_partition_clean: z3.BoolRef
    module_encapsulation_clean: z3.BoolRef
    verifier_clean_env_isolated: z3.BoolRef
    ci_secrets_ratchet_held: z3.BoolRef
    ci_secrets_o1_bounded: z3.BoolRef
    pre_merge_write_debt_bounded: z3.BoolRef
    pre_merge_zero_write_creds: z3.BoolRef
    m3_migration_one_way_ssh_only: z3.BoolRef
    compose_hardcoded_internal_ip_count: z3.ArithRef
    portal_uses_cloudflare_access: z3.BoolRef
    prod_s3_dedicated_disk_gib: z3.ArithRef
    staging_benchmark_hook_wired: z3.BoolRef
    public_routes_pinned_in_production: z3.BoolRef

    # 6. Dynamic Z3 EnumSort + TransitiveClosure Network Graph (non-scalar metadata)
    prefix: str
    machine_names: tuple[str, ...]
    node_names: tuple[str, ...]
    node_sort: z3.DatatypeSortRef
    nodes: dict[str, z3.DatatypeRef]
    ssh_edge: z3.FuncDeclRef
    tc_ssh: z3.FuncDeclRef
    any_flow_edge: z3.FuncDeclRef
    prod_s3_edge: z3.FuncDeclRef
    bao_edge: z3.FuncDeclRef
    ctrl_edge: z3.FuncDeclRef
    non_telemetry_data_edge: z3.FuncDeclRef

    # 7. Dynamic Z3 EnumSort + TransitiveClosure Module Unit Poset Graph
    unit_names: tuple[str, ...]
    unit_sort: z3.DatatypeSortRef
    units: dict[str, z3.DatatypeRef]
    unit_run_dep: z3.FuncDeclRef
    unit_converge_dep: z3.FuncDeclRef
    unit_can_damage: z3.FuncDeclRef
    unit_self_fault: z3.FuncDeclRef
    unit_up: z3.FuncDeclRef
    unit_healthy: z3.FuncDeclRef
    unit_convergeable: z3.FuncDeclRef


def scalar_world_field_names() -> tuple[str, ...]:
    """Return all scalar Z3 BoolRef/ArithRef field names declared on World."""
    return tuple(f.name for f in fields(World) if f.name not in _NON_SCALAR_FIELDS)


def build_world(
    prefix: str = "",
    facts: dict[str, Any] | None = None,
    *,
    ctx: z3.Context | None = None,
) -> World:
    """Instantiate scalar Z3 symbols and dynamic EnumSort/TransitiveClosure graph relations."""
    ref_facts = facts if facts is not None else load_facts()
    machine_names = tuple(sorted((ref_facts.get("machines") or {}).keys()))
    node_names = (*machine_names, "home_lan")
    modules_doc = load_modules()
    unit_names = tuple(sorted(str(u["id"]) for u in (modules_doc.get("units") or ())))
    digest = hashlib.sha256(
        ",".join((*node_names, "|", *unit_names)).encode("utf-8")
    ).hexdigest()[:8]
    uid = f"{prefix}g{digest}_"
    if ctx is not None:
        bool_sort = z3.BoolSort(ctx=ctx)
        node_sort, consts = z3.EnumSort(f"{uid}Node", [f"{uid}{n}" for n in node_names], ctx=ctx)
        nodes = dict(zip(node_names, consts, strict=True))
        ssh_edge = z3.Function(f"{uid}ssh_edge", node_sort, node_sort, bool_sort)
        tc_ssh = z3.TransitiveClosure(ssh_edge)
        unit_sort, uconsts = z3.EnumSort(
            f"{uid}Unit", [f"{uid}u_{n}" for n in unit_names], ctx=ctx
        )
        units = dict(zip(unit_names, uconsts, strict=True))
        unit_run_dep = z3.Function(f"{uid}unit_run_dep", unit_sort, unit_sort, bool_sort)
        unit_converge_dep = z3.Function(
            f"{uid}unit_converge_dep", unit_sort, unit_sort, bool_sort
        )
        unit_can_damage = z3.Function(f"{uid}unit_can_damage", unit_sort, unit_sort, bool_sort)
        graph_tuple = (
            node_sort,
            nodes,
            ssh_edge,
            tc_ssh,
            z3.Function(f"{uid}any_flow_edge", node_sort, node_sort, bool_sort),
            z3.Function(f"{uid}prod_s3_edge", node_sort, node_sort, bool_sort),
            z3.Function(f"{uid}bao_edge", node_sort, node_sort, bool_sort),
            z3.Function(f"{uid}ctrl_edge", node_sort, node_sort, bool_sort),
            z3.Function(f"{uid}non_telemetry_data_edge", node_sort, node_sort, bool_sort),
            unit_sort,
            units,
            unit_run_dep,
            unit_converge_dep,
            unit_can_damage,
            z3.Function(f"{uid}unit_self_fault", unit_sort, bool_sort),
            z3.Function(f"{uid}unit_up", unit_sort, bool_sort),
            z3.Function(f"{uid}unit_healthy", unit_sort, bool_sort),
            z3.Function(f"{uid}unit_convergeable", unit_sort, bool_sort),
        )
    else:
        cache_key = (prefix, node_names, unit_names)
        if cache_key not in _GRAPH_CACHE:
            node_sort, consts = z3.EnumSort(f"{uid}Node", [f"{uid}{n}" for n in node_names])
            nodes = dict(zip(node_names, consts, strict=True))
            ssh_edge = z3.Function(f"{uid}ssh_edge", node_sort, node_sort, z3.BoolSort())
            tc_ssh = z3.TransitiveClosure(ssh_edge)
            unit_sort, uconsts = z3.EnumSort(f"{uid}Unit", [f"{uid}u_{n}" for n in unit_names])
            units = dict(zip(unit_names, uconsts, strict=True))
            unit_run_dep = z3.Function(f"{uid}unit_run_dep", unit_sort, unit_sort, z3.BoolSort())
            unit_converge_dep = z3.Function(
                f"{uid}unit_converge_dep", unit_sort, unit_sort, z3.BoolSort()
            )
            unit_can_damage = z3.Function(
                f"{uid}unit_can_damage", unit_sort, unit_sort, z3.BoolSort()
            )
            _GRAPH_CACHE[cache_key] = (
                node_sort,
                nodes,
                ssh_edge,
                tc_ssh,
                z3.Function(f"{uid}any_flow_edge", node_sort, node_sort, z3.BoolSort()),
                z3.Function(f"{uid}prod_s3_edge", node_sort, node_sort, z3.BoolSort()),
                z3.Function(f"{uid}bao_edge", node_sort, node_sort, z3.BoolSort()),
                z3.Function(f"{uid}ctrl_edge", node_sort, node_sort, z3.BoolSort()),
                z3.Function(
                    f"{uid}non_telemetry_data_edge", node_sort, node_sort, z3.BoolSort()
                ),
                unit_sort,
                units,
                unit_run_dep,
                unit_converge_dep,
                unit_can_damage,
                z3.Function(f"{uid}unit_self_fault", unit_sort, z3.BoolSort()),
                z3.Function(f"{uid}unit_up", unit_sort, z3.BoolSort()),
                z3.Function(f"{uid}unit_healthy", unit_sort, z3.BoolSort()),
                z3.Function(f"{uid}unit_convergeable", unit_sort, z3.BoolSort()),
            )
        graph_tuple = _GRAPH_CACHE[cache_key]
    (
        node_sort,
        nodes,
        ssh_edge,
        tc_ssh,
        any_flow_edge,
        prod_s3_edge,
        bao_edge,
        ctrl_edge,
        non_telemetry_data_edge,
        unit_sort,
        units,
        unit_run_dep,
        unit_converge_dep,
        unit_can_damage,
        unit_self_fault,
        unit_up,
        unit_healthy,
        unit_convergeable,
    ) = graph_tuple
    kwargs: dict[str, Any] = {
        "prefix": prefix,
        "machine_names": machine_names,
        "node_names": node_names,
        "node_sort": node_sort,
        "nodes": nodes,
        "ssh_edge": ssh_edge,
        "tc_ssh": tc_ssh,
        "any_flow_edge": any_flow_edge,
        "prod_s3_edge": prod_s3_edge,
        "bao_edge": bao_edge,
        "ctrl_edge": ctrl_edge,
        "non_telemetry_data_edge": non_telemetry_data_edge,
        "unit_names": unit_names,
        "unit_sort": unit_sort,
        "units": units,
        "unit_run_dep": unit_run_dep,
        "unit_converge_dep": unit_converge_dep,
        "unit_can_damage": unit_can_damage,
        "unit_self_fault": unit_self_fault,
        "unit_up": unit_up,
        "unit_healthy": unit_healthy,
        "unit_convergeable": unit_convergeable,
    }
    for f in fields(World):
        if f.name in _NON_SCALAR_FIELDS:
            continue
        sym_name = f"{prefix}{f.name}"
        if f.type is z3.BoolRef or f.type == "z3.BoolRef":
            kwargs[f.name] = z3.Bool(sym_name, ctx=ctx) if ctx is not None else z3.Bool(sym_name)
        elif f.type is z3.ArithRef or f.type == "z3.ArithRef":
            kwargs[f.name] = z3.Int(sym_name, ctx=ctx) if ctx is not None else z3.Int(sym_name)
        else:
            raise TypeError(f"Unsupported World field type for {f.name}: {f.type!r}")
    return World(**kwargs)


def reaches_via_ssh_pivots(w: World, src: str, dst: str, edge_fn: z3.FuncDeclRef) -> z3.BoolRef:
    """Finite ground unrolling of edge_fn(src,dst) | tc_ssh(src,dst) | tc_ssh(src,m)&edge(m,dst)."""
    u, t = w.nodes[src], w.nodes[dst]
    terms: list[z3.BoolRef] = [edge_fn(u, t), w.tc_ssh(u, t)]
    for m_name in w.node_names:
        if m_name in {src, dst}:
            continue
        m = w.nodes[m_name]
        terms.append(z3.And(w.tc_ssh(u, m), edge_fn(m, t)))
    return z3.Or(*terms)


def eval_true_graph_edges(w: World, model: z3.ModelRef) -> dict[str, str]:
    """Return deterministic dict of node and unit graph edges evaluated True in model."""
    out: dict[str, str] = {}
    for rel_name in GRAPH_EDGE_FIELDS:
        fn = getattr(w, rel_name)
        for u_name in w.node_names:
            for v_name in w.node_names:
                if u_name == v_name:
                    continue
                val = model.evaluate(fn(w.nodes[u_name], w.nodes[v_name]), model_completion=True)
                if z3.is_true(val):
                    out[f"{rel_name}({u_name}->{v_name})"] = "True"
    for rel_name in UNIT_GRAPH_EDGE_FIELDS:
        fn = getattr(w, rel_name)
        for u_name in w.unit_names:
            for v_name in w.unit_names:
                if u_name == v_name:
                    continue
                val = model.evaluate(fn(w.units[u_name], w.units[v_name]), model_completion=True)
                if z3.is_true(val):
                    out[f"{rel_name}({u_name}->{v_name})"] = "True"
    return out


def z3_backoff_elapsed(
    initial_sec: z3.ArithRef,
    multiplier: z3.ArithRef,
    cap_sec: z3.ArithRef,
    intervals: int = 10,
) -> z3.ArithRef:
    """Symbolic elapsed seconds between call #1 (t=0) and call #(intervals + 1)."""
    delay: z3.ArithRef = z3.If(initial_sec < cap_sec, initial_sec, cap_sec)
    total: z3.ArithRef = z3.IntVal(0, ctx=initial_sec.ctx)
    for _ in range(intervals):
        total = total + delay
        next_d = delay * multiplier
        delay = z3.If(next_d < cap_sec, next_d, cap_sec)
    return total
