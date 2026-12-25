"""Stage 2a domain axioms: dynamic Z3 TransitiveClosure graph, L0->L1 bounds, and causality."""

from __future__ import annotations

from typing import Any

import z3

from lib.formal.derivation import derive_l1_thresholds
from lib.formal.registry import register_axioms
from lib.formal.world import World, reaches_via_ssh_pivots, z3_backoff_elapsed
from lib.ssot import (
    FOLLOW_MAIN_TIERS,
    compute_disk_summary,
    compute_ram_summary,
    machines_by_tier,
)


def _law_param(laws: list[dict[str, Any]], law_id: str, key: str, default: int) -> int:
    for law in laws:
        if law.get("id") == law_id:
            params = law.get("params")
            if (
                isinstance(params, dict)
                and isinstance(params.get(key), int)
                and not isinstance(params.get(key), bool)
            ):
                if params[key] > 0:
                    return params[key]
    return default


def _any_or_false(terms: list[z3.BoolRef], ctx: z3.Context) -> z3.BoolRef:
    return z3.Or(*terms) if terms else z3.BoolVal(False, ctx=ctx)


@register_axioms
def sovereignty_and_causal_axioms(
    w: World,
    facts: dict[str, Any],
    priors: dict[str, Any],
    laws: list[dict[str, Any]],
) -> list[z3.BoolRef]:
    del facts, priors, laws
    return [
        w.owner_can_self_merge
        == z3.Or(z3.Not(w.ruleset_requires_codeowner), w.owner_in_bypass_actors),
        w.ai_can_weaken_own_gate == z3.Not(w.codeowners_locks_trust_root),
        w.main_merge_mutates_prod
        == z3.Or(
            z3.Not(w.single_iac_pointer),
            w.unapproved_main_facts_read,
            z3.Not(w.gh_prod_env_requires_owner_on_main),
            w.repo_secrets_hold_prod_creds,
        ),
        w.owner_identity_count >= 0,
        w.judicial_identity_count >= 0,
        w.bot_identity_count >= 0,
        w.entry_only_identity_count >= 0,
        w.total_identity_count
        == (
            w.owner_identity_count
            + w.judicial_identity_count
            + w.bot_identity_count
            + w.entry_only_identity_count
        ),
        z3.Implies(
            w.ai_holds_infra_custody,
            z3.And(
                w.owner_identity_count >= 1,
                w.judicial_identity_count >= 1,
                w.bot_identity_count >= 1,
            ),
        ),
        w.unauthorized_prod_takeover
        == z3.And(
            w.fault_compromised_collaborator_pushes_main,
            z3.Or(w.main_merge_mutates_prod, w.ai_can_weaken_own_gate),
        ),
        w.owner_personal_or_prod_approval_breached
        == z3.And(
            w.fault_ai_or_host_compromised,
            z3.Or(
                w.owner_cred_on_any_machine,
                z3.Not(w.gh_prod_env_requires_owner_on_main),
                w.repo_secrets_hold_prod_creds,
                w.ai_can_weaken_own_gate,
            ),
        ),
    ]


@register_axioms
def rescue_and_graph_axioms(
    w: World,
    facts: dict[str, Any],
    priors: dict[str, Any],
    laws: list[dict[str, Any]],
) -> list[z3.BoolRef]:
    ts_p = priors["vendor_and_platform_priors"]["tailscale_free_plan"]
    rollback_cap = _law_param(laws, "R-005", "host_rollback_max_minutes", 10)
    min_vps_days = _law_param(laws, "R-009", "min_vps_offline_autonomy_days", 7)
    min_browser_apps = _law_param(laws, "R-008", "rescue_browser_app_count", 5)

    machines = facts.get("machines") or {}
    net_gws = [n for n in sorted(machines_by_tier(facts, "net_gateway")) if n in w.nodes]
    local_pool = [n for n in w.machine_names if not (machines.get(n) or {}).get("external")]
    non_gw_pool = [n for n in local_pool if n not in set(net_gws)]
    prod_hosts = [n for n in sorted(machines_by_tier(facts, "prod_app")) if n in w.nodes]
    data_hosts = [n for n in sorted(machines_by_tier(facts, "shared_data")) if n in w.nodes]
    nonprod_and_bot = [
        n for n in sorted(machines_by_tier(facts, FOLLOW_MAIN_TIERS)) if n in w.nodes
    ]
    bot_hosts = [n for n in sorted(machines_by_tier(facts, "bot_sandbox")) if n in w.nodes]
    ctrl_hosts = [n for n in sorted(machines_by_tier(facts, "deploy_ctrl")) if n in w.nodes]
    bao_host = str(((facts.get("shared") or {}).get("bao") or {}).get("at") or "")
    s3_host = str(
        (((facts.get("apps") or {}).get("rustfs") or {}).get("at") or {}).get("production") or ""
    )

    graph_axioms: list[z3.BoolRef] = []
    for n in w.node_names:
        graph_axioms.append(z3.Not(w.ssh_edge(w.nodes[n], w.nodes[n])))
    for gw in net_gws:
        graph_axioms.append(w.ssh_edge(w.nodes[gw], w.nodes["home_lan"]))

    pool_lan_terms = [w.tc_ssh(w.nodes[u], w.nodes["home_lan"]) for u in non_gw_pool]
    nonprod_prod_terms = [
        reaches_via_ssh_pivots(w, s, p, w.any_flow_edge)
        for s in nonprod_and_bot
        for p in prod_hosts
    ]
    nonprod_s3_terms = [
        reaches_via_ssh_pivots(w, s, s3_host, w.prod_s3_edge)
        for s in nonprod_and_bot
        if s3_host in w.nodes
    ]
    bot_prod_terms = [
        reaches_via_ssh_pivots(w, b, p, w.any_flow_edge) for b in bot_hosts for p in prod_hosts
    ]
    bot_s3_terms = [
        reaches_via_ssh_pivots(w, b, s3_host, w.prod_s3_edge)
        for b in bot_hosts
        if s3_host in w.nodes
    ]
    bot_ctrl_terms = [
        reaches_via_ssh_pivots(w, b, bao_host, w.bao_edge) for b in bot_hosts if bao_host in w.nodes
    ] + [reaches_via_ssh_pivots(w, b, c, w.ctrl_edge) for b in bot_hosts for c in ctrl_hosts]
    non_tel_terms = [
        reaches_via_ssh_pivots(w, s, d, w.non_telemetry_data_edge)
        for s in nonprod_and_bot
        for d in data_hosts
    ]

    return [
        *graph_axioms,
        w.inbound_wan_port_count >= 0,
        w.vps_public_non_wg_open_ports >= 0,
        w.ts_node_count >= 1,
        w.ts_max_nodes == ts_p["max_rescue_mgmt_nodes"],
        w.host_rollback_timer_minutes >= 0,
        w.host_rollback_max_minutes == rollback_cap,
        w.cf_rescue_unauthed_exposed
        == z3.And(z3.Not(w.cf_edge_policy_present), z3.Not(w.cf_local_audtag_enforced)),
        w.rescue_via_cf == z3.Or(w.inbound_wan_port_count > 0, z3.And(w.host_outbound_cf, w.cf_up)),
        w.rescue_via_ts == z3.Or(w.inbound_wan_port_count > 0, z3.And(w.host_outbound_ts, w.ts_up)),
        w.rescue_survives == z3.Or(w.rescue_via_cf, w.rescue_via_ts),
        w.pool_reaches_home_lan_multihop
        == z3.Or(
            *pool_lan_terms,
            z3.Not(w.non_gw_ipfilter_enabled),
            z3.Not(w.gw_outer_ipfilter_enabled),
            w.ts_gw_reaches_host_or_ops,
        ),
        w.nonprod_reaches_prod_multihop
        == z3.Or(*nonprod_prod_terms, w.staging_access_prod_vault_or_dokploy),
        w.nonprod_reaches_prod_s3_multihop
        == z3.Or(
            *nonprod_s3_terms, w.nonprod_reaches_prod_multihop, w.staging_access_prod_or_backup_r2
        ),
        w.bot_reaches_prod_multihop == z3.Or(*bot_prod_terms, w.bot_access_ai_or_prod_vault),
        w.bot_reaches_prod_s3_multihop
        == z3.Or(*bot_s3_terms, w.bot_reaches_prod_multihop, w.bot_access_prod_or_backup_r2),
        w.bot_reaches_openbao_or_dokploy_multihop == _any_or_false(bot_ctrl_terms, w.node_sort.ctx),
        w.nonprod_reaches_non_telemetry_data_multihop
        == _any_or_false(non_tel_terms, w.node_sort.ctx),
        w.access_browser_app_count >= 0,
        w.min_rescue_browser_apps == min_browser_apps,
        w.vps_offline_days >= 0,
        w.vps_min_offline_autonomy_days == min_vps_days,
        w.vps_coupled_extra_downtime_c_hr >= 0,
        w.total_expected_downtime_c_hr
        == (
            w.baseline_expected_downtime_c_hr
            + z3.If(w.home_runtime_depends_on_vps, w.vps_coupled_extra_downtime_c_hr, 0)
        ),
        # One-way vendor witnesses: Cloudflare is sufficient, not necessary, for HTTPS rescue.
        z3.Implies(w.rescue_via_cf, w.https_browser_rescue_proxy_up),
        z3.Implies(
            z3.And(w.rescue_via_cf, w.cf_local_audtag_enforced, z3.Not(w.alt_https_idp_rescue_up)),
            w.browser_rescue_locally_verified,
        ),
        z3.Implies(
            w.alt_https_idp_rescue_up,
            z3.And(w.https_browser_rescue_proxy_up, w.browser_rescue_locally_verified),
        ),
        z3.Implies(
            z3.And(z3.Not(w.rescue_via_cf), z3.Not(w.alt_https_idp_rescue_up)),
            z3.Not(w.https_browser_rescue_proxy_up),
        ),
        z3.Implies(
            z3.And(z3.Not(w.cf_local_audtag_enforced), z3.Not(w.alt_https_idp_rescue_up)),
            z3.Not(w.browser_rescue_locally_verified),
        ),
        z3.Implies(
            z3.Or(w.cf_rescue_unauthed_exposed, w.access_bypass_outside_vnc_ws),
            w.unauthed_browser_rescue_exposed,
        ),
        z3.Implies(
            z3.And(z3.Not(w.cf_rescue_unauthed_exposed), z3.Not(w.access_bypass_outside_vnc_ws)),
            z3.Not(w.unauthed_browser_rescue_exposed),
        ),
        # Causal fault outcomes for L1-L2 theorems.
        w.permanent_rescue_lockout
        == z3.And(
            w.fault_bad_iac_apply_or_host_fw_edit,
            z3.Or(
                w.rescue_managed_by_iac,
                z3.Not(w.iac_token_scoped_to_pool),
                z3.If(w.host_rollback_timer_minutes > 0, w.host_rollback_timer_minutes, 1440)
                > w.host_rollback_max_minutes,
            ),
        ),
        w.sandbox_lateral_compromise
        == z3.And(
            w.fault_bot_sandbox_compromised,
            z3.Or(
                w.bot_reaches_prod_multihop,
                w.bot_reaches_prod_s3_multihop,
                w.bot_reaches_openbao_or_dokploy_multihop,
                w.nonprod_reaches_prod_multihop,
                w.nonprod_reaches_prod_s3_multihop,
                w.pool_reaches_home_lan_multihop,
                w.bot_access_ops_shared_chrome,
                w.reverse_prod_or_data_to_nonprod,
                w.inbound_to_bot_sandbox,
            ),
        ),
        w.vps_pivots_into_home_or_wan
        == z3.And(
            w.fault_external_vps_compromised,
            z3.Or(
                w.vps_initiates_to_home_or_ctrl,
                z3.Not(w.wg_home_initiated_only),
                w.inbound_wan_port_count > 0,
                w.vps_public_non_wg_open_ports > 0,
            ),
        ),
        w.ops00_host_ram_footprint_gb >= 0,
        w.ops00_freed_host_ram_gb >= 0,
        z3.Implies(w.ops00_is_physical_workstation, w.ops00_host_ram_footprint_gb == 0),
        w.egress_proxy_pivots_into_prod_or_lan
        == z3.And(
            w.fault_egress_proxy_vm_compromised,
            z3.Or(
                w.egress_vm_reaches_prod_or_ctrl_or_lan,
                z3.Not(w.egress_vm_outbound_via_vps_only),
                z3.Not(w.egress_vm_slot_reserved_and_disjoint),
                w.nonprod_reaches_prod_multihop,
                w.pool_reaches_home_lan_multihop,
            ),
        ),
    ]


@register_axioms
def capacity_and_secrets_axioms(
    w: World,
    facts: dict[str, Any],
    priors: dict[str, Any],
    laws: list[dict[str, Any]],
) -> list[z3.BoolRef]:
    del laws
    ram = compute_ram_summary(facts)
    disk = compute_disk_summary(facts)
    sla = priors["sla"]
    op_q = priors["vendor_and_platform_priors"]["onepassword_individual_quota"]
    pve_p = priors["vendor_and_platform_priors"]["proxmox_memory_and_lvm_thin"]
    thin_max_pct = min(int(pve_p["thin_pool_max_pct"]), int(disk["thin_pool_max_pct"]))
    return [
        w.annual_downtime_budget_c_hr >= 1,
        w.baseline_expected_downtime_c_hr >= 0,
        w.black_swan_fiber_c_hr == sla["black_swan_fiber_cut_c_hr"],
        w.mitigation_min_saved_c_hr == sla["mitigation_min_saved_c_hr"],
        w.mitigation_saved_c_hr >= 0,
        w.unpruned_rejected_mitigation_count >= 0,
        w.internal_dns_public_records >= 0,
        w.runtime_op_qps >= 0,
        w.host_unseal_wan_probe_sec >= 0,
        w.unseal_backoff_initial_sec >= 1,
        w.unseal_backoff_multiplier >= 1,
        w.unseal_backoff_cap_sec >= 1,
        w.unseal_11th_call_elapsed_sec
        == z3_backoff_elapsed(
            w.unseal_backoff_initial_sec,
            w.unseal_backoff_multiplier,
            w.unseal_backoff_cap_sec,
            intervals=10,
        ),
        z3.Implies(
            w.unseal_11th_call_elapsed_sec > 3600,
            w.unseal_calls_per_hour <= op_q["host_unseal_max_cli_calls_per_hr"],
        ),
        z3.Implies(
            w.unseal_11th_call_elapsed_sec <= 3600,
            w.unseal_calls_per_hour > op_q["host_unseal_max_cli_calls_per_hr"],
        ),
        w.unseal_calls_per_hour >= 0,
        w.op_host_unseal_max_per_hr == op_q["host_unseal_max_cli_calls_per_hr"],
        w.daily_op_cli_calls >= 0,
        w.op_system_max_cli_per_day == op_q["system_max_cli_calls_per_day"],
        w.op_cli_http_fanout == op_q["cli_max_http_requests_per_call"],
        w.op_account_daily_http_limit == op_q["daily_account_total"],
        # Unified RAM accounting matching lib/ssot.py: total = host_reserved + guest.
        w.prior_host_usable_ram_gb == int(pve_p["host_usable_ram_gb_const"]),
        w.prior_host_cluster_vcpu == int(pve_p["host_cluster_vcpu_const"]),
        w.host_usable_ram_gb == ram["usable_ram_gb"],
        w.host_cluster_vcpu == ram["cluster_vcpu_limit"],
        w.thin_pool_max_pct == thin_max_pct,
        w.vps_restore_drills_before_wipe >= 0,
        w.vps_min_restore_drills == pve_p["vps_min_restore_drills_before_wipe"],
        w.max_vm_vcpu >= 1,
        w.prod_cpu_weight >= 0,
        w.nonprod_cpu_weight >= 0,
        w.net_gw_swap_gb >= 0,
        w.burst_swap_gb >= 0,
        w.host_reserved_ram_gb >= 1,
        w.ops00_ram_gb >= 0,
        w.pool_min_ram_gb >= 0,
        w.pool_max_ram_gb >= w.pool_min_ram_gb,
        w.pool_ram_budget_gb == w.host_usable_ram_gb - w.host_reserved_ram_gb - w.ops00_ram_gb,
        w.guest_min_ram_gb == w.ops00_ram_gb + w.pool_min_ram_gb,
        w.guest_max_ram_gb == w.ops00_ram_gb + w.pool_max_ram_gb,
        w.total_min_ram_gb == w.host_reserved_ram_gb + w.guest_min_ram_gb,
        w.total_max_ram_gb == w.host_reserved_ram_gb + w.guest_max_ram_gb,
        w.total_disk_gib >= 0,
        w.thin_pool_gib >= 1,
        w.large_object_threshold_mb >= 1,
    ]


@register_axioms
def operations_and_causal_axioms(
    w: World,
    facts: dict[str, Any],
    priors: dict[str, Any],
    laws: list[dict[str, Any]],
) -> list[z3.BoolRef]:
    del facts
    max_touch = _law_param(laws, "R-016", "max_component_swap_touch_points", 2)
    max_exc = _law_param(laws, "R-016", "max_platform_swap_exceptions", 3)
    max_src = _law_param(laws, "R-016", "max_external_rebuild_sources", 3)
    max_glue_ratio = _law_param(laws, "R-025", "max_glue_to_compose_ratio", 3)
    cycles = priors["replication_topologies"]["workload_cycles"]
    caps = priors["component_capabilities"]
    d = derive_l1_thresholds(priors)
    provider_supports_cf = bool(caps["dokploy_provider_native_cf_headers"]["supported"])
    return [
        w.bot_snapshot_rollback_sec >= 0,
        w.derived_rollback_sla_sec == d.rollback_sla_sec,
        w.staging_reset_sec >= 0,
        w.derived_staging_reset_sla_sec == d.staging_reset_sla_sec,
        w.code_egress_recall_delay_sec >= 0,
        w.derived_recall_min_sec == d.recall_min_sec,
        w.ont_cold_sync_derived_sec == d.ont_cold_sync_sec,
        w.post_wan_recovery_ceiling_sec == d.rollback_sync_ceiling_sec,
        w.post_wan_unseal_lag_sec >= 0,
        w.post_wan_unseal_lag_sec
        == z3.If(
            w.host_unseal_wan_probe_sec >= 1,
            w.host_unseal_wan_probe_sec,
            z3.If(
                w.unseal_backoff_cap_sec > w.post_wan_recovery_ceiling_sec,
                w.unseal_backoff_cap_sec,
                w.post_wan_recovery_ceiling_sec + 1,
            ),
        ),
        w.cold_restore_derived_hours == d.cold_restore_hours,
        w.derived_retry_breaker_k == d.retry_breaker_k,
        w.derived_min_backup_disk_gib == d.min_backup_disk_gib,
        w.diurnal_cycle_hours == cycles["diurnal_settlement_hours"],
        w.weekly_cycle_hours == cycles["weekly_nonprod_cycle_hours"],
        w.dokploy_provider_supports_cf_headers
        == z3.BoolVal(provider_supports_cf, ctx=w.node_sort.ctx),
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
        w.component_swap_touch_points >= 1,
        w.max_swap_touch_points == max_touch,
        w.platform_swap_exceptions >= 0,
        w.max_platform_exceptions == max_exc,
        w.dokploy_provider_outside_stack_module >= 0,
        w.external_rebuild_source_count >= 1,
        w.max_external_rebuild_sources == max_src,
        w.homer_dashboard_sections_count >= 0,
        w.homer_evaluator_alert_code_count >= 0,
        w.homer_snapshot_max_age_sec >= 0,
        w.control_plane_glue_lines >= 0,
        w.declarative_compose_lines >= 1,
        w.max_glue_to_compose_ratio == max_glue_ratio,
        # Causal fault -> physical consequence axioms (non-tautological).
        w.offsite_worm_backup_destroyed
        == z3.And(
            w.fault_root_compromised_ransomware,
            z3.Or(
                z3.Not(w.worm_lock_enabled),
                w.worm_machine_token_can_delete,
                w.worm_retention_days * 24
                <= w.code_auto_integrity_verify_hours + w.cold_restore_derived_hours,
            ),
        ),
        w.host_root_fs_filled_by_backup
        == z3.And(
            w.fault_backup_lv_unmounted,
            z3.Or(
                z3.Not(w.backup_mount_verified_before_write),
                w.host_backup_disk_gib < w.derived_min_backup_disk_gib,
            ),
        ),
        w.unbounded_wallet_or_egress_damage
        == z3.And(
            w.fault_bot_prompt_injection,
            z3.Or(
                z3.Not(w.l4_upstream_hard_quota_enforced),
                w.code_same_error_retry_max > w.derived_retry_breaker_k,
                w.alert_error_page_threshold < w.code_same_error_retry_max,
                z3.Not(w.alert_pages_on_breaker_open),
                w.code_egress_recall_delay_sec < w.derived_recall_min_sec,
            ),
        ),
        w.bot_reversion_exceeds_sync_ceiling
        == z3.And(
            w.fault_bot_prompt_injection,
            z3.Or(
                w.bot_snapshot_rollback_sec > d.rollback_sync_ceiling_sec,
                z3.Not(w.bot_memory_external_preserved),
                w.staging_reset_sec > d.staging_reset_sync_ceiling_sec,
            ),
        ),
        w.cold_boot_requires_human_or_hits_op_ban
        == z3.And(
            w.fault_power_cut_slow_ont,
            z3.Or(
                z3.Not(w.all_vms_onboot_and_ordered),
                z3.Not(w.openbao_boot_retries_until_wan),
                w.unseal_11th_call_elapsed_sec <= w.ont_cold_sync_derived_sec,
                w.post_wan_unseal_lag_sec > w.post_wan_recovery_ceiling_sec,
                w.unseal_calls_per_hour > w.op_host_unseal_max_per_hr,
            ),
        ),
        w.rebuild_or_swap_blocked
        == z3.And(
            w.fault_host_wiped_and_component_swapped,
            z3.Or(
                w.sdk_requires_app_code_rewrite,
                w.dokploy_provider_outside_stack_module > 0,
                w.component_swap_touch_points > w.max_swap_touch_points,
                w.external_rebuild_source_count > w.max_external_rebuild_sources,
                z3.Not(w.sidecar_configs_inlined_in_compose),
                w.irreplaceable_local_only_state,
                z3.Not(w.secrets_tmpfs_only),
                z3.Not(w.single_editable_facts_source),
            ),
        ),
        w.silent_blind_outage_or_false_green
        == z3.And(
            w.fault_home_wan_blackout_or_collector_hung,
            z3.Or(
                w.homer_snapshot_max_age_sec < 1,
                w.homer_snapshot_max_age_sec > 900,
                z3.Not(w.homer_stale_renders_unknown),
                z3.Not(w.oob_watchdog_independent_of_home),
                z3.Not(w.im_channel_alerts_only_on_real_fault),
                w.alert_storage_warn_pct + w.max_daily_ingest_growth_pct * w.operator_reaction_days
                > w.code_storage_halt_pct,
                z3.Not(w.alert_pages_on_breaker_open),
            ),
        ),
        w.unmaintainable_control_plane_glue
        == z3.And(
            w.fault_imperative_glue_sprawl,
            z3.Or(
                w.control_plane_glue_lines
                > w.declarative_compose_lines * w.max_glue_to_compose_ratio,
                w.infra_duplicates_app_test_glue,
                w.dokploy_provider_outside_stack_module > 0,
                w.component_swap_touch_points > w.max_swap_touch_points,
            ),
        ),
    ]
