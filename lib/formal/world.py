"""Symbolic Z3 world schema organized by the 4 IaC entities across L0-L5."""

from __future__ import annotations

from dataclasses import dataclass, fields
from typing import Any, Literal

import z3

from lib.formal.priors import load_priors
from lib.ssot import REPO_ROOT, load_facts

CONFIRMED_PATH = REPO_ROOT / "laws" / "confirmed.yaml"
PROPOSALS_PATH = REPO_ROOT / "laws" / "proposals.yaml"
RATCHET_PATH = REPO_ROOT / "laws" / "ratchet.yaml"
WIKI_PATH = REPO_ROOT / "docs" / "wiki" / "Requirements.md"
CODEOWNERS_PATH = REPO_ROOT / ".github" / "CODEOWNERS"

VALID_STATUSES = frozenset({"Proposal", "Confirmed", "Deprecated-Pending", "Deprecated"})
EXPECTED_OWNER_HANDLE = "@wangzitian0"

ClauseSurface = Literal["formal_proof", "repo_check", "live_probe"]


@dataclass(frozen=True)
class ClauseSpec:
    """Explicit mapping from a 1-indexed law clause to its verification surface."""

    clause: int
    surface: ClauseSurface
    gate: str | None = None


@dataclass(frozen=True)
class World:
    """Shared Z3 state grouped by IaC entity: principals, nodes, topology, and configs/SLAs."""

    # 1. L0 Principals, Custody & Trust Root (R-001, R-017, R-018)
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
    codeowners_locks_10_trust_root: z3.BoolRef
    ai_can_weaken_own_gate: z3.BoolRef
    main_merge_mutates_prod: z3.BoolRef
    single_iac_pointer: z3.BoolRef
    unapproved_main_facts_read: z3.BoolRef
    prod_uses_train_tag_and_dual_approval: z3.BoolRef

    # 2. L1-L2 Nodes, Quotas & Capacity (R-003, R-007, R-019, R-024, R-026)
    pool_ci_runner_present: z3.BoolRef
    host_usable_ram_gb: z3.ArithRef
    host_cluster_vcpu: z3.ArithRef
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
    total_min_ram_gb: z3.ArithRef
    total_max_ram_gb: z3.ArithRef
    total_disk_gib: z3.ArithRef
    thin_pool_gib: z3.ArithRef
    thin_pool_max_pct: z3.ArithRef
    all_disks_discard_enabled: z3.BoolRef
    thin_pool_snapshot_headroom_gib: z3.ArithRef
    vps_restore_drills_before_wipe: z3.ArithRef
    vps_min_restore_drills: z3.ArithRef
    all_vms_onboot_and_ordered: z3.BoolRef
    keep_vms_dual_delete_protected: z3.BoolRef
    new_internal_vm_installs_tailscale: z3.BoolRef
    new_internal_vm_modifies_public_dns: z3.BoolRef
    bot_sandbox_installs_tailscale: z3.BoolRef
    internal_vm_single_control_via_gateway: z3.BoolRef

    # 3. L1-L2 Topology, Rescue & Multi-Hop Flows (R-004, R-005, R-010, R-011, R-012, R-028)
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
    external_reachability_any: z3.BoolRef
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
    pool_to_home_lan: z3.BoolRef
    nonprod_to_prod: z3.BoolRef
    nonprod_to_prod_s3: z3.BoolRef
    nonprod_to_ctrl: z3.BoolRef
    bot_to_nonprod: z3.BoolRef
    bot_to_ctrl: z3.BoolRef
    bot_to_prod: z3.BoolRef
    bot_to_prod_s3: z3.BoolRef
    ctrl_to_prod_unauthed: z3.BoolRef
    pool_reaches_home_lan_multihop: z3.BoolRef
    nonprod_reaches_prod_multihop: z3.BoolRef
    nonprod_reaches_prod_s3_multihop: z3.BoolRef
    bot_reaches_prod_multihop: z3.BoolRef
    bot_reaches_prod_s3_multihop: z3.BoolRef
    bot_reaches_openbao_or_dokploy_multihop: z3.BoolRef
    single_editable_facts_source: z3.BoolRef
    derived_files_parity_checked: z3.BoolRef
    names_bijective: z3.BoolRef
    internal_dns_public_records: z3.ArithRef
    wg_home_initiated_only: z3.BoolRef
    vps_public_non_wg_open_ports: z3.ArithRef
    vps_initiates_to_home_or_ctrl: z3.BoolRef

    # 4. L3-L5 Configs, Secrets, SLAs & Causal Fault Outcomes
    annual_downtime_budget_c_hr: z3.ArithRef
    baseline_expected_downtime_c_hr: z3.ArithRef
    black_swan_fiber_c_hr: z3.ArithRef
    mitigation_min_saved_c_hr: z3.ArithRef
    mitigation_has_cost: z3.BoolRef
    mitigation_downtime_only: z3.BoolRef
    mitigation_saved_c_hr: z3.ArithRef
    connect_server_deployed: z3.BoolRef
    reusable_ts_auth_key_in_op: z3.BoolRef
    runtime_op_qps: z3.ArithRef
    unseal_waits_for_wan: z3.BoolRef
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
    fault_bad_iac_apply: z3.BoolRef
    fault_bad_host_fw_edit: z3.BoolRef
    rescue_destroyed_by_iac: z3.BoolRef
    host_lockout_duration_min: z3.ArithRef
    fault_bot_compromised: z3.BoolRef
    fault_nonprod_compromised: z3.BoolRef
    prod_or_home_compromised_from_low_tier: z3.BoolRef
    fault_bot_merges_unapproved_main_pr: z3.BoolRef
    prod_mutated_without_owner: z3.BoolRef
    fault_host_and_ai_compromised: z3.BoolRef
    attacker_gains_owner_sovereignty: z3.BoolRef
    attacker_hijacks_gh_prod_deploy: z3.BoolRef
    double_paging_oom_risk: z3.BoolRef
    fault_vps_compromised: z3.BoolRef
    home_compromised_from_vps: z3.BoolRef
    fault_ransomware_wipes_accessible_storage: z3.BoolRef
    fault_backup_disk_unmounted: z3.BoolRef
    worm_backup_destroyed: z3.BoolRef
    host_rootfs_filled_by_unmounted_backup: z3.BoolRef
    fault_bot_prompt_injected: z3.BoolRef
    bot_unbounded_external_damage: z3.BoolRef
    fault_power_cut_slow_ont_60s: z3.BoolRef
    cold_boot_requires_human: z3.BoolRef


def build_world(prefix: str = "") -> World:
    """Instantiate every Z3 symbol directly from World dataclass fields."""
    kwargs: dict[str, Any] = {}
    for f in fields(World):
        sym_name = f"{prefix}{f.name}"
        if f.type is z3.BoolRef or f.type == "z3.BoolRef":
            kwargs[f.name] = z3.Bool(sym_name)
        elif f.type is z3.ArithRef or f.type == "z3.ArithRef":
            kwargs[f.name] = z3.Int(sym_name)
        else:
            raise TypeError(f"Unsupported World field type for {f.name}: {f.type!r}")
    return World(**kwargs)


def z3_backoff_elapsed(
    initial_sec: z3.ArithRef,
    multiplier: z3.ArithRef,
    cap_sec: z3.ArithRef,
    intervals: int = 10,
) -> z3.ArithRef:
    """Symbolic elapsed seconds between call #1 (t=0) and call #(intervals + 1)."""
    delay: z3.ArithRef = z3.If(initial_sec < cap_sec, initial_sec, cap_sec)
    total: z3.ArithRef = z3.IntVal(0)
    for _ in range(intervals):
        total = total + delay
        next_d = delay * multiplier
        delay = z3.If(next_d < cap_sec, next_d, cap_sec)
    return total


def build_axioms(
    w: World,
    facts: dict[str, Any] | None = None,
    priors: dict[str, Any] | None = None,
    laws: list[dict[str, Any]] | None = None,
) -> list[z3.BoolRef]:
    """Assemble physical, vendor-quota, and causal axioms from all registered domain builders."""
    from lib.formal.registry import AXIOMS

    ref_facts = facts if facts is not None else load_facts()
    ref_priors = priors if priors is not None else load_priors()
    ref_laws = laws if laws is not None else []
    axioms: list[z3.BoolRef] = []
    for builder in AXIOMS:
        axioms.extend(builder(w, ref_facts, ref_priors, ref_laws))
    return axioms
