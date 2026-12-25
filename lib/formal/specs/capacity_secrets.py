"""L1-L4 SLA downtime budget, SSOT/DNS, 1Password quota, and unified R-026 Z3 specs."""

from __future__ import annotations

from typing import Any

import z3

from lib.formal.derivation import effective_outage_c_hr
from lib.formal.prove import law_assertions, prove_non_vacuous
from lib.formal.registry import build_axioms, register_spec, register_theorems
from lib.formal.world import World, build_world
from lib.ssot import compute_disk_summary, compute_ram_summary


@register_spec("R-003", "r003_downtime_budget")
def r003_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        (
            "V-M2-09",
            "baseline_within_budget",
            w.baseline_expected_downtime_c_hr <= w.annual_downtime_budget_c_hr,
        ),
        (
            "V-M2-09",
            "drift_2x_within_budget",
            w.baseline_expected_downtime_c_hr * 2 <= w.annual_downtime_budget_c_hr,
        ),
        (
            "V-M2-09",
            "fiber_shock_within_budget",
            (w.baseline_expected_downtime_c_hr + w.black_swan_fiber_c_hr)
            <= w.annual_downtime_budget_c_hr,
        ),
        (
            "V-M2-09",
            "costly_mitigation_saves_floor",
            z3.Implies(
                z3.And(w.mitigation_has_cost, w.mitigation_downtime_only),
                w.mitigation_saved_c_hr >= w.mitigation_min_saved_c_hr,
            ),
        ),
        ("V-M2-09", "rejected_mitigations_pruned", w.unpruned_rejected_mitigation_count == 0),
    ]


@register_spec("R-012", "r012_ssot_and_private_dns")
def r012_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M1-01", "single_editable_facts", w.single_editable_facts_source),
        ("V-M1-01", "derived_files_parity", w.derived_files_parity_checked),
        ("V-M1-01", "names_bijective", w.names_bijective),
        ("V-M1-01", "internal_dns_zero_public", w.internal_dns_public_records == 0),
    ]


@register_spec("R-013", "r013_secrets_and_op_quota")
def r013_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M2-01", "no_connect_server", z3.Not(w.connect_server_deployed)),
        ("V-M2-01", "no_reusable_ts_auth_key", z3.Not(w.reusable_ts_auth_key_in_op)),
        ("V-M2-01", "runtime_op_qps_zero", w.runtime_op_qps == 0),
        ("V-M2-01", "unseal_backoff_initial_ge_5", w.unseal_backoff_initial_sec >= 5),
        ("V-M2-01", "unseal_backoff_mult_ge_2", w.unseal_backoff_multiplier >= 2),
        ("V-M2-01", "unseal_backoff_cap_ge_1200", w.unseal_backoff_cap_sec >= 1200),
        ("V-M2-01", "unseal_11th_call_gt_3600s", w.unseal_11th_call_elapsed_sec > 3600),
        (
            "V-M2-01",
            "unseal_calls_per_hr_bound",
            w.unseal_calls_per_hour <= w.op_host_unseal_max_per_hr,
        ),
        ("V-M2-01", "daily_op_cli_bound", w.daily_op_cli_calls <= w.op_system_max_cli_per_day),
        (
            "V-M2-01",
            "daily_op_http_fanout_bound",
            w.daily_op_cli_calls * w.op_cli_http_fanout <= w.op_account_daily_http_limit,
        ),
        ("V-M2-01", "secrets_tmpfs_only", w.secrets_tmpfs_only),
        ("V-M2-03", "host_wan_probe_interval_pos", w.host_unseal_wan_probe_sec >= 1),
        ("V-M2-03", "host_wan_probe_interval_le_5s", w.host_unseal_wan_probe_sec <= 5),
        (
            "V-M2-03",
            "host_read_backoff_ge_initial",
            w.host_unseal_read_backoff_sec >= w.unseal_backoff_initial_sec,
        ),
    ]


@register_spec("R-026", "r026_single_layer_overcommit")
def r026_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M2-01", "usable_ram_matches_prior", w.host_usable_ram_gb == w.prior_host_usable_ram_gb),
        ("V-M2-01", "cluster_vcpu_matches_prior", w.host_cluster_vcpu == w.prior_host_cluster_vcpu),
        ("V-M2-01", "max_vm_vcpu_le_cluster", w.max_vm_vcpu <= w.host_cluster_vcpu),
        ("V-M2-01", "prod_weight_gt_nonprod", w.prod_cpu_weight > w.nonprod_cpu_weight),
        ("V-M2-01", "net_gw_no_balloon", z3.Not(w.net_gw_balloon)),
        ("V-M2-01", "net_gw_swap_zero", w.net_gw_swap_gb == 0),
        ("V-M2-01", "stateful_no_balloon", z3.Not(w.data_ctrl_balloon)),
        ("V-M2-01", "burst_balloon_enabled", w.burst_balloon),
        ("V-M2-01", "burst_swap_ge_2", w.burst_swap_gb >= 2),
        ("V-M2-01", "burst_no_container_overcommit", z3.Not(w.burst_container_dynamic_overcommit)),
        (
            "V-M2-01",
            "no_dual_layer_overcommit",
            z3.Implies(w.burst_balloon, z3.Not(w.burst_container_dynamic_overcommit)),
        ),
        ("V-M2-01", "total_min_includes_host", w.total_min_ram_gb >= w.host_reserved_ram_gb),
        ("V-M2-01", "min_ram_le_two_thirds", w.total_min_ram_gb * 3 <= w.host_usable_ram_gb * 2),
        ("V-M2-01", "max_ram_le_four_thirds", w.total_max_ram_gb * 3 <= w.host_usable_ram_gb * 4),
        (
            "V-M2-01",
            "disk_within_thin_pool_limit",
            w.total_disk_gib * 100 <= w.thin_pool_gib * w.thin_pool_max_pct,
        ),
        ("V-M2-01", "vps_min_restore_drills_ge_2", w.vps_min_restore_drills >= 2),
        (
            "V-M2-01",
            "vps_restore_drills_ge_min",
            w.vps_restore_drills_before_wipe >= w.vps_min_restore_drills,
        ),
        ("V-M2-02", "all_disks_discard_enabled", w.all_disks_discard_enabled),
        ("V-M2-06", "data_db_no_container_swap", z3.Not(w.data_db_container_swap)),
    ]


@register_spec("R-029", "r029_direct_r2_large_objects")
def r029_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M4-03", "direct_r2_presigned_enabled", w.large_online_objects_direct_r2),
        ("V-M4-03", "large_object_threshold_le_100mb", w.large_object_threshold_mb <= 100),
        ("V-M4-03", "no_home_uplink_hairpin", z3.Not(w.large_object_hairpins_home_uplink)),
        (
            "V-M4-03",
            "r2_creds_tmpfs_and_env_isolated",
            z3.And(
                w.secrets_tmpfs_only,
                z3.Not(w.staging_access_prod_or_backup_r2),
                z3.Not(w.bot_access_prod_or_backup_r2),
            ),
        ),
    ]


@register_theorems
def capacity_secrets_theorems(
    laws: list[dict[str, Any]],
    facts: dict[str, Any],
    priors: dict[str, Any],
    ctx: z3.Context | None = None,
) -> dict[str, dict[str, Any]]:
    confirmed = [law for law in laws if law.get("status") == "Confirmed"]
    out: dict[str, dict[str, Any]] = {}

    op_q = priors["vendor_and_platform_priors"]["onepassword_individual_quota"]
    w5 = build_world("t_r13_", facts=facts, ctx=ctx)
    ax5 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w5, facts, priors, laws))]
    out["F-R013-COLD-BOOT-OUTAGE-QUOTA"] = prove_non_vacuous(
        [*ax5, *law_assertions(w5, confirmed, {"R-013"})],
        (
            "neg_quota",
            z3.Or(
                w5.unseal_11th_call_elapsed_sec <= 3600,
                w5.unseal_calls_per_hour > op_q["host_unseal_max_cli_calls_per_hr"],
                w5.daily_op_cli_calls * w5.op_cli_http_fanout > w5.op_account_daily_http_limit,
            ),
        ),
        required_laws={"R-013"},
        world=w5,
    )

    sla = priors["sla"]
    baseline_sum = sum(effective_outage_c_hr(item) for item in priors["outage_priors"])
    w6 = build_world("t_r03_", facts=facts, ctx=ctx)
    ax6 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w6, facts, priors, laws))]
    rej_clauses = [
        z3.And(
            w6.mitigation_has_cost == z3.BoolVal(m["has_cost_or_maint"], ctx=w6.node_sort.ctx),
            w6.mitigation_downtime_only == z3.BoolVal(True, ctx=w6.node_sort.ctx),
            w6.mitigation_saved_c_hr == int(m["saved_c_hr"]),
        )
        for m in priors["rejected_mitigations"]
    ]
    out["F-R003-PRIORS-SHOCK-AND-PRUNING"] = prove_non_vacuous(
        [
            *ax6,
            *law_assertions(w6, confirmed, {"R-003"}),
            ("prior_budget", w6.annual_downtime_budget_c_hr == sla["annual_downtime_budget_c_hr"]),
            ("prior_baseline", w6.baseline_expected_downtime_c_hr == baseline_sum),
        ],
        ("try_admit_rejected", z3.Or(*rej_clauses)),
        required_laws={"R-003"},
        world=w6,
    )

    ram = compute_ram_summary(facts)
    disk = compute_disk_summary(facts)
    w9 = build_world("t_r26_", facts=facts, ctx=ctx)
    ax9 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w9, facts, priors, laws))]
    double_paging = z3.Or(
        z3.And(w9.net_gw_balloon, w9.net_gw_swap_gb > 0),
        w9.data_ctrl_balloon,
        w9.data_db_container_swap,
        z3.And(
            w9.burst_balloon, z3.Or(w9.burst_swap_gb < 2, w9.burst_container_dynamic_overcommit)
        ),
    )
    out["F-R026-CONCURRENT-BURST-NO-DOUBLE-PAGING"] = prove_non_vacuous(
        [
            *ax9,
            *law_assertions(w9, confirmed, {"R-026"}),
            ("fact_pool", w9.thin_pool_gib == disk["thin_pool_gib"]),
            ("fact_guest_min", w9.guest_min_ram_gb == ram["guest_min_ram_gb"]),
            ("fact_guest_max", w9.guest_max_ram_gb == ram["guest_max_ram_gb"]),
            ("fact_host", w9.host_reserved_ram_gb == ram["host_ram_gb"]),
            ("fact_burst_balloon", w9.burst_balloon == z3.BoolVal(True, ctx=w9.node_sort.ctx)),
            ("fact_burst_swap", w9.burst_swap_gb == 2),
        ],
        ("neg_safety", z3.Or(double_paging, w9.thin_pool_gib - w9.total_disk_gib <= 200)),
        required_laws={"R-026"},
        world=w9,
    )
    return out
