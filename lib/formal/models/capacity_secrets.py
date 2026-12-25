"""L1-L4 SLA downtime budget, SSOT/DNS, 1Password quota, and R-026 capacity Z3 models."""

from __future__ import annotations

from typing import Any

import z3

from lib.formal.priors import effective_outage_c_hr
from lib.formal.prove import law_assertions, prove_non_vacuous
from lib.formal.registry import (
    register_axioms,
    register_clauses,
    register_predicate,
    register_theorems,
)
from lib.formal.world import ClauseSpec, World, build_axioms, build_world, z3_backoff_elapsed
from lib.ssot import compute_disk_summary, compute_ram_summary

register_clauses(
    "R-003",
    (
        ClauseSpec(1, "formal_proof"),
        ClauseSpec(2, "repo_check", "V-M2-09"),
        ClauseSpec(3, "repo_check", "V-M2-09"),
    ),
)
register_clauses(
    "R-012",
    (
        ClauseSpec(1, "repo_check", "V-M1-01"),
        ClauseSpec(2, "repo_check", "V-M1-01"),
        ClauseSpec(3, "repo_check", "V-M1-01"),
        ClauseSpec(4, "live_probe", "V-M1-01"),
    ),
)
register_clauses(
    "R-013",
    (
        ClauseSpec(1, "repo_check", "V-M2-01"),
        ClauseSpec(2, "live_probe", "V-M2-03"),
        ClauseSpec(3, "repo_check", "V-M2-03"),
        ClauseSpec(4, "live_probe", "V-M2-03"),
    ),
)
register_clauses("R-014", (ClauseSpec(1, "repo_check", "V-M2-01"),))
register_clauses(
    "R-026",
    (
        ClauseSpec(1, "repo_check", "V-M2-01"), ClauseSpec(2, "repo_check", "V-M2-01"),
        ClauseSpec(3, "repo_check", "V-M2-06"), ClauseSpec(4, "repo_check", "V-M2-01"),
        ClauseSpec(5, "repo_check", "V-M2-06"), ClauseSpec(6, "repo_check", "V-M2-01"),
        ClauseSpec(7, "repo_check", "V-M2-01"), ClauseSpec(8, "repo_check", "V-M2-01"),
        ClauseSpec(9, "repo_check", "V-M2-02"), ClauseSpec(10, "live_probe", "V-M3-03"),
    ),
)


@register_axioms
def capacity_secrets_axioms(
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
    return [
        w.annual_downtime_budget_c_hr >= 1,
        w.baseline_expected_downtime_c_hr >= 0,
        w.black_swan_fiber_c_hr == sla["black_swan_fiber_cut_c_hr"],
        w.mitigation_min_saved_c_hr == sla["mitigation_min_saved_c_hr"],
        w.mitigation_saved_c_hr >= 0,
        w.internal_dns_public_records >= 0,
        w.runtime_op_qps >= 0,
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
        w.host_usable_ram_gb == ram["usable_ram_gb"],
        w.host_cluster_vcpu == ram["cluster_vcpu_limit"],
        w.thin_pool_max_pct == disk["thin_pool_max_pct"],
        w.vps_restore_drills_before_wipe >= 0,
        w.vps_min_restore_drills == pve_p["vps_min_restore_drills_before_wipe"],
        w.max_vm_vcpu >= 1,
        w.prod_cpu_weight >= 1,
        w.nonprod_cpu_weight >= 1,
        w.net_gw_swap_gb >= 0,
        w.burst_swap_gb >= 0,
        w.host_reserved_ram_gb >= 1,
        w.total_min_ram_gb >= 0,
        w.total_min_ram_gb <= w.total_max_ram_gb,
        w.total_disk_gib >= 0,
        w.thin_pool_gib >= 1,
        w.double_paging_oom_risk
        == z3.Or(
            z3.And(w.net_gw_balloon, w.net_gw_swap_gb > 0),
            w.data_ctrl_balloon,
            w.data_db_container_swap,
            z3.And(
                w.burst_balloon,
                z3.Or(w.burst_swap_gb < 2, w.burst_container_dynamic_overcommit),
            ),
        ),
        w.thin_pool_snapshot_headroom_gib == w.thin_pool_gib - w.total_disk_gib,
    ]


@register_predicate("r003_downtime_budget")
def r003_downtime_budget(w: World) -> z3.BoolRef:
    return z3.And(
        w.baseline_expected_downtime_c_hr <= w.annual_downtime_budget_c_hr,
        w.baseline_expected_downtime_c_hr * 2 <= w.annual_downtime_budget_c_hr,
        (w.baseline_expected_downtime_c_hr + w.black_swan_fiber_c_hr)
        <= w.annual_downtime_budget_c_hr,
        z3.Implies(
            z3.And(w.mitigation_has_cost, w.mitigation_downtime_only),
            w.mitigation_saved_c_hr >= w.mitigation_min_saved_c_hr,
        ),
    )


@register_predicate("r012_ssot_and_private_dns")
def r012_ssot_and_private_dns(w: World) -> z3.BoolRef:
    return z3.And(
        w.single_editable_facts_source,
        w.derived_files_parity_checked,
        w.names_bijective,
        w.internal_dns_public_records == 0,
    )


@register_predicate("r013_secrets_and_op_quota")
def r013_secrets_and_op_quota(w: World) -> z3.BoolRef:
    return z3.And(
        z3.Not(w.connect_server_deployed),
        z3.Not(w.reusable_ts_auth_key_in_op),
        w.runtime_op_qps == 0,
        w.unseal_waits_for_wan,
        w.unseal_backoff_initial_sec >= 5,
        w.unseal_backoff_multiplier >= 2,
        w.unseal_backoff_cap_sec >= 1200,
        w.unseal_11th_call_elapsed_sec > 3600,
        w.unseal_calls_per_hour <= w.op_host_unseal_max_per_hr,
        w.daily_op_cli_calls <= w.op_system_max_cli_per_day,
        w.daily_op_cli_calls * w.op_cli_http_fanout <= w.op_account_daily_http_limit,
        w.secrets_tmpfs_only,
    )


@register_predicate("r014_no_connect_server")
def r014_no_connect_server(w: World) -> z3.BoolRef:
    return z3.Not(w.connect_server_deployed)


@register_predicate("r026_single_layer_overcommit")
def r026_single_layer_overcommit(w: World) -> z3.BoolRef:
    return z3.And(
        w.max_vm_vcpu <= w.host_cluster_vcpu,
        w.prod_cpu_weight > w.nonprod_cpu_weight,
        z3.Not(w.net_gw_balloon),
        w.net_gw_swap_gb == 0,
        z3.Not(w.data_ctrl_balloon),
        z3.Not(w.data_db_container_swap),
        w.burst_swap_gb >= 2,
        z3.Not(w.burst_container_dynamic_overcommit),
        w.total_min_ram_gb >= w.host_reserved_ram_gb,
        (w.host_reserved_ram_gb + w.total_min_ram_gb) * 3 <= w.host_usable_ram_gb * 2,
        (w.host_reserved_ram_gb + w.total_max_ram_gb) * 3 <= w.host_usable_ram_gb * 4,
        w.total_disk_gib * 100 <= w.thin_pool_gib * w.thin_pool_max_pct,
        w.all_disks_discard_enabled,
        w.vps_restore_drills_before_wipe >= w.vps_min_restore_drills,
    )


@register_theorems
def capacity_secrets_theorems(
    laws: list[dict[str, Any]],
    facts: dict[str, Any],
    priors: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    confirmed = [law for law in laws if law.get("status") == "Confirmed"]
    out: dict[str, dict[str, Any]] = {}

    op_q = priors["vendor_and_platform_priors"]["onepassword_individual_quota"]
    w5 = build_world("t_r13_")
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
    )

    sla = priors["sla"]
    baseline_sum = sum(effective_outage_c_hr(item) for item in priors["outage_priors"])
    w6 = build_world("t_r03_")
    ax6 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w6, facts, priors, laws))]
    rej_clauses = [
        z3.And(
            w6.mitigation_has_cost == z3.BoolVal(m["has_cost_or_maint"]),
            w6.mitigation_downtime_only == z3.BoolVal(True),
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
    )

    ram = compute_ram_summary(facts)
    disk = compute_disk_summary(facts)
    w9 = build_world("t_r26_")
    ax9 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w9, facts, priors, laws))]
    out["F-R026-CONCURRENT-BURST-NO-DOUBLE-PAGING"] = prove_non_vacuous(
        [
            *ax9,
            *law_assertions(w9, confirmed, {"R-026"}),
            ("fact_pool", w9.thin_pool_gib == disk["thin_pool_gib"]),
            ("fact_min", w9.total_min_ram_gb == ram["ops00_min_ram_gb"] + ram["pool_min_ram_gb"]),
            ("fact_max", w9.total_max_ram_gb == ram["ops00_max_ram_gb"] + ram["pool_max_ram_gb"]),
            ("fact_host", w9.host_reserved_ram_gb == ram["host_ram_gb"]),
            ("fact_burst_balloon", w9.burst_balloon == z3.BoolVal(True)),
            ("fact_burst_swap", w9.burst_swap_gb == 2),
        ],
        (
            "neg_safety",
            z3.Or(w9.double_paging_oom_risk, w9.thin_pool_snapshot_headroom_gib <= 200),
        ),
        required_laws={"R-026"},
    )
    return out
