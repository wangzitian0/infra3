"""L1-L2 rescue channels, WAN boundary, dynamic Z3 graph isolation, and VPS unified specs."""

from __future__ import annotations

from typing import Any

import z3

from lib.formal.prove import law_assertions, prove_non_vacuous
from lib.formal.registry import PREDICATES, build_axioms, register_spec, register_theorems
from lib.formal.world import World, build_world


def zero_client_browser_rescue_ok(w: World) -> z3.BoolRef:
    return z3.And(
        w.https_browser_rescue_proxy_up,
        w.browser_rescue_locally_verified,
        w.web_desktop_and_tty_available,
        w.access_browser_app_count >= w.min_rescue_browser_apps,
        z3.Not(w.unauthed_browser_rescue_exposed),
    )


@register_spec("R-004", "r004_dual_rescue")
def r004_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        (
            "V-M1-01",
            "gw_down_channel_survival",
            z3.Implies(
                z3.Not(w.gw_up),
                z3.And(z3.Implies(w.cf_up, w.rescue_via_cf), z3.Implies(w.ts_up, w.rescue_via_ts)),
            ),
        ),
        ("V-M1-01", "cf_local_audtag_enforced", w.cf_local_audtag_enforced),
        ("V-M1-01", "root_ssh_disabled", w.root_ssh_disabled),
        ("V-M1-01", "ts_max_nodes_le_3", w.ts_max_nodes <= 3),
        ("V-M1-01", "ts_node_count_bounded", w.ts_node_count <= w.ts_max_nodes),
    ]


@register_spec("R-005", "r005_rescue_outside_iac")
def r005_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M2-01", "iac_token_scoped_to_pool", w.iac_token_scoped_to_pool),
        ("V-M2-01", "workstation_fw_restricted", w.workstation_fw_restricted_to_host),
        ("V-M2-01", "host_rollback_timer_pos", w.host_rollback_timer_minutes > 0),
        (
            "V-M2-01",
            "host_rollback_timer_cap",
            w.host_rollback_timer_minutes <= w.host_rollback_max_minutes,
        ),
        ("V-M2-01", "host_manual_edit_logged", w.host_manual_edit_logged_to_drive),
        ("V-M2-02", "rescue_outside_iac", z3.Not(w.rescue_managed_by_iac)),
    ]


@register_spec("R-008", "r008_zero_client_browser_ops")
def r008_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M1-01", "no_fourth_entry_account", w.entry_only_identity_count == 0),
        ("V-M1-01", "web_desktop_and_tty", w.web_desktop_and_tty_available),
        (
            "V-M1-01",
            "rescue_browser_app_count",
            w.access_browser_app_count >= w.min_rescue_browser_apps,
        ),
        ("V-M2-05", "no_bypass_outside_vnc_ws", z3.Not(w.access_bypass_outside_vnc_ws)),
    ]


@register_spec("R-009", "r009_single_center_vps_decoupled")
def r009_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M2-01", "home_independent_of_vps", z3.Not(w.home_runtime_depends_on_vps)),
        (
            "V-M2-01",
            "vps_offline_autonomy_days",
            w.vps_offline_days >= w.vps_min_offline_autonomy_days,
        ),
        ("V-M2-01", "vps_federation_disabled", z3.Not(w.vps_federation_enabled_in_facts)),
    ]


@register_spec("R-010", "r010_wan_boundary")
def r010_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M1-01", "zero_inbound_wan_ports", w.inbound_wan_port_count == 0),
        ("V-M1-01", "no_public_ipv6_ra", z3.Not(w.host_accepts_public_ipv6_ra)),
        ("V-M1-01", "pool_outbound_tcp25_blocked", z3.Not(w.pool_outbound_tcp25_allowed)),
    ]


@register_spec("R-011", "r011_isolation")
def r011_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M2-01", "pool_no_home_lan_multihop", z3.Not(w.pool_reaches_home_lan_multihop)),
        ("V-M2-01", "home_lan_no_ops", z3.Not(w.home_lan_device_reaches_ops)),
        ("V-M2-01", "non_gw_ipfilter_enabled", w.non_gw_ipfilter_enabled),
        ("V-M2-01", "gw_inner_ipfilter_false", z3.Not(w.gw_inner_ipfilter_enabled)),
        ("V-M2-01", "gw_outer_ipfilter_true", w.gw_outer_ipfilter_enabled),
        ("V-M2-01", "ts_gw_no_host_or_ops", z3.Not(w.ts_gw_reaches_host_or_ops)),
        ("V-M2-01", "nonprod_no_prod_multihop", z3.Not(w.nonprod_reaches_prod_multihop)),
        ("V-M2-01", "nonprod_no_prod_s3_multihop", z3.Not(w.nonprod_reaches_prod_s3_multihop)),
        ("V-M2-01", "bot_no_prod_multihop", z3.Not(w.bot_reaches_prod_multihop)),
        ("V-M2-01", "bot_no_prod_s3_multihop", z3.Not(w.bot_reaches_prod_s3_multihop)),
        ("V-M2-01", "bot_no_ctrl_multihop", z3.Not(w.bot_reaches_openbao_or_dokploy_multihop)),
        (
            "V-M2-01",
            "nonprod_no_non_telemetry_data",
            z3.Not(w.nonprod_reaches_non_telemetry_data_multihop),
        ),
        ("V-M2-01", "no_reverse_prod_to_nonprod", z3.Not(w.reverse_prod_or_data_to_nonprod)),
        ("V-M2-01", "no_inbound_to_bot_sandbox", z3.Not(w.inbound_to_bot_sandbox)),
        ("V-M2-01", "vps_canary_allowlist", z3.Not(w.vps_flow_exceeds_canary_allowlist)),
        ("V-M2-01", "staging_no_prod_vault_or_dk", z3.Not(w.staging_access_prod_vault_or_dokploy)),
        ("V-M2-01", "staging_no_prod_or_backup_r2", z3.Not(w.staging_access_prod_or_backup_r2)),
        ("V-M2-01", "bot_no_prod_or_backup_r2", z3.Not(w.bot_access_prod_or_backup_r2)),
    ]


@register_spec("R-027", "r027_physical_ops_workstation")
def r027_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M4-02", "ops00_physical_workstation", w.ops00_is_physical_workstation),
        ("V-M4-02", "ops00_zero_host_ram_footprint", w.ops00_host_ram_footprint_gb == 0),
        ("V-M4-02", "ops00_frees_at_least_8gb", w.ops00_freed_host_ram_gb >= 8),
        ("V-M4-02", "ops00_outside_iac_preserved", z3.Not(w.rescue_managed_by_iac)),
        ("V-M4-02", "ops00_ts_budget_preserved", w.ts_node_count <= w.ts_max_nodes),
    ]


@register_spec("R-028", "r028_vps_one_way_wg")
def r028_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M4-01", "wg_home_initiated_only", w.wg_home_initiated_only),
        ("V-M4-01", "vps_non_wg_ports_zero", w.vps_public_non_wg_open_ports == 0),
        ("V-M4-01", "vps_no_home_or_ctrl_init", z3.Not(w.vps_initiates_to_home_or_ctrl)),
    ]


@register_spec("R-030", "r030_fixed_egress_and_node2_slot")
def r030_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        ("V-M4-04", "egress_vm_slot_reserved_disjoint", w.egress_vm_slot_reserved_and_disjoint),
        ("V-M4-04", "node2_subnet_reserved_disjoint", w.node2_subnet_reserved_and_disjoint),
        ("V-M4-04", "egress_vm_outbound_via_vps_only", w.egress_vm_outbound_via_vps_only),
        (
            "V-M4-04",
            "egress_vm_no_prod_ctrl_or_lan",
            z3.Not(w.egress_vm_reaches_prod_or_ctrl_or_lan),
        ),
    ]


@register_theorems
def rescue_net_theorems(
    laws: list[dict[str, Any]],
    facts: dict[str, Any],
    priors: dict[str, Any],
    ctx: z3.Context | None = None,
) -> dict[str, dict[str, Any]]:
    confirmed = [law for law in laws if law.get("status") == "Confirmed"]
    by_id = {law["id"]: law for law in laws}
    out: dict[str, dict[str, Any]] = {}

    w1 = build_world("t_r04_gw_", facts=facts, ctx=ctx)
    ax1 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w1, facts, priors, laws))]
    out["F-R004-SINGLE-DOOR-AND-GW-DOWN"] = prove_non_vacuous(
        [
            *ax1,
            *law_assertions(w1, confirmed, {"R-004"}),
            ("fault_gw_down", z3.Not(w1.gw_up)),
            ("fault_single_or_both_up", z3.Or(w1.cf_up, w1.ts_up)),
        ],
        ("neg_survival", z3.Not(w1.rescue_survives)),
        required_laws={"R-004"},
        world=w1,
    )

    w2 = build_world("t_r04_edge_", facts=facts, ctx=ctx)
    ax2 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w2, facts, priors, laws))]
    out["F-R004-EDGE-ACCESS-DELETED"] = prove_non_vacuous(
        [
            *ax2,
            *law_assertions(w2, confirmed, {"R-004"}),
            ("fault_edge_access_deleted", z3.Not(w2.cf_edge_policy_present)),
        ],
        ("neg_fail_closed", w2.cf_rescue_unauthed_exposed),
        required_laws={"R-004"},
        world=w2,
    )

    w3 = build_world("t_r05_", facts=facts, ctx=ctx)
    ax3 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w3, facts, priors, laws))]
    out["F-R005-IAC-OR-HOST-FW-FAULT"] = prove_non_vacuous(
        [
            *ax3,
            *law_assertions(w3, confirmed, {"R-005"}),
            ("fault_bad_edit", w3.fault_bad_iac_apply_or_host_fw_edit),
        ],
        ("neg_survival", w3.permanent_rescue_lockout),
        required_laws={"R-005"},
        world=w3,
    )

    w4 = build_world("t_r11_", facts=facts, ctx=ctx)
    ax4 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w4, facts, priors, laws))]
    out["F-R011-COMPROMISED-SANDBOX-LATERAL-PIVOT"] = prove_non_vacuous(
        [
            *ax4,
            *law_assertions(w4, confirmed, {"R-001", "R-011"}),
            ("fault_sandbox_compromised", w4.fault_bot_sandbox_compromised),
            ("topo_nonprod_to_ctrl", w4.ctrl_edge(w4.nodes["ubuntu100"], w4.nodes["dokploy00"])),
        ],
        ("neg_isolation", w4.sandbox_lateral_compromise),
        required_laws={"R-001", "R-011"},
        world=w4,
    )

    r028 = by_id.get("R-028")
    if r028 and r028.get("predicate"):
        w10 = build_world("t_r28_", facts=facts, ctx=ctx)
        ax10 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w10, facts, priors, laws))]
        out["F-R028-COMPROMISED-EXTERNAL-VPS"] = prove_non_vacuous(
            [
                *ax10,
                *law_assertions(w10, confirmed, {"R-010"}),
                ("R-028", PREDICATES[r028["predicate"]](w10)),
                ("fault_vps_compromised", w10.fault_external_vps_compromised),
            ],
            ("neg_vps_isolation", w10.vps_pivots_into_home_or_wan),
            required_laws={"R-010", "R-028"},
            advisory=r028.get("status") != "Confirmed",
            world=w10,
        )

    r030 = by_id.get("R-030")
    if r030 and r030.get("predicate"):
        w30 = build_world("t_r30_", facts=facts, ctx=ctx)
        ax30 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w30, facts, priors, laws))]
        out["F-R030-COMPROMISED-FIXED-EGRESS-PROXY"] = prove_non_vacuous(
            [
                *ax30,
                *law_assertions(w30, confirmed, {"R-011"}),
                ("R-030", PREDICATES[r030["predicate"]](w30)),
                ("fault_egress_compromised", w30.fault_egress_proxy_vm_compromised),
            ],
            ("neg_egress_isolation", w30.egress_proxy_pivots_into_prod_or_lan),
            required_laws={"R-011", "R-030"},
            advisory=r030.get("status") != "Confirmed",
            world=w30,
        )

    w8 = build_world("t_r08_", facts=facts, ctx=ctx)
    ax8 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w8, facts, priors, laws))]
    out["F-R008-ZERO-CLIENT-MOBILE-RESCUE-NO-VPN"] = prove_non_vacuous(
        [
            *ax8,
            *law_assertions(w8, confirmed, {"R-004", "R-008"}),
            ("fault_gw_down", z3.Not(w8.gw_up)),
            ("fault_cf_up", w8.cf_up),
            ("no_alt_idp_deployed", z3.Not(w8.alt_https_idp_rescue_up)),
            ("fault_no_inbound_wan", w8.inbound_wan_port_count == 0),
        ],
        ("neg_browser_rescue", z3.Not(zero_client_browser_rescue_ok(w8))),
        required_laws={"R-004", "R-008"},
        world=w8,
    )

    w9 = build_world("t_r09_", facts=facts, ctx=ctx)
    sla = priors["sla"]
    ax9 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w9, facts, priors, laws))]
    out["F-R009-VPS-SEVEN-DAY-DISCONNECT-AUTONOMY"] = prove_non_vacuous(
        [
            *ax9,
            *law_assertions(w9, confirmed, {"R-003", "R-009"}),
            ("vps_coupling_cost", w9.vps_coupled_extra_downtime_c_hr >= 3000),
            ("prior_budget", w9.annual_downtime_budget_c_hr == sla["annual_downtime_budget_c_hr"]),
        ],
        (
            "neg_home_autonomy",
            z3.Or(
                w9.home_runtime_depends_on_vps,
                w9.vps_offline_days < w9.vps_min_offline_autonomy_days,
                w9.total_expected_downtime_c_hr * 2 > w9.annual_downtime_budget_c_hr,
            ),
        ),
        required_laws={"R-003", "R-009"},
        world=w9,
    )
    return out
