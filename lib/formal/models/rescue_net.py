"""L1-L2 rescue channels, WAN boundary, isolation, and one-way WireGuard Z3 models."""

from __future__ import annotations

from typing import Any

import z3

from lib.formal.laws import law_param
from lib.formal.prove import law_assertions, prove_non_vacuous
from lib.formal.registry import (
    PREDICATES,
    build_axioms,
    register_axioms,
    register_predicate,
    register_theorems,
)
from lib.formal.world import World, build_world

_DEFAULT_ROLLBACK_MAX_MIN = 10


def _rollback_max_min(laws: list[dict[str, Any]]) -> int:
    return law_param(laws, "R-005", "host_rollback_max_minutes", _DEFAULT_ROLLBACK_MAX_MIN)


def zero_client_browser_rescue_ok(w: World) -> z3.BoolRef:
    """Plain shorthand helper (not a Z3 definition symbol) for zero-client browser rescue."""
    return z3.And(
        w.https_browser_rescue_proxy_up,
        w.browser_rescue_locally_verified,
        w.web_desktop_and_tty_available,
        w.access_browser_app_count >= w.min_rescue_browser_apps,
        z3.Not(w.unauthed_browser_rescue_exposed),
    )


@register_axioms
def rescue_net_axioms(
    w: World,
    facts: dict[str, Any],
    priors: dict[str, Any],
    laws: list[dict[str, Any]],
) -> list[z3.BoolRef]:
    del facts
    ts_p = priors["vendor_and_platform_priors"]["tailscale_free_plan"]
    rollback_cap = _rollback_max_min(laws)
    min_vps_days = law_param(laws, "R-009", "min_vps_offline_autonomy_days", 7)
    min_browser_apps = law_param(laws, "R-008", "rescue_browser_app_count", 5)
    return [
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
            w.pool_to_home_lan,
            z3.Not(w.non_gw_ipfilter_enabled),
            z3.Not(w.gw_outer_ipfilter_enabled),
            w.ts_gw_reaches_host_or_ops,
        ),
        w.nonprod_reaches_prod_multihop
        == z3.Or(
            w.nonprod_to_prod,
            z3.And(w.nonprod_to_ctrl, w.ctrl_to_prod_unauthed),
            w.staging_access_prod_vault_or_dokploy,
        ),
        w.nonprod_reaches_prod_s3_multihop
        == z3.Or(w.nonprod_to_prod_s3, w.nonprod_to_prod, w.staging_access_prod_or_backup_r2),
        w.bot_reaches_prod_multihop
        == z3.Or(
            w.bot_to_prod,
            w.bot_access_ai_or_prod_vault,
            z3.And(w.bot_to_nonprod, w.nonprod_reaches_prod_multihop),
            z3.And(w.bot_to_ctrl, w.ctrl_to_prod_unauthed),
        ),
        w.bot_reaches_prod_s3_multihop
        == z3.Or(
            w.bot_to_prod_s3,
            w.bot_to_prod,
            w.bot_access_prod_or_backup_r2,
            z3.And(w.bot_to_nonprod, w.nonprod_reaches_prod_s3_multihop),
        ),
        w.bot_reaches_openbao_or_dokploy_multihop
        == z3.Or(w.bot_to_ctrl, z3.And(w.bot_to_nonprod, w.nonprod_to_ctrl)),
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
    ]


@register_predicate("r004_dual_rescue")
def r004_dual_rescue(w: World) -> z3.BoolRef:
    return z3.And(
        z3.Implies(
            z3.Not(w.gw_up),
            z3.And(z3.Implies(w.cf_up, w.rescue_via_cf), z3.Implies(w.ts_up, w.rescue_via_ts)),
        ),
        w.cf_local_audtag_enforced,
        w.root_ssh_disabled,
        w.ts_node_count <= w.ts_max_nodes,
    )


@register_predicate("r005_rescue_outside_iac")
def r005_rescue_outside_iac(w: World) -> z3.BoolRef:
    return z3.And(
        z3.Not(w.rescue_managed_by_iac),
        w.iac_token_scoped_to_pool,
        w.workstation_fw_restricted_to_host,
        w.host_rollback_timer_minutes > 0,
        w.host_rollback_timer_minutes <= w.host_rollback_max_minutes,
        w.host_manual_edit_logged_to_drive,
    )


@register_predicate("r008_zero_client_browser_ops")
def r008_zero_client_browser_ops(w: World) -> z3.BoolRef:
    return z3.And(
        w.entry_only_identity_count == 0,
        w.web_desktop_and_tty_available,
        w.access_browser_app_count >= w.min_rescue_browser_apps,
        z3.Not(w.access_bypass_outside_vnc_ws),
    )


@register_predicate("r009_single_center_vps_decoupled")
def r009_single_center_vps_decoupled(w: World) -> z3.BoolRef:
    return z3.And(
        z3.Not(w.home_runtime_depends_on_vps),
        w.vps_offline_days >= w.vps_min_offline_autonomy_days,
        z3.Not(w.vps_federation_enabled_in_facts),
    )


@register_predicate("r010_wan_boundary")
def r010_wan_boundary(w: World) -> z3.BoolRef:
    return z3.And(
        w.inbound_wan_port_count == 0,
        z3.Not(w.host_accepts_public_ipv6_ra),
        z3.Not(w.pool_outbound_tcp25_allowed),
    )


@register_predicate("r011_isolation")
def r011_isolation(w: World) -> z3.BoolRef:
    return z3.And(
        z3.Not(w.pool_reaches_home_lan_multihop),
        z3.Not(w.home_lan_device_reaches_ops),
        w.non_gw_ipfilter_enabled,
        z3.Not(w.gw_inner_ipfilter_enabled),
        w.gw_outer_ipfilter_enabled,
        z3.Not(w.ts_gw_reaches_host_or_ops),
        z3.Not(w.nonprod_reaches_prod_multihop),
        z3.Not(w.nonprod_reaches_prod_s3_multihop),
        z3.Not(w.bot_reaches_prod_multihop),
        z3.Not(w.bot_reaches_prod_s3_multihop),
        z3.Not(w.bot_reaches_openbao_or_dokploy_multihop),
        z3.Not(w.staging_access_prod_vault_or_dokploy),
        z3.Not(w.staging_access_prod_or_backup_r2),
        z3.Not(w.bot_access_prod_or_backup_r2),
    )


@register_predicate("r028_vps_one_way_wg")
def r028_vps_one_way_wg(w: World) -> z3.BoolRef:
    return z3.And(
        w.wg_home_initiated_only,
        w.vps_public_non_wg_open_ports == 0,
        z3.Not(w.vps_initiates_to_home_or_ctrl),
    )


@register_theorems
def rescue_net_theorems(
    laws: list[dict[str, Any]],
    facts: dict[str, Any],
    priors: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    confirmed = [law for law in laws if law.get("status") == "Confirmed"]
    by_id = {law["id"]: law for law in laws}
    out: dict[str, dict[str, Any]] = {}

    w1 = build_world("t_r04_gw_")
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
    )

    w2 = build_world("t_r04_edge_")
    ax2 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w2, facts, priors, laws))]
    out["F-R004-EDGE-ACCESS-DELETED"] = prove_non_vacuous(
        [
            *ax2,
            *law_assertions(w2, confirmed, {"R-004"}),
            ("fault_edge_access_deleted", z3.Not(w2.cf_edge_policy_present)),
        ],
        ("neg_fail_closed", w2.cf_rescue_unauthed_exposed),
        required_laws={"R-004"},
    )

    w3 = build_world("t_r05_")
    ax3 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w3, facts, priors, laws))]
    lockout_min = z3.If(w3.host_rollback_timer_minutes > 0, w3.host_rollback_timer_minutes, 1440)
    out["F-R005-IAC-OR-HOST-FW-FAULT"] = prove_non_vacuous(
        [*ax3, *law_assertions(w3, confirmed, {"R-005"})],
        (
            "neg_survival",
            z3.Or(
                w3.rescue_managed_by_iac,
                z3.Not(w3.iac_token_scoped_to_pool),
                lockout_min > w3.host_rollback_max_minutes,
            ),
        ),
        required_laws={"R-005"},
    )

    w4 = build_world("t_r11_")
    ax4 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w4, facts, priors, laws))]
    out["F-R011-COMPROMISED-SANDBOX-LATERAL-PIVOT"] = prove_non_vacuous(
        [
            *ax4,
            *law_assertions(w4, confirmed, {"R-001", "R-011"}),
            ("topo_nonprod_to_ctrl_enabled", w4.nonprod_to_ctrl),
        ],
        (
            "neg_isolation",
            z3.Or(
                w4.bot_reaches_prod_multihop,
                w4.bot_reaches_prod_s3_multihop,
                w4.bot_reaches_openbao_or_dokploy_multihop,
                w4.nonprod_reaches_prod_multihop,
                w4.nonprod_reaches_prod_s3_multihop,
                w4.pool_reaches_home_lan_multihop,
                w4.bot_access_ops_shared_chrome,
                w4.ctrl_to_prod_unauthed,
                w4.bot_to_nonprod,
                w4.pool_to_home_lan,
            ),
        ),
        required_laws={"R-001", "R-011"},
    )

    r028 = by_id.get("R-028")
    if r028 and r028.get("predicate"):
        w10 = build_world("t_r28_")
        ax10 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w10, facts, priors, laws))]
        out["F-R028-COMPROMISED-EXTERNAL-VPS"] = prove_non_vacuous(
            [
                *ax10,
                *law_assertions(w10, confirmed, {"R-010"}),
                ("R-028", PREDICATES[r028["predicate"]](w10)),
            ],
            (
                "neg_vps_isolation",
                z3.Or(
                    w10.vps_initiates_to_home_or_ctrl,
                    z3.Not(w10.wg_home_initiated_only),
                    w10.inbound_wan_port_count > 0,
                    w10.vps_public_non_wg_open_ports > 0,
                ),
            ),
            required_laws={"R-010", "R-028"},
            advisory=r028.get("status") != "Confirmed",
        )

    w8 = build_world("t_r08_")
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
    )

    w9 = build_world("t_r09_")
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
    )
    return out
