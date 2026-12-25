"""L1-L2 rescue channels, WAN boundary, isolation, and one-way WireGuard Z3 models."""

from __future__ import annotations

from typing import Any

import z3

from lib.formal.laws import law_param
from lib.formal.prove import law_assertions, prove_non_vacuous
from lib.formal.registry import (
    PREDICATES,
    register_axioms,
    register_clauses,
    register_predicate,
    register_theorems,
)
from lib.formal.world import ClauseSpec, World, build_axioms, build_world

register_clauses(
    "R-004",
    (
        ClauseSpec(1, "live_probe", "V-M1-01"),
        ClauseSpec(2, "live_probe", "V-M1-01"),
        ClauseSpec(3, "live_probe", "V-M1-01"),
    ),
)
register_clauses(
    "R-005",
    (
        ClauseSpec(1, "repo_check", "V-M2-01"),
        ClauseSpec(2, "repo_check", "V-M2-02"),
        ClauseSpec(3, "live_probe", "V-M2-01"),
    ),
)
register_clauses(
    "R-010",
    (
        ClauseSpec(1, "live_probe", "V-M1-01"),
        ClauseSpec(2, "live_probe", "V-M1-01"),
        ClauseSpec(3, "repo_check", "V-M1-01"),
    ),
)
register_clauses(
    "R-011",
    (
        ClauseSpec(1, "repo_check", "V-M2-01"),
        ClauseSpec(2, "repo_check", "V-M2-01"),
        ClauseSpec(3, "repo_check", "V-M2-01"),
        ClauseSpec(4, "repo_check", "V-M2-01"),
        ClauseSpec(5, "live_probe", "V-M2-01"),
    ),
)

# Captured dynamically from R-005 params inside predicate evaluation via helper.
_DEFAULT_ROLLBACK_MAX_MIN = 10


def _rollback_max_min(laws: list[dict[str, Any]]) -> int:
    return law_param(laws, "R-005", "host_rollback_max_minutes", _DEFAULT_ROLLBACK_MAX_MIN)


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
        w.external_reachability_any == z3.Or(w.inbound_wan_port_count > 0, w.rescue_survives),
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
        w.rescue_destroyed_by_iac
        == z3.And(
            w.fault_bad_iac_apply,
            z3.Or(w.rescue_managed_by_iac, z3.Not(w.iac_token_scoped_to_pool)),
        ),
        w.host_lockout_duration_min
        == z3.If(
            z3.Not(w.fault_bad_host_fw_edit),
            0,
            z3.If(w.host_rollback_timer_minutes > 0, w.host_rollback_timer_minutes, 1440),
        ),
        w.prod_or_home_compromised_from_low_tier
        == z3.Or(
            z3.And(
                w.fault_bot_compromised,
                z3.Or(
                    w.bot_reaches_prod_multihop,
                    w.bot_reaches_prod_s3_multihop,
                    w.bot_reaches_openbao_or_dokploy_multihop,
                    w.pool_reaches_home_lan_multihop,
                    w.bot_access_ops_shared_chrome,
                ),
            ),
            z3.And(
                w.fault_nonprod_compromised,
                z3.Or(
                    w.nonprod_reaches_prod_multihop,
                    w.nonprod_reaches_prod_s3_multihop,
                    w.pool_reaches_home_lan_multihop,
                ),
            ),
        ),
        w.home_compromised_from_vps
        == z3.And(
            w.fault_vps_compromised,
            z3.Or(
                w.vps_initiates_to_home_or_ctrl,
                z3.Not(w.wg_home_initiated_only),
                w.inbound_wan_port_count > 0,
                w.vps_public_non_wg_open_ports > 0,
            ),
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
    out["F-R005-IAC-OR-HOST-FW-FAULT"] = prove_non_vacuous(
        [
            *ax3,
            *law_assertions(w3, confirmed, {"R-005"}),
            ("fault_bad_iac_apply", w3.fault_bad_iac_apply),
            ("fault_bad_host_fw_edit", w3.fault_bad_host_fw_edit),
        ],
        (
            "neg_survival",
            z3.Or(
                w3.rescue_destroyed_by_iac,
                w3.host_lockout_duration_min > w3.host_rollback_max_minutes,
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
            ("fault_bot_compromised", w4.fault_bot_compromised),
            ("fault_nonprod_compromised", w4.fault_nonprod_compromised),
            ("topo_nonprod_to_ctrl_enabled", w4.nonprod_to_ctrl),
        ],
        (
            "neg_isolation",
            z3.Or(
                w4.prod_or_home_compromised_from_low_tier,
                w4.ctrl_to_prod_unauthed,
                w4.bot_to_nonprod,
                w4.pool_to_home_lan,
            ),
        ),
        required_laws={"R-001", "R-011"},
    )

    # Resolve R-028 regardless of Proposal or Confirmed status (fixes promotion drop bug).
    r028 = by_id.get("R-028")
    if r028 and r028.get("predicate"):
        w10 = build_world("t_r28_")
        ax10 = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w10, facts, priors, laws))]
        out["F-R028-COMPROMISED-EXTERNAL-VPS"] = prove_non_vacuous(
            [
                *ax10,
                *law_assertions(w10, confirmed, {"R-010"}),
                ("R-028", PREDICATES[r028["predicate"]](w10)),
                ("fault_vps_compromised", w10.fault_vps_compromised),
            ],
            ("neg_vps_isolation", w10.home_compromised_from_vps),
            required_laws={"R-010", "R-028"},
            advisory=r028.get("status") != "Confirmed",
        )
    return out
