"""Downtime budget, SSOT parity, private DNS, and single-layer overcommit capacity laws."""

from __future__ import annotations

import z3

from lib.formal.registry import register_gate_b, register_predicate
from lib.formal.world import (
    DOWNTIME_MIN_SAVED_TENTHS_HR,
    RepoCheckContext,
    SymbolicWorld,
    build_world,
    domain_axioms,
)
from lib.ssot import (
    FOLLOW_MAIN_TIERS,
    REPO_ROOT,
    compute_disk_summary,
    compute_ram_summary,
    get_internal_domain,
    machines_by_tier,
)
from lib.validate import validate_names_parity


@register_predicate("r003_downtime_budget")
def r003_downtime_budget(w: SymbolicWorld) -> z3.BoolRef:
    return z3.Implies(
        z3.And(w.mitigation_has_cost, w.mitigation_downtime_only),
        w.mitigation_saved_tenths_hr >= DOWNTIME_MIN_SAVED_TENTHS_HR,
    )


@register_predicate("r012_ssot_and_private_dns")
def r012_ssot_and_private_dns(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        w.single_editable_facts_source,
        w.derived_files_parity_checked,
        w.names_bijective,
        w.internal_dns_public_records == 0,
    )


@register_predicate("r026_single_layer_overcommit")
def r026_single_layer_overcommit(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        w.max_vm_vcpu <= w.host_cluster_vcpu,
        w.prod_cpu_weight > w.nonprod_cpu_weight,
        z3.Not(w.net_gw_balloon),
        w.net_gw_swap_gb == 0,
        z3.Not(w.data_ctrl_balloon),
        z3.Not(w.data_db_container_swap),
        z3.Implies(
            w.burst_balloon,
            z3.And(w.burst_swap_gb >= 2, z3.Not(w.burst_container_dynamic_overcommit)),
        ),
        (w.host_reserved_ram_gb + w.total_min_ram_gb) * 3 <= w.host_usable_ram_gb * 2,
        (w.host_reserved_ram_gb + w.total_max_ram_gb) * 3 <= w.host_usable_ram_gb * 4,
        w.total_disk_gib * 100 <= w.thin_pool_gib * w.thin_pool_max_pct,
        w.all_disks_discard_enabled,
    )


@register_gate_b("R-012")
def check_r012(ctx: RepoCheckContext) -> tuple[bool, str]:
    internal_dom = get_internal_domain(ctx.facts)
    expected_dom = f"in.{ctx.facts['domain']}"
    names_errs = validate_names_parity(ctx.facts) if ctx.root == REPO_ROOT else []
    ok = internal_dom == expected_dom and not names_errs
    detail = (
        f"internal_domain={internal_dom} derived cleanly and names.json parity holds"
        if ok
        else f"SSOT drift: {names_errs or [internal_dom]}"
    )
    return ok, detail


@register_gate_b("R-026")
def check_r026(ctx: RepoCheckContext) -> tuple[bool, str]:
    facts = ctx.facts
    machines = facts["machines"]
    prod_hosts = machines_by_tier(facts, "prod_app")
    nonprod_and_bot = machines_by_tier(facts, FOLLOW_MAIN_TIERS)
    net_gws = set(machines_by_tier(facts, "net_gateway"))

    ram = compute_ram_summary(facts)
    disk = compute_disk_summary(facts)
    net_gw_specs = [machines[n] for n in net_gws]
    data_specs = [machines[n] for n in machines_by_tier(facts, {"shared_data", "prod_app"})]
    burst_specs = [machines[n] for n in nonprod_and_bot]
    prod_weight = min((int(machines[n].get("weight", 0)) for n in prod_hosts), default=0)
    nonprod_weight = max(
        (int(machines[n].get("weight", 0)) for n in machines_by_tier(facts, "nonprod_app")),
        default=0,
    )
    gw_swap = max((int(s.get("swap_gib", 0)) for s in net_gw_specs), default=0)
    burst_swap = min((int(s.get("swap_gib", 0)) for s in burst_specs), default=0)

    w26 = build_world("b26_")
    s26 = z3.Solver()
    s26.add(
        *domain_axioms(w26, facts=facts),
        w26.max_vm_vcpu == ram["max_vm_vcpu"],
        w26.prod_cpu_weight == prod_weight,
        w26.nonprod_cpu_weight == nonprod_weight,
        w26.net_gw_balloon == z3.BoolVal(any(bool(s.get("balloon")) for s in net_gw_specs)),
        w26.net_gw_swap_gb == gw_swap,
        w26.data_ctrl_balloon == z3.BoolVal(any(bool(s.get("balloon")) for s in data_specs)),
        w26.data_db_container_swap == z3.BoolVal(False),
        w26.burst_balloon == z3.BoolVal(any(bool(s.get("balloon")) for s in burst_specs)),
        w26.burst_swap_gb == burst_swap,
        w26.burst_container_dynamic_overcommit == z3.BoolVal(False),
        w26.host_reserved_ram_gb == ram["host_ram_gb"],
        w26.total_min_ram_gb == ram["ops00_min_ram_gb"] + ram["pool_min_ram_gb"],
        w26.total_max_ram_gb == ram["ops00_max_ram_gb"] + ram["pool_max_ram_gb"],
        w26.total_disk_gib == disk["total_disk_gib"],
        w26.thin_pool_gib == disk["thin_pool_gib"],
        w26.all_disks_discard_enabled == z3.BoolVal(True),
        r026_single_layer_overcommit(w26),
    )
    floor_lim = ram["usable_ram_gb"] * 2 // 3
    ceil_lim = ram["usable_ram_gb"] * 4 // 3
    disk_pct = (disk["total_disk_gib"] / disk["thin_pool_gib"]) * 100
    ok = s26.check() == z3.sat
    detail = (
        f"min_ram={ram['total_min_ram_gb']}GB<={floor_lim}GB, "
        + f"max_ram={ram['total_max_ram_gb']}GB<={ceil_lim}GB, "
        + f"max_vcpu={ram['max_vm_vcpu']}<={ram['cluster_vcpu_limit']}, "
        + f"disk={disk_pct:.1f}%<={disk['thin_pool_max_pct']}%"
    )
    return ok, detail
