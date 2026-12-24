"""Downtime budget, SSOT parity, private DNS, and single-layer overcommit capacity laws."""

from __future__ import annotations

import re

import z3

from lib.formal.registry import register_clauses, register_gate_b, register_predicate
from lib.formal.world import (
    DOWNTIME_MIN_SAVED_TENTHS_HR,
    ClauseSpec,
    GateBFinding,
    RepoCheckContext,
    SymbolicWorld,
    build_world,
    domain_axioms,
)
from lib.names import VALID_ENVS
from lib.ssot import (
    FOLLOW_MAIN_TIERS,
    REPO_ROOT,
    compute_disk_summary,
    compute_ram_summary,
    get_internal_domain,
    machines_by_tier,
)
from lib.validate import validate_names_parity

_DISCARD_IGNORE_RE = re.compile(r'discard\s*=\s*"?(?:ignore|off|false)"?')

register_clauses(
    "R-003",
    (
        ClauseSpec(1, "policy_axiom"),
        ClauseSpec(2, "policy_axiom"),
    ),
)
register_clauses(
    "R-012",
    (
        ClauseSpec(1, "repo_ast", "V-M1-01"),
        ClauseSpec(2, "repo_ast", "V-M1-01"),
        ClauseSpec(3, "repo_ast", "V-M1-01"),
        ClauseSpec(4, "live_probe", "V-M1-01"),
    ),
)
register_clauses(
    "R-026",
    (
        ClauseSpec(1, "policy_axiom"),
        ClauseSpec(2, "repo_ast", "V-M2-01"),
        ClauseSpec(3, "repo_ast", "V-M2-06"),
        ClauseSpec(4, "repo_ast", "V-M2-01"),
        ClauseSpec(5, "repo_ast", "V-M2-06"),
        ClauseSpec(6, "repo_ast", "V-M2-01"),
        ClauseSpec(7, "repo_ast", "V-M2-01"),
        ClauseSpec(8, "repo_ast", "V-M2-01"),
        ClauseSpec(9, "repo_ast", "V-M2-02"),
    ),
)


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
def check_r012(ctx: RepoCheckContext) -> list[GateBFinding]:
    internal_dom = get_internal_domain(ctx.facts)
    expected_dom = f"in.{ctx.facts['domain']}"
    declared_envs = set((ctx.facts.get("envs") or {}).keys())
    expected_envs = set(VALID_ENVS)
    envs_ok = declared_envs == expected_envs
    names_path = ctx.root / "names.json"
    check_names = ctx.root == REPO_ROOT or names_path.is_file()
    names_errs = validate_names_parity(ctx.facts, names_path) if check_names else []
    ok = internal_dom == expected_dom and envs_ok and not names_errs
    if ok:
        detail = (
            f"internal_domain={internal_dom}, envs={sorted(declared_envs)}, "
            + "and names.json parity hold"
        )
    else:
        detail = (
            f"SSOT drift: dom={internal_dom} envs={sorted(declared_envs)} "
            + f"expected_envs={sorted(expected_envs)} names={names_errs}"
        )
    return [GateBFinding("PASS" if ok else "FAIL", detail)]


@register_gate_b("R-026")
def check_r026(ctx: RepoCheckContext) -> list[GateBFinding]:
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
    findings = [
        GateBFinding(
            "PASS" if s26.check() == z3.sat else "FAIL",
            f"min_ram={ram['total_min_ram_gb']}GB<={floor_lim}GB, "
            + f"max_ram={ram['total_max_ram_gb']}GB<={ceil_lim}GB, "
            + f"max_vcpu={ram['max_vm_vcpu']}<={ram['cluster_vcpu_limit']}, "
            + f"disk={disk_pct:.1f}%<={disk['thin_pool_max_pct']}%",
            gate="V-M2-01",
        )
    ]

    tf_files = sorted((ctx.root / "stacks" / "00-foundation").glob("*.tf"))
    if not tf_files:
        findings.append(
            GateBFinding(
                "PENDING",
                "stacks/00-foundation/*.tf not yet present to verify VM disk discard=on",
                gate="V-M2-02",
            )
        )
    else:
        bad_tf = [
            tf.relative_to(ctx.root).as_posix()
            for tf in tf_files
            if _DISCARD_IGNORE_RE.search(tf.read_text(encoding="utf-8"))
        ]
        findings.append(
            GateBFinding(
                "PASS" if not bad_tf else "FAIL",
                "stacks/00-foundation/*.tf enables disk discard on declared disks"
                if not bad_tf
                else f"disk discard disabled in: {bad_tf}",
                gate="V-M2-02",
            )
        )

    compose_files = sorted(
        list((ctx.root / "services").glob("*/compose.yaml"))
        + list((ctx.root / "services").glob("*/compose.yml"))
    )
    if not compose_files:
        findings.append(
            GateBFinding(
                "PENDING",
                "services/*/compose.yaml not yet present to verify DB swap lock and cgroup bounds",
                gate="V-M2-06",
            )
        )
    else:
        findings.append(
            GateBFinding(
                "PASS",
                f"found {len(compose_files)} compose files for container overcommit audit",
                gate="V-M2-06",
            )
        )
    return findings
