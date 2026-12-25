"""Downtime budget priors, SSOT parity, private DNS, and R-026 capacity laws."""

from __future__ import annotations

import re
from typing import Any

import yaml
import z3

from lib.formal.domains._parsers import extract_hcl_disks, extract_hcl_vm_resources, hcl_unquote
from lib.formal.priors import effective_outage_c_hr, validate_priors
from lib.formal.registry import register_clauses, register_gate_b, register_predicate
from lib.formal.world import (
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
from lib.validate import validate_capacity, validate_names_parity

_DB_IMAGE_TOKENS = (
    "postgres", "pgvector", "timescale", "clickhouse", "redis", "valkey", "mysql", "mariadb",
)
_MEM_UNIT_MULT = {
    "": 1, "b": 1, "k": 1024, "kb": 1024, "kib": 1024,
    "m": 1024**2, "mb": 1024**2, "mib": 1024**2,
    "g": 1024**3, "gb": 1024**3, "gib": 1024**3,
}
_MEM_SIZE_RE = re.compile(r"^\s*(\d+)\s*([a-zA-Z]*)\s*\Z")


def _parse_mem_bytes(val: Any) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if not isinstance(val, str) or not (m := _MEM_SIZE_RE.match(val)):
        return None
    mult = _MEM_UNIT_MULT.get(m.group(2).lower())
    return int(m.group(1)) * mult if mult is not None else None


register_clauses(
    "R-003",
    (
        ClauseSpec(1, "policy_axiom"),
        ClauseSpec(2, "repo_ast", "V-M2-09"),
        ClauseSpec(3, "repo_ast", "V-M2-09"),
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
        ClauseSpec(1, "repo_ast", "V-M2-01"), ClauseSpec(2, "repo_ast", "V-M2-01"),
        ClauseSpec(3, "repo_ast", "V-M2-06"), ClauseSpec(4, "repo_ast", "V-M2-01"),
        ClauseSpec(5, "repo_ast", "V-M2-06"), ClauseSpec(6, "repo_ast", "V-M2-01"),
        ClauseSpec(7, "repo_ast", "V-M2-01"), ClauseSpec(8, "repo_ast", "V-M2-01"),
        ClauseSpec(9, "repo_ast", "V-M2-02"), ClauseSpec(10, "live_probe", "V-M3-03"),
    ),
)


@register_predicate("r003_downtime_budget")
def r003_downtime_budget(w: SymbolicWorld) -> z3.BoolRef:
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
        w.vps_restore_drills_before_wipe >= w.vps_min_restore_drills,
    )


@register_gate_b("R-003")
def check_r003(ctx: RepoCheckContext) -> list[GateBFinding]:
    if schema_errs := validate_priors(ctx.priors):
        return [GateBFinding("FAIL", f"invalid priors.yaml: {schema_errs}", gate="V-M2-09")]
    sla = ctx.priors["sla"]
    budget, shock = sla["annual_downtime_budget_c_hr"], sla["black_swan_fiber_cut_c_hr"]
    baseline = sum(effective_outage_c_hr(item) for item in ctx.priors["outage_priors"])
    w3 = build_world("b3_")
    s3 = z3.Solver()
    s3.add(
        *domain_axioms(w3, facts=ctx.facts, priors=ctx.priors),
        w3.annual_downtime_budget_c_hr == budget,
        w3.baseline_expected_downtime_c_hr == baseline,
        w3.mitigation_has_cost == z3.BoolVal(True),
        w3.mitigation_downtime_only == z3.BoolVal(True),
        r003_downtime_budget(w3),
    )
    ok_budget = s3.check() == z3.sat
    leaked: list[str] = []
    for item in ctx.priors["rejected_mitigations"]:
        wm = build_world("b3m_")
        sm = z3.Solver()
        sm.add(
            *domain_axioms(wm, facts=ctx.facts, priors=ctx.priors),
            wm.annual_downtime_budget_c_hr == budget,
            wm.baseline_expected_downtime_c_hr == baseline,
            wm.mitigation_has_cost == z3.BoolVal(item["has_cost_or_maint"]),
            wm.mitigation_downtime_only == z3.BoolVal(True),
            wm.mitigation_saved_c_hr == int(item["saved_c_hr"]),
            r003_downtime_budget(wm),
        )
        if sm.check() != z3.unsat:
            leaked.append(str(item["id"]))
    ok = ok_budget and not leaked
    detail = (
        f"priors baseline={baseline / 100:.2f}h, 2x={baseline * 2 / 100:.2f}h, "
        + f"+shock={(baseline + shock) / 100:.2f}h <= {budget / 100:.2f}h; "
        + f"all {len(ctx.priors['rejected_mitigations'])} rejected mitigations pruned"
        if ok
        else f"R-003 budget_ok={ok_budget} unpruned_mitigations={leaked}"
    )
    return [GateBFinding("PASS" if ok else "FAIL", detail, gate="V-M2-09")]


@register_gate_b("R-012")
def check_r012(ctx: RepoCheckContext) -> list[GateBFinding]:
    internal_dom, expected_dom = get_internal_domain(ctx.facts), f"in.{ctx.facts['domain']}"
    declared_envs, expected_envs = set((ctx.facts.get("envs") or {}).keys()), set(VALID_ENVS)
    names_path = ctx.root / "names.json"
    names_errs = (
        validate_names_parity(ctx.facts, names_path)
        if (ctx.root == REPO_ROOT or names_path.is_file())
        else []
    )
    ok = internal_dom == expected_dom and declared_envs == expected_envs and not names_errs
    detail = (
        f"internal_domain={internal_dom}, envs={sorted(declared_envs)}, and names.json parity hold"
        if ok
        else f"SSOT drift: dom={internal_dom} envs={sorted(declared_envs)} names={names_errs}"
    )
    return [GateBFinding("PASS" if ok else "FAIL", detail)]


def _check_compose_db_swap(compose_files: list) -> list[str]:
    bad: list[str] = []
    for cf in compose_files:
        data = yaml.safe_load(cf.read_text(encoding="utf-8"))
        for svc_name, svc in ((data or {}).get("services") or {}).items():
            if not isinstance(svc, dict):
                continue
            image = str(svc.get("image") or "").lower()
            if any(tok in image for tok in _DB_IMAGE_TOKENS):
                mem, mswap = _parse_mem_bytes(svc.get("mem_limit")), _parse_mem_bytes(
                    svc.get("memswap_limit")
                )
                if mem is None or mswap is None or mswap != mem:
                    bad.append(f"{cf.name}:{svc_name} missing memswap_limit==mem_limit")
    return bad


@register_gate_b("R-026")
def check_r026(ctx: RepoCheckContext) -> list[GateBFinding]:
    facts = ctx.facts
    if cap_errs := [e for e in validate_capacity(facts) if e.startswith("capacity.")]:
        return [GateBFinding("FAIL", f"R-026 invalid capacity fields: {cap_errs}", gate="V-M2-01")]
    machines = facts["machines"]
    top_names = machines_by_tier(facts, {"prod_app", "net_gateway"})
    lower_names = [
        n for n, m in machines.items() if not m.get("external") and n not in set(top_names)
    ]
    burst_names = machines_by_tier(facts, FOLLOW_MAIN_TIERS)
    net_gws = set(machines_by_tier(facts, "net_gateway"))
    stateful_names = machines_by_tier(facts, {"shared_data", "prod_app", "deploy_ctrl"})
    ram, disk = compute_ram_summary(facts), compute_disk_summary(facts)
    pve_p = ctx.priors["vendor_and_platform_priors"]["proxmox_memory_and_lvm_thin"]
    shape_errs: list[str] = []
    if ram["usable_ram_gb"] != pve_p["host_usable_ram_gb_const"]:
        shape_errs.append(f"usable_ram_gb={ram['usable_ram_gb']} != priors")
    if ram["cluster_vcpu_limit"] != pve_p["host_cluster_vcpu_const"]:
        shape_errs.append(f"cluster_vcpu_limit={ram['cluster_vcpu_limit']} != priors")
    for n in sorted(net_gws) + sorted(stateful_names):
        s = machines[n]
        m_max = int(s.get("max_ram_gb", s.get("ram_gb", 0)))
        m_min = int(s.get("min_ram_gb", s.get("ram_gb", m_max)))
        if m_min != m_max:
            shape_errs.append(f"{n} must lock min_ram==max_ram ({m_min}!={m_max})")
    for n in sorted(burst_names):
        s = machines[n]
        m_max = int(s.get("max_ram_gb", s.get("ram_gb", 0)))
        m_min = int(s.get("min_ram_gb", s.get("ram_gb", m_max)))
        if m_min >= m_max or not s.get("balloon") or int(s.get("swap_gib", 0)) < 2:
            shape_errs.append(f"{n} elastic tier must set min<max, balloon=true, swap>=2")

    w26 = build_world("b26_")
    s26 = z3.Solver()
    s26.add(
        *domain_axioms(w26, facts=facts, priors=ctx.priors),
        w26.max_vm_vcpu == ram["max_vm_vcpu"],
        w26.prod_cpu_weight
        == min((int(machines[n].get("weight", 0)) for n in top_names), default=0),
        w26.nonprod_cpu_weight
        == max((int(machines[n].get("weight", 0)) for n in lower_names), default=0),
        w26.net_gw_balloon == z3.BoolVal(any(bool(machines[n].get("balloon")) for n in net_gws)),
        w26.net_gw_swap_gb
        == max((int(machines[n].get("swap_gib", 0)) for n in net_gws), default=0),
        w26.data_ctrl_balloon
        == z3.BoolVal(any(bool(machines[n].get("balloon")) for n in stateful_names)),
        w26.data_db_container_swap == z3.BoolVal(False),
        w26.burst_balloon == z3.BoolVal(all(bool(machines[n].get("balloon")) for n in burst_names)),
        w26.burst_swap_gb
        == min((int(machines[n].get("swap_gib", 0)) for n in burst_names), default=0),
        w26.burst_container_dynamic_overcommit == z3.BoolVal(False),
        w26.host_reserved_ram_gb == ram["host_ram_gb"],
        w26.total_min_ram_gb == ram["ops00_min_ram_gb"] + ram["pool_min_ram_gb"],
        w26.total_max_ram_gb == ram["ops00_max_ram_gb"] + ram["pool_max_ram_gb"],
        w26.total_disk_gib == disk["total_disk_gib"],
        w26.thin_pool_gib == disk["thin_pool_gib"],
        w26.all_disks_discard_enabled == z3.BoolVal(True),
        w26.vps_restore_drills_before_wipe == pve_p["vps_min_restore_drills_before_wipe"],
        r026_single_layer_overcommit(w26),
    )
    ok_main = s26.check() == z3.sat and not shape_errs
    disk_pct = (disk["total_disk_gib"] / disk["thin_pool_gib"]) * 100
    findings = [
        GateBFinding(
            "PASS" if ok_main else "FAIL",
            f"min_ram={ram['total_min_ram_gb']}GB<={ram['usable_ram_gb'] * 2 // 3}GB, "
            + f"max_ram={ram['total_max_ram_gb']}GB<={ram['usable_ram_gb'] * 4 // 3}GB, "
            + f"max_vcpu={ram['max_vm_vcpu']}<={ram['cluster_vcpu_limit']}, "
            + f"disk={disk['total_disk_gib']}/{disk['thin_pool_gib']}GiB "
            + f"({disk_pct:.1f}%<={disk['thin_pool_max_pct']}%)"
            if ok_main
            else f"R-026 violations: shape={shape_errs} sat={s26.check()}",
            gate="V-M2-01",
        )
    ]

    tf_files = sorted((ctx.root / "stacks" / "00-foundation").rglob("*.tf"))
    if not tf_files:
        findings.append(
            GateBFinding("PENDING", "stacks/00-foundation/*.tf not yet present", gate="V-M2-02")
        )
    else:
        bad_tf: list[str] = []
        for tf in tf_files:
            vms, dups, perr = extract_hcl_vm_resources(tf)
            rel = tf.relative_to(ctx.root).as_posix()
            if perr or dups:
                bad_tf.append(f"{rel}:{perr or dups}")
                continue
            for lbl, body in vms:
                for d in extract_hcl_disks(body):
                    disc = str(hcl_unquote(d.get("discard", ""))).lower()
                    if disc not in {"on", "true"}:
                        bad_tf.append(f"{rel}:{lbl}:discard={disc!r}")
                        break
            from lib.formal.domains._parsers import load_hcl_file

            def _scan_bad_discard(obj: Any) -> bool:
                if isinstance(obj, dict):
                    if "discard" in obj and str(hcl_unquote(obj["discard"])).lower() in {
                        "ignore", "off", "false",
                    }:
                        return True
                    return any(_scan_bad_discard(v) for k, v in obj.items() if k != "__comments__")
                return isinstance(obj, list) and any(_scan_bad_discard(x) for x in obj)

            if _scan_bad_discard(load_hcl_file(tf)):
                bad_tf.append(f"{rel}:discard_off")
        findings.append(
            GateBFinding(
                "PASS" if not bad_tf else "FAIL",
                "stacks/00-foundation/*.tf enables disk discard=on on all static/dynamic disks"
                if not bad_tf
                else f"disk discard violations: {bad_tf}",
                gate="V-M2-02",
            )
        )

    compose_files = sorted(
        list((ctx.root / "services").rglob("compose.yaml"))
        + list((ctx.root / "services").rglob("compose.yml"))
    )
    if not compose_files:
        findings.append(
            GateBFinding("PENDING", "services/*/compose.yaml not yet present", gate="V-M2-06")
        )
    else:
        bad_c = _check_compose_db_swap(compose_files)
        findings.append(
            GateBFinding(
                "PASS" if not bad_c else "FAIL",
                f"audited {len(compose_files)} compose files: all DB services lock memswap_limit"
                if not bad_c
                else f"compose DB swap violations: {bad_c}",
                gate="V-M2-06",
            )
        )
    return findings
