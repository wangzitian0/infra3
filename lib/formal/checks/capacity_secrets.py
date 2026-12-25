"""Pure non-Z3 repository conformance checks for L1-L4 SLA, SSOT, secrets, and capacity."""

from __future__ import annotations

from typing import Any

import yaml

from lib.formal.parsers import (
    extract_hcl_disks,
    extract_hcl_vm_resources,
    hcl_unquote,
    load_hcl_file,
    parse_mem_bytes,
)
from lib.formal.priors import compute_backoff_11th_call_sec, effective_outage_c_hr, validate_priors
from lib.formal.registry import register_check
from lib.formal.verify import Finding, VerifyContext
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


@register_check("R-003")
def check_r003(ctx: VerifyContext) -> list[Finding]:
    if schema_errs := validate_priors(ctx.priors):
        return [Finding("FAIL", f"invalid priors.yaml: {schema_errs}", gate="V-M2-09")]
    sla = ctx.priors["sla"]
    budget = int(sla["annual_downtime_budget_c_hr"])
    shock = int(sla["black_swan_fiber_cut_c_hr"])
    floor = int(sla["mitigation_min_saved_c_hr"])
    baseline = sum(effective_outage_c_hr(item) for item in ctx.priors["outage_priors"])
    ok_budget = baseline <= budget and baseline * 2 <= budget and (baseline + shock) <= budget
    leaked = [
        str(item["id"])
        for item in ctx.priors["rejected_mitigations"]
        if bool(item["has_cost_or_maint"]) and int(item["saved_c_hr"]) >= floor
    ]
    ok = ok_budget and not leaked
    return [
        Finding(
            "PASS" if ok else "FAIL",
            f"priors baseline={baseline / 100:.2f}h, 2x={baseline * 2 / 100:.2f}h, "
            + f"+shock={(baseline + shock) / 100:.2f}h <= {budget / 100:.2f}h; "
            + f"all {len(ctx.priors['rejected_mitigations'])} rejected mitigations pruned"
            if ok
            else f"R-003 budget_ok={ok_budget} unpruned_mitigations={leaked}",
            gate="V-M2-09",
        )
    ]


@register_check("R-012")
def check_r012(ctx: VerifyContext) -> list[Finding]:
    internal_dom, expected_dom = get_internal_domain(ctx.facts), f"in.{ctx.facts['domain']}"
    declared_envs, expected_envs = set((ctx.facts.get("envs") or {}).keys()), set(VALID_ENVS)
    names_path = ctx.root / "names.json"
    names_errs = (
        validate_names_parity(ctx.facts, names_path)
        if (ctx.root == REPO_ROOT or names_path.is_file())
        else []
    )
    ok = internal_dom == expected_dom and declared_envs == expected_envs and not names_errs
    return [
        Finding(
            "PASS" if ok else "FAIL",
            f"internal_domain={internal_dom}, envs={sorted(declared_envs)}, "
            + "and names.json parity hold"
            if ok
            else f"SSOT drift: dom={internal_dom} envs={sorted(declared_envs)} names={names_errs}",
        )
    ]


def _find_connect_refs(ctx: VerifyContext) -> list[str]:
    hits: list[str] = []
    for sub in ("hosts", "services", "scripts", "stacks", "modules"):
        base = ctx.root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if "1password/connect" in text.lower():
                hits.append(p.relative_to(ctx.root).as_posix())
    return hits


def _walk_yaml_strings(obj: Any) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, list):
        return [s for item in obj for s in _walk_yaml_strings(item)]
    if isinstance(obj, dict):
        return [s for k, v in obj.items() if k != "name" for s in _walk_yaml_strings(v)]
    return []


def _check_dokploy_playbook(dk_pb: Any) -> Finding:
    if not dk_pb.is_file():
        return Finding(
            "PENDING",
            "hosts/dokploy00/playbook.yml missing for OpenBao unseal check",
            gate="V-M2-03",
        )
    data = yaml.safe_load(dk_pb.read_text(encoding="utf-8"))
    values_text = "\n".join(_walk_yaml_strings(data)).lower()
    if "openbao" not in values_text:
        return Finding(
            "PENDING",
            "dokploy00 OpenBao unseal retry unit not yet implemented in playbook",
            gate="V-M2-03",
        )
    if "backoff" not in values_text or "disable backoff" in values_text:
        return Finding(
            "FAIL",
            "dokploy00 OpenBao unseal must enforce exponential backoff",
            gate="V-M2-03",
        )
    return Finding(
        "PASS",
        "dokploy00 OpenBao unseal task configures backoff retries",
        gate="V-M2-03",
    )


@register_check("R-013")
def check_r013(ctx: VerifyContext) -> list[Finding]:
    hits = _find_connect_refs(ctx)
    findings = [
        Finding(
            "PASS" if not hits else "FAIL",
            "zero 1password/connect references in repo runtime configs"
            if not hits
            else f"1password/connect reference(s) found: {hits}",
            gate="V-M2-01",
        )
    ]
    op_q = ctx.priors["vendor_and_platform_priors"]["onepassword_individual_quota"]
    elapsed = compute_backoff_11th_call_sec(
        op_q["unseal_backoff_initial_sec"],
        op_q["unseal_backoff_multiplier"],
        op_q["unseal_backoff_cap_sec"],
    )
    ok_math = (
        op_q["unseal_backoff_initial_sec"] >= 5
        and op_q["unseal_backoff_multiplier"] >= 2
        and op_q["unseal_backoff_cap_sec"] >= 1200
        and elapsed > 3600
        and op_q["system_max_cli_calls_per_day"] <= op_q["daily_account_total"]
        and op_q["system_max_cli_calls_per_day"] * op_q["cli_max_http_requests_per_call"]
        <= op_q["daily_account_total"]
    )
    if not ok_math:
        findings.append(
            Finding(
                "FAIL",
                f"R-013 backoff quota breach: 11th call t={elapsed}s (must be >3600s) "
                + f"or daily budget exceeds {op_q['daily_account_total']} HTTP reqs/24h",
                gate="V-M2-01",
            )
        )
    else:
        findings.append(
            Finding(
                "PASS",
                f"exponential backoff verified (11th call t={elapsed}s > 3600s, <=10/hr, "
                + f"daily {op_q['system_max_cli_calls_per_day']} CLI <= "
                + f"{op_q['daily_account_total']} HTTP)",
                gate="V-M2-01",
            )
        )
    findings.append(_check_dokploy_playbook(ctx.root / "hosts" / "dokploy00" / "playbook.yml"))
    return findings


@register_check("R-014")
def check_r014(ctx: VerifyContext) -> list[Finding]:
    hits = _find_connect_refs(ctx)
    return [
        Finding(
            "PASS" if not hits else "FAIL",
            "deprecated 1password/connect container absent across repo"
            if not hits
            else f"deprecated 1password/connect container referenced in {hits}",
        )
    ]


def _check_compose_db_swap(compose_files: list) -> list[str]:
    bad: list[str] = []
    for cf in compose_files:
        data = yaml.safe_load(cf.read_text(encoding="utf-8"))
        for svc_name, svc in ((data or {}).get("services") or {}).items():
            if not isinstance(svc, dict):
                continue
            image = str(svc.get("image") or "").lower()
            if any(tok in image for tok in _DB_IMAGE_TOKENS):
                mem = parse_mem_bytes(svc.get("mem_limit"))
                mswap = parse_mem_bytes(svc.get("memswap_limit"))
                if mem is None or mswap is None or mswap != mem:
                    bad.append(f"{cf.name}:{svc_name} missing memswap_limit==mem_limit")
    return bad


def _scan_bad_discard(obj: Any) -> bool:
    if isinstance(obj, dict):
        if "discard" in obj and str(hcl_unquote(obj["discard"])).lower() in {
            "ignore", "off", "false",
        }:
            return True
        return any(_scan_bad_discard(v) for k, v in obj.items() if k != "__comments__")
    return isinstance(obj, list) and any(_scan_bad_discard(x) for x in obj)


@register_check("R-026")
def check_r026(ctx: VerifyContext) -> list[Finding]:
    facts = ctx.facts
    if cap_errs := [e for e in validate_capacity(facts) if e.startswith("capacity.")]:
        return [Finding("FAIL", f"R-026 invalid capacity fields: {cap_errs}", gate="V-M2-01")]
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
    errs: list[str] = []
    if ram["usable_ram_gb"] != pve_p["host_usable_ram_gb_const"]:
        errs.append(f"usable_ram_gb={ram['usable_ram_gb']} != priors")
    if ram["cluster_vcpu_limit"] != pve_p["host_cluster_vcpu_const"]:
        errs.append(f"cluster_vcpu_limit={ram['cluster_vcpu_limit']} != priors")
    if ram["max_vm_vcpu"] > ram["cluster_vcpu_limit"]:
        errs.append(f"max_vm_vcpu={ram['max_vm_vcpu']} > {ram['cluster_vcpu_limit']}")
    top_w = min((int(machines[n].get("weight", 0)) for n in top_names), default=0)
    low_w = max((int(machines[n].get("weight", 0)) for n in lower_names), default=0)
    if top_w <= low_w:
        errs.append(f"prod/gateway cpu weight {top_w} must exceed lower tiers {low_w}")
    for n in sorted(net_gws):
        s = machines[n]
        m_max = int(s.get("max_ram_gb", s.get("ram_gb", 0)))
        m_min = int(s.get("min_ram_gb", s.get("ram_gb", m_max)))
        if m_min != m_max or s.get("balloon") or int(s.get("swap_gib", 0)) != 0:
            errs.append(f"{n} net_gateway must lock min==max, balloon=false, swap=0")
    for n in sorted(stateful_names):
        s = machines[n]
        m_max = int(s.get("max_ram_gb", s.get("ram_gb", 0)))
        m_min = int(s.get("min_ram_gb", s.get("ram_gb", m_max)))
        if m_min != m_max or s.get("balloon"):
            errs.append(f"{n} stateful tier must lock min_ram==max_ram and balloon=false")
    for n in sorted(burst_names):
        s = machines[n]
        m_max = int(s.get("max_ram_gb", s.get("ram_gb", 0)))
        m_min = int(s.get("min_ram_gb", s.get("ram_gb", m_max)))
        if m_min >= m_max or not s.get("balloon") or int(s.get("swap_gib", 0)) < 2:
            errs.append(f"{n} elastic tier must set min<max, balloon=true, swap>=2")
    total_min = ram["ops00_min_ram_gb"] + ram["pool_min_ram_gb"]
    total_max = ram["ops00_max_ram_gb"] + ram["pool_max_ram_gb"]
    if total_min < ram["host_ram_gb"] or total_min * 3 > ram["usable_ram_gb"] * 2:
        errs.append(f"total_min_ram={total_min} outside [{ram['host_ram_gb']}, 2/3 usable]")
    if total_max * 3 > ram["usable_ram_gb"] * 4:
        errs.append(f"total_max_ram={total_max} exceeds 4/3 usable")
    if disk["total_disk_gib"] * 100 > disk["thin_pool_gib"] * disk["thin_pool_max_pct"]:
        errs.append(
            f"total_disk_gib={disk['total_disk_gib']} exceeds {disk['thin_pool_max_pct']}%"
        )
    if pve_p["vps_min_restore_drills_before_wipe"] < 2:
        errs.append("vps_min_restore_drills_before_wipe must be >= 2")

    disk_pct = (disk["total_disk_gib"] / disk["thin_pool_gib"]) * 100
    findings = [
        Finding(
            "PASS" if not errs else "FAIL",
            f"min_ram={total_min}GB<={ram['usable_ram_gb'] * 2 // 3}GB, "
            + f"max_ram={total_max}GB<={ram['usable_ram_gb'] * 4 // 3}GB, "
            + f"max_vcpu={ram['max_vm_vcpu']}<={ram['cluster_vcpu_limit']}, "
            + f"disk={disk['total_disk_gib']}/{disk['thin_pool_gib']}GiB "
            + f"({disk_pct:.1f}%<={disk['thin_pool_max_pct']}%)"
            if not errs
            else f"R-026 violations: {errs}",
            gate="V-M2-01",
        )
    ]

    tf_files = sorted((ctx.root / "stacks" / "00-foundation").rglob("*.tf"))
    if not tf_files:
        findings.append(
            Finding("PENDING", "stacks/00-foundation/*.tf not yet present", gate="V-M2-02")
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
            if _scan_bad_discard(load_hcl_file(tf)):
                bad_tf.append(f"{rel}:discard_off")
        findings.append(
            Finding(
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
            Finding("PENDING", "services/*/compose.yaml not yet present", gate="V-M2-06")
        )
    else:
        bad_c = _check_compose_db_swap(compose_files)
        findings.append(
            Finding(
                "PASS" if not bad_c else "FAIL",
                f"audited {len(compose_files)} compose files: all DB services lock memswap_limit"
                if not bad_c
                else f"compose DB swap violations: {bad_c}",
                gate="V-M2-06",
            )
        )
    return findings
