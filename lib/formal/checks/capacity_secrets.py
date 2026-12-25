"""Pure non-Z3 repository conformance checks for L1-L4 SLA, SSOT, secrets, and capacity."""

from __future__ import annotations

import ipaddress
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
from lib.hygiene import validate_skill_mirrors
from lib.names import VALID_ENVS, validate_names_parity
from lib.ssot import (
    FOLLOW_MAIN_TIERS,
    OUT_OF_POOL_HOSTS,
    PRODUCTION_PINNED_TIERS,
    REPO_ROOT,
    REQUIRED_KEEP_TIERS,
    RETIRED_RUNNER_RE,
    VALID_TIERS,
    compute_disk_summary,
    compute_ram_summary,
    get_internal_domain,
    machines_by_tier,
)

_DB_IMAGE_TOKENS = (
    "postgres", "pgvector", "timescale", "clickhouse", "redis", "valkey", "mysql", "mariadb",
)
_REQUIRED_POS_CAP_KEYS = (
    "host_ram_gb", "ops00_ram_gb", "ops00_disk_gib", "total_ram_gb",
    "cluster_vcpu_limit", "thin_pool_gib", "host_backup_disk_gib",
)


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def validate_capacity(facts: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    cap = facts.get("capacity") or {}
    for key in _REQUIRED_POS_CAP_KEYS:
        val = cap.get(key)
        if not _is_int(val) or val <= 0:
            errors.append(f"capacity.{key} must be an explicit positive integer (got {val!r})")
    ops_min = cap.get("ops00_min_ram_gb")
    if ops_min is not None and (not _is_int(ops_min) or ops_min < 0):
        errors.append(f"capacity.ops00_min_ram_gb must be a non-negative integer (got {ops_min!r})")
    if errors:
        return errors

    machines = facts["machines"]
    ram = compute_ram_summary(facts)
    if ram["total_min_ram_gb"] * 3 > ram["usable_ram_gb"] * 2:
        errors.append(
            f"Guaranteed min RAM allocation {ram['total_min_ram_gb']} GB "
            + f"exceeds 2/3 host floor {ram['usable_ram_gb'] * 2 / 3:.2f} GB (R-026)"
        )
    if ram["total_max_ram_gb"] * 3 > ram["usable_ram_gb"] * 4:
        errors.append(
            f"Overcommit max RAM allocation {ram['total_max_ram_gb']} GB "
            + f"exceeds 4/3 host ceiling {ram['usable_ram_gb'] * 4 / 3:.2f} GB (R-026)"
        )
    if ram["max_vm_vcpu"] > ram["cluster_vcpu_limit"]:
        errors.append(
            f"VM vCPU allocation {ram['max_vm_vcpu']} "
            + f"exceeds single-cluster width {ram['cluster_vcpu_limit']} (R-026)"
        )
    disk = compute_disk_summary(facts)
    if disk["total_disk_gib"] > disk["max_disk_gib"]:
        errors.append(
            f"Disk allocation {disk['total_disk_gib']} GiB exceeds "
            + f"{disk['thin_pool_max_pct']}% thin-pool limit ({disk['max_disk_gib']:.2f} GiB)"
        )
    for req_tier in sorted(REQUIRED_KEEP_TIERS):
        tier_hosts = sorted(machines_by_tier(facts, req_tier))
        if not tier_hosts:
            errors.append(f"tier {req_tier!r} must declare at least one machine")
        for name in tier_hosts:
            if not machines[name].get("keep"):
                errors.append(f"machine {name!r} must exist and set keep: true")
    for name in sorted(machines_by_tier(facts, "bot_sandbox")):
        if machines[name].get("keep") is not False:
            errors.append(f"machine {name!r} must set keep: false (v2.1 disposable bot_os)")
    for name in sorted(machines):
        if name in OUT_OF_POOL_HOSTS:
            errors.append(
                f"out-of-pool rescue/operator host {name!r} must not be in managed machines (R-005)"
            )
        if RETIRED_RUNNER_RE.match(name):
            errors.append(f"machine {name!r} matches retired CI runner pattern (R-007)")

    allowed_follow = set(machines_by_tier(facts, FOLLOW_MAIN_TIERS))
    prod_pinned = set(machines_by_tier(facts, PRODUCTION_PINNED_TIERS))
    net_gws = set(machines_by_tier(facts, "net_gateway"))
    lan_reserved = (facts.get("networks", {}).get("lan", {}) or {}).get("reserved") or {}
    non_gw_lan_ips = {str(v) for k, v in lan_reserved.items() if k not in net_gws}
    vm_net = ipaddress.ip_network(facts["networks"]["vm_internal"]["cidr"])
    wg_net = ipaddress.ip_network(facts["networks"]["wireguard"]["cidr"])
    res_egress_raw = facts["networks"].get("reserved_egress_vm")
    res_egress = ipaddress.ip_address(str(res_egress_raw)) if res_egress_raw else None
    res_wg = {
        ipaddress.ip_address(str(v))
        for v in (facts["networks"]["wireguard"].get("reserved") or {}).values()
    }
    seen_vm: dict[Any, str] = {}
    seen_wg: dict[Any, str] = {}
    for name, m in machines.items():
        if m.get("tier") not in VALID_TIERS:
            errors.append(f"machine {name!r} must declare a valid tier (got {m.get('tier')!r})")
        if m.get("follow") == "main" and name not in allowed_follow:
            errors.append(
                f"machine {name!r} cannot set follow: main (must stay pinned by production.json)"
            )
        if name in prod_pinned and m.get("follow") is not None:
            errors.append(f"production machine {name!r} must not set 'follow'")
        if m.get("lan_ip") is not None and name not in net_gws:
            errors.append(
                f"non-gateway machine {name!r} must not claim a home LAN address (R-005/R-011)"
            )
        if name in net_gws:
            gw_lan = str(m.get("lan_ip") or "")
            exp_lan = str(lan_reserved.get(name) or "")
            if not gw_lan or gw_lan != exp_lan:
                errors.append(f"gateway {name!r} lan_ip {gw_lan!r} != reserved {exp_lan!r}")
        if "wg_ip" in m:
            wg_ip = ipaddress.ip_address(str(m["wg_ip"]))
            if wg_ip not in wg_net:
                errors.append(f"machine {name!r} wg_ip {wg_ip} outside {wg_net}")
            if wg_ip in res_wg:
                errors.append(f"machine {name!r} wg_ip {wg_ip} collides with reserved WireGuard IP")
            if wg_ip in seen_wg:
                errors.append(f"duplicate wg_ip {wg_ip}: {seen_wg[wg_ip]} and {name}")
            seen_wg[wg_ip] = name
        if m.get("external"):
            continue
        vm_ip = ipaddress.ip_address(str(m["ip"]))
        if vm_ip in seen_vm:
            errors.append(f"duplicate ip {vm_ip}: {seen_vm[vm_ip]} and {name}")
        if vm_ip not in vm_net:
            errors.append(f"machine {name!r} ip {vm_ip} outside {vm_net}")
        if res_egress and vm_ip == res_egress:
            errors.append(f"machine {name!r} ip {vm_ip} collides with reserved_egress_vm")
        if m.get("lan_ip") is not None and str(m["lan_ip"]) in non_gw_lan_ips:
            errors.append(f"managed VM {name!r} claims reserved host IP {m['lan_ip']}")
        seen_vm[vm_ip] = name
        exp_ipf = name not in net_gws
        if m.get("ipfilter") is not exp_ipf:
            errors.append(f"machine {name!r} must set ipfilter: {str(exp_ipf).lower()}")
    return errors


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
        if (not bool(item["has_cost_or_maint"])) or int(item["saved_c_hr"]) >= floor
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
    mirror_errs = (
        validate_skill_mirrors(ctx.root)
        if (ctx.root == REPO_ROOT or (ctx.root / ".agents" / "skills").is_dir())
        else []
    )
    ok = (
        internal_dom == expected_dom
        and declared_envs == expected_envs
        and not names_errs
        and not mirror_errs
    )
    return [
        Finding(
            "PASS" if ok else "FAIL",
            f"internal_domain={internal_dom}, envs={sorted(declared_envs)}, "
            + "names.json and skill mirrors parity hold"
            if ok
            else f"SSOT drift: dom={internal_dom} envs={sorted(declared_envs)} "
            + f"names={names_errs} skills={mirror_errs}",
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
    errs: list[str] = list(validate_capacity(facts))
    if ram["usable_ram_gb"] != pve_p["host_usable_ram_gb_const"]:
        errs.append(f"usable_ram_gb={ram['usable_ram_gb']} != priors")
    if ram["cluster_vcpu_limit"] != pve_p["host_cluster_vcpu_const"]:
        errs.append(f"cluster_vcpu_limit={ram['cluster_vcpu_limit']} != priors")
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
    total_min, total_max = ram["total_min_ram_gb"], ram["total_max_ram_gb"]
    if total_min < ram["host_ram_gb"]:
        errs.append(f"total_min_ram={total_min} < host_ram_gb={ram['host_ram_gb']}")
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
