"""Stage 1 Canonical Repository IR builder: pure fact extraction with zero policy inequalities."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any

from formal.engine.derivation import derive_l1_thresholds
from formal.engine.hygiene import validate_harness_links
from formal.engine.modules import load_modules
from formal.engine.paths import CODEOWNERS_PATH, EXPECTED_OWNER_HANDLE, PRODUCTION_PATH, REPO_ROOT
from formal.engine.priors import validate_priors
from formal.model.ci_gate_ir import extract_ci_gate_facts
from formal.model.extractors.ansible_hosts import extract_ansible_pull_script_errors
from formal.model.extractors.base_dns import extract_public_internal_dns_records
from formal.model.extractors.common import (
    check_cached_public_hygiene,
    find_substring_hits,
    parse_codeowners,
)
from formal.model.extractors.infra_hcl import extract_access_facts, extract_foundation_facts
from formal.model.extractors.ir_phases import (
    bind_operations_and_lifecycle_ir,
    bind_runtime_and_monitoring_ir,
)
from formal.model.extractors.openbao_policy import extract_staging_secret_escalation_errors
from formal.model.extractors.rescue_boundary import extract_rescue_boundary
from formal.model.ir_inventory import (
    EDGE_KINDS,
    OUT_OF_POOL_HOSTS,
    PRODUCTION_PINNED_TIERS,
    RETIRED_RUNNER_RE,
    RepoIR,
    extract_flows,
    record_ir_error,
    validate_production_json,
)
from lib.names import VALID_ENVS, validate_names_parity
from lib.ssot import (
    FOLLOW_MAIN_TIERS,
    get_internal_domain,
    is_strict_int,
    machines_by_tier,
)

__all__ = ["EDGE_KINDS", "RepoIR", "build_repo_ir"]

_BOT_FORBIDDEN_REFS = (
    "wangzitian0/dev_env",
    "op://infra3-worker/",
    "op://infra3-prod/",
    "op://infra3-staging/",
    ":9222",
)
_FOURTH_ACCOUNT_TOKENS = ("entry_email", "fourth_account", "op://infra3-entry")


def build_repo_ir(
    facts: dict[str, Any],
    priors: dict[str, Any],
    laws: list[dict[str, Any]],
    codeowners_path: Path = CODEOWNERS_PATH,
    production_path: Path = PRODUCTION_PATH,
    root: Path = REPO_ROOT,
) -> RepoIR:
    """Build the single typed RepoIR snapshot consumed by the Z3 instance verifier."""
    ir = RepoIR(facts=facts, priors=priors)
    b = ir.scalar_bindings
    by_id = {law["id"]: law for law in laws}
    machines = facts.get("machines") or {}

    co_owners, co_dups = parse_codeowners(codeowners_path)
    co_paths = set(co_owners)
    req_r01 = {
        "/production.json",
        "/.github/CODEOWNERS",
        "/formal/__init__.py",
        "/formal/engine/",
        "/formal/intent/",
        "/formal/pinned/",
    }
    req_r17 = set((by_id.get("R-017") or {}).get("required_codeowners") or ())
    gh_gov = priors["vendor_and_platform_priors"]["github_public_repo_governance"]
    missing_co = sorted(req_r17 - co_paths)
    extra_co = sorted(co_paths - req_r17)
    bad_owners = sorted(p for p, o in co_owners.items() if o != (EXPECTED_OWNER_HANDLE,))
    runners = sorted(n for n in machines if RETIRED_RUNNER_RE.match(n))
    ir.assume(
        "owner_cred_on_any_machine",
        False,
        "L0 owner credential absence on servers verified out-of-band (R-001)",
    )
    b["ai_holds_infra_custody"] = not (req_r01 - co_paths)
    ir.assume("owner_identity_count", 1, "L0 owner principal account inventory (R-001)")
    ir.assume("judicial_identity_count", 1, "L0 .ai principal account inventory (R-001)")
    ir.assume("bot_identity_count", 1, "L0 .bot principal account inventory (R-001)")
    ir.assume(
        "owner_pr_includes_causal_closure",
        True,
        "PR review causal closure checked at review time (R-001)",
    )
    ir.assume(
        "ruleset_requires_codeowner",
        True,
        "GitHub branch ruleset configuration managed via GitHub API (R-001)",
    )
    ir.assume(
        "owner_in_bypass_actors",
        True,
        "GitHub ruleset admin bypass actor setting managed via GitHub API (R-001)",
    )
    bot_leaks = find_substring_hits(
        root, ("hosts/ubuntu102", "hosts/common", "scripts"), _BOT_FORBIDDEN_REFS
    )
    b["bot_access_ops_shared_chrome"] = bool(bot_leaks)
    b["bot_access_ai_or_prod_vault"] = bool(bot_leaks)
    ir.assume(
        "bot_access_prod_or_backup_r2",
        False,
        "Cloudflare R2 token bucket scoping managed in Cloudflare API (R-011)",
    )
    staging_esc_errs = extract_staging_secret_escalation_errors(root, facts=facts)
    b["staging_access_prod_vault_or_dokploy"] = bool(staging_esc_errs)
    ir.assume(
        "staging_access_prod_or_backup_r2",
        False,
        "Cloudflare R2 staging token bucket scoping managed in Cloudflare API (R-011)",
    )
    if staging_esc_errs:
        record_ir_error(
            ir, "R-011", "V-M2-01", f"staging secret/control escalation: {staging_esc_errs}"
        )
    if bot_leaks:
        ir.fail_context[("R-001", "V-M2-01")] = f"forbidden bot-sandbox refs: {bot_leaks}"
    entry_hits = find_substring_hits(
        root,
        ("stacks", "hosts", "services", "scripts"),
        _FOURTH_ACCOUNT_TOKENS,
        suffixes=frozenset({".yml", ".yaml", ".tf", ".py", ".sh"}),
        extra_files=("facts.yaml",),
        case_insensitive=True,
    )
    b["entry_only_identity_count"] = len(entry_hits)
    if entry_hits:
        ir.fail_context[("R-001", "V-M1-01")] = f"fourth entry-account reference(s): {entry_hits}"

    co_ok = (
        len(req_r17) == gh_gov["required_trust_root_codeowners_count"]
        and not missing_co
        and not extra_co
        and not co_dups
        and not bad_owners
    )
    b["codeowners_locks_trust_root"] = co_ok
    b["retired_runner_present"] = bool(runners)
    ir.assume(
        "collaborators_only_pr",
        True,
        "GitHub collaborator-only interaction limit managed via GitHub API (R-017)",
    )
    ir.assume(
        "external_wf_approval_required",
        True,
        "GitHub Actions outside-contributor approval setting managed via GitHub API (R-017)",
    )
    ir.assume(
        "gh_prod_env_requires_owner_on_main",
        True,
        "GitHub production environment reviewer/branch lock managed via GitHub API (R-017)",
    )
    ir.assume(
        "repo_secrets_hold_prod_creds",
        False,
        "GitHub repository-level Secrets inventory managed via GitHub API (R-017)",
    )
    hygiene_errs = check_cached_public_hygiene(root, facts)
    b["public_hygiene_clean"] = not hygiene_errs
    extract_ci_gate_facts(ir, root, facts, load_modules())
    if not co_ok or runners or hygiene_errs:
        existing_17 = ir.fail_context.get(("R-017", "V-M1-01"))
        msg = (
            f"trust-root errors: missing={missing_co} extra={extra_co} "
            + f"dups={co_dups} bad_owners={bad_owners} runners={runners} "
            + f"hygiene={hygiene_errs}"
        )
        ir.fail_context[("R-017", "V-M1-01")] = f"{existing_17}; {msg}" if existing_17 else msg

    git_root = root if (root / ".git").exists() else None
    prod_errs = validate_production_json(production_path, repo_root=git_root)
    script_errs = extract_ansible_pull_script_errors(root)
    allowed_follow = set(machines_by_tier(facts, FOLLOW_MAIN_TIERS))
    prod_pinned = set(machines_by_tier(facts, PRODUCTION_PINNED_TIERS))
    pin_errs = [
        f"machine {n!r} cannot set follow: main"
        for n, m in machines.items()
        if isinstance(m, dict) and m.get("follow") == "main" and n not in allowed_follow
    ] + [
        f"production machine {n!r} must not set 'follow'"
        for n, m in machines.items()
        if isinstance(m, dict) and n in prod_pinned and m.get("follow") is not None
    ]
    r18_errs = [*prod_errs, *script_errs, *pin_errs]
    b["single_iac_pointer"] = not r18_errs
    b["unapproved_main_facts_read"] = bool(script_errs or pin_errs)
    if r18_errs:
        ir.fail_context[("R-018", "V-M1-01")] = f"R-018 violations: {r18_errs}"

    net_gws = set(machines_by_tier(facts, "net_gateway"))
    lan_cfg = facts["networks"]["lan"]
    lan_net = ipaddress.ip_network(lan_cfg["cidr"])
    lan_reserved = lan_cfg.get("reserved") or {}
    ir.assume(
        "ts_node_count",
        2 + len(net_gws),
        "persistent Tailscale node count requires Tailscale API reading (#162, R-004, R-024)",
    )
    ir.assume(
        "root_ssh_disabled",
        "pve_host" in lan_reserved and bool(net_gws & set(lan_reserved)) and len(net_gws) <= 1,
        "sshd PermitRootLogin no on host and gateway00 requires host probe (#162, R-004)",
    )
    ir.assume(
        "cf_local_audtag_enforced",
        True,
        "L1 host cloudflared config.yml audTag check managed outside IaC (R-004)",
    )
    ir.assume(
        "host_outbound_cf",
        True,
        "L1 host cloudflared rescue daemon managed outside IaC (R-004)",
    )
    ir.assume(
        "host_outbound_ts",
        True,
        "L1 host tailscaled rescue daemon managed outside IaC (R-004)",
    )
    ir.assume(
        "host_rollback_timer_minutes",
        10,
        "L1 manual host edit systemd-run rollback procedure outside IaC (R-005)",
    )
    ir.assume(
        "host_manual_edit_logged_to_drive",
        True,
        "L1 manual host operations logged in private Drive ops doc (R-005)",
    )
    ir.assume(
        "workstation_fw_restricted_to_host",
        True,
        "L1 out-of-pool <ops00-vmid>.fw managed outside IaC (R-005)",
    )
    cap = facts.get("capacity") or {}
    non_gw_names = {k for k in lan_reserved if k not in net_gws} | OUT_OF_POOL_HOSTS
    non_gw_ips = {str(v) for k, v in lan_reserved.items() if k not in net_gws}
    r05_errs = [
        f"out-of-pool host 'ops00' missing explicit positive capacity.{k}"
        for k in ("ops00_ram_gb", "ops00_disk_gib")
        if not is_strict_int(cap.get(k)) or cap[k] <= 0
    ]
    for name, spec in machines.items():
        if name in non_gw_names:
            r05_errs.append(f"out-of-pool host {name!r} listed as managed VM")
        if spec.get("lan_ip") is not None and name not in net_gws:
            r05_errs.append(f"non-gateway VM {name!r} claims home LAN address")
        if not spec.get("external") and ipaddress.ip_address(str(spec["ip"])) in lan_net:
            r05_errs.append(f"managed VM {name!r} uses home LAN address")
        if spec.get("lan_ip") is not None and str(spec["lan_ip"]) in non_gw_ips:
            r05_errs.append(f"managed VM {name!r} claims reserved host IP")
    ir.assume(
        "iac_token_scoped_to_pool",
        not r05_errs,
        "Proxmox API token pool-only ACL scope requires API reading (#162, R-005)",
    )
    if r05_errs:
        ir.fail_context[("R-005", "V-M2-01")] = f"rescue-base violations: {r05_errs}"

    found = extract_foundation_facts(root)
    if not found["present"]:
        for key in (
            ("R-005", "V-M2-02"),
            ("R-019", "V-M2-10"),
            ("R-021", "V-M2-02"),
            ("R-026", "V-M2-02"),
        ):
            ir.pending_gates[key] = "stacks/00-foundation/*.tf not yet present"
    else:
        b["rescue_managed_by_iac"] = bool(found["bad_refs"])
        if found["bad_refs"]:
            ir.fail_context[("R-005", "V-M2-02")] = (
                f"foundation host-priv refs: {found['bad_refs']}"
            )
        b["all_disks_discard_enabled"] = not found["bad_discard"]
        if found["bad_discard"]:
            ir.fail_context[("R-026", "V-M2-02")] = (
                f"disk discard violations: {found['bad_discard']}"
            )
        b["all_vms_onboot_and_ordered"] = not found["bad_onboot"]
        if found["bad_onboot"]:
            ir.fail_context[("R-019", "V-M2-10")] = f"on_boot violations: {found['bad_onboot']}"
        b["keep_vms_dual_delete_protected"] = not found["bad_locks"]
        if found["bad_locks"]:
            ir.fail_context[("R-021", "V-M2-02")] = f"delete-lock violations: {found['bad_locks']}"

    ir.assume(
        "web_desktop_and_tty_available",
        True,
        "L1 web desktop and TTY availability requires live endpoint probe (#162, R-008)",
    )
    ir.assume(
        "access_browser_app_count",
        5,
        "L1 rescue Cloudflare Access browser apps managed outside IaC (R-005, R-008)",
    )
    base_access_count, bad_access = extract_access_facts(root)
    b["access_bypass_outside_vnc_ws"] = bool(bad_access)
    if bad_access:
        ir.fail_context[("R-008", "V-M2-05")] = f"unsafe Access policy in {bad_access}"
    elif base_access_count == 0:
        ir.pending_gates[("R-008", "V-M2-05")] = (
            "stacks/10-base/*.tf Access resources not yet present"
        )

    vps_hosts = set(machines_by_tier(facts, "external_vps"))
    wg_net = ipaddress.ip_network(facts["networks"]["wireguard"]["cidr"])
    vps_bad: list[str] = []
    for sec in ("envs", "shared"):
        for k, spec in (facts.get(sec) or {}).items():
            h = spec.get("at")
            if h not in machines or machines[h].get("external"):
                vps_bad.append(f"{sec} '{k}' maps to external/missing host {h!r}")
    for app_name, spec in (facts.get("apps") or {}).items():
        if app_name == "canary_vps" or not isinstance(spec, dict):
            continue
        for env_name, h in (spec.get("at") or {}).items():
            if h not in machines or machines[h].get("external"):
                vps_bad.append(f"app {app_name}[{env_name}] maps to external host {h!r}")
    for vps in sorted(vps_hosts):
        ms = machines[vps]
        try:
            ok_wg = (
                bool(ms.get("external")) and ipaddress.ip_address(str(ms.get("wg_ip"))) in wg_net
            )
        except ValueError:
            ok_wg = False
        if not ok_wg:
            vps_bad.append(f"external_vps {vps!r} invalid external/wg_ip")
    min_vps_days = int(
        ((by_id.get("R-009") or {}).get("params") or {}).get("min_vps_offline_autonomy_days", 7)
    )
    ir.assume(
        "vps_offline_days",
        0 if vps_bad else min_vps_days,
        "VPS offline autonomy days requires disconnect drill evidence (#162, R-009)",
    )
    extract_flows(ir, r028_confirmed=(by_id.get("R-028") or {}).get("status") == "Confirmed")
    b["home_runtime_depends_on_vps"] = bool(b.get("home_runtime_depends_on_vps") or vps_bad)
    if vps_bad:
        prev = ir.fail_context.get(("R-009", "V-M2-01"), "")
        ir.fail_context[("R-009", "V-M2-01")] = (
            f"{prev}; {vps_bad}" if prev else f"VPS decoupling violations: {vps_bad}"
        )

    sla_errs = validate_priors(priors)
    if sla_errs:
        record_ir_error(ir, "R-003", "V-M2-09", f"invalid priors.yaml: {sla_errs}")
    else:
        sla = priors["sla"]
        floor = int(sla["mitigation_min_saved_c_hr"])
        b["annual_downtime_budget_c_hr"] = int(sla["annual_downtime_budget_c_hr"])
        b["baseline_expected_downtime_c_hr"] = int(
            derive_l1_thresholds(priors).baseline_expected_downtime_c_hr
        )
        unpruned = [
            str(m["id"])
            for m in priors["rejected_mitigations"]
            if (not bool(m["has_cost_or_maint"])) or int(m["saved_c_hr"]) >= floor
        ]
        b["unpruned_rejected_mitigation_count"] = len(unpruned)
        if unpruned:
            ir.fail_context[("R-003", "V-M2-09")] = f"unpruned_mitigations={unpruned}"
    internal_dom = get_internal_domain(facts)
    names_path = root / "names.json"
    names_errs = (
        validate_names_parity(facts, names_path)
        if (root == REPO_ROOT or names_path.is_file())
        else []
    )
    mirror_errs = (
        validate_harness_links(root)
        if (root == REPO_ROOT or (root / ".agents" / "skills").is_dir())
        else []
    )
    public_internal_dns_hits = extract_public_internal_dns_records(root, internal_dom)
    b["single_editable_facts_source"] = internal_dom == f"in.{facts['domain']}" and set(
        (facts.get("envs") or {}).keys()
    ) == set(VALID_ENVS)
    b["derived_files_parity_checked"] = not mirror_errs
    b["names_bijective"] = not names_errs
    b["internal_dns_public_records"] = len(public_internal_dns_hits)
    if names_errs or mirror_errs or public_internal_dns_hits:
        ir.fail_context[("R-012", "V-M1-01")] = (
            f"SSOT drift: names={names_errs} skills={mirror_errs} "
            + f"public_internal_dns={public_internal_dns_hits}"
        )

    reset_sla_state = bind_operations_and_lifecycle_ir(
        ir, facts=facts, root=root, machines=machines
    )
    bind_runtime_and_monitoring_ir(
        ir,
        facts=facts,
        priors=priors,
        laws=laws,
        by_id=by_id,
        production_path=production_path,
        root=root,
        machines=machines,
        net_gws=net_gws,
        reset_sla_state=reset_sla_state,
    )
    extract_rescue_boundary(ir, facts, root)
    return ir
