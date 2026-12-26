"""Stage 1 Canonical Repository IR builder: pure fact extraction with zero policy inequalities."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any

from lib.engine.derivation import (
    BACKUP_L2_KEYS,
    BACKUP_L3_KEYS,
    BREAKER_L2_KEYS,
    BREAKER_L3_KEYS,
    derive_l1_thresholds,
)
from lib.engine.hygiene import validate_skill_mirrors
from lib.engine.paths import CODEOWNERS_PATH, EXPECTED_OWNER_HANDLE
from lib.engine.priors import validate_priors
from lib.formal.config_extract import extract_code_and_alert_facts
from lib.formal.domains.monitoring import extract_monitoring_and_watchdog_facts
from lib.formal.domains.release_train import (
    RELEASE_TASKS,
    extract_release_train_facts,
    extract_staging_reset_sla_sec,
)
from lib.formal.ir_artifacts import (
    extract_access_facts,
    extract_ansible_pull_script_errors,
    extract_compose_db_swap_errors,
    extract_dokploy_unseal_fact,
    extract_dokploy_unseal_timers,
    extract_foundation_facts,
    extract_glue_to_compose_ratio_facts,
    extract_host_backup_timer_errors,
    extract_module_stack_facts,
    extract_non_gw_tailscale_hits,
    extract_public_internal_dns_records,
    extract_rustfs_and_driver_errors,
    extract_staging_secret_escalation_errors,
    find_authentik_hits,
    find_substring_hits,
    parse_codeowners,
)
from lib.formal.ir_inventory import (
    EDGE_KINDS,
    RepoIR,
    extract_capacity,
    extract_flows,
    record_ir_error,
    validate_production_json,
)
from lib.formal.m3_ir import extract_m3_gate_facts
from lib.formal.modules_ir import extract_module_contracts
from lib.formal.monitoring_ir import extract_circuit_breaker_facts
from lib.names import VALID_ENVS, validate_names_parity
from lib.ssot import (
    FOLLOW_MAIN_TIERS,
    KEEP_TRUE_TIERS,
    OUT_OF_POOL_HOSTS,
    PRODUCTION_PATH,
    PRODUCTION_PINNED_TIERS,
    REPO_ROOT,
    RETIRED_RUNNER_RE,
    VALID_TIERS,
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
_EXPECTED_BOOT_ORDER_TIERS = (
    ("net_gateway", "deploy_ctrl"),
    ("deploy_ctrl", "shared_data"),
    ("shared_data", "prod_app"),
    ("prod_app", "nonprod_app"),
    ("prod_app", "bot_sandbox"),
)
_CODE_TO_WORLD = {
    "PROD_BACKUP_INTERVAL_HOURS": "code_prod_backup_period_hours",
    "PROD_BACKUP_MAX_RUN_HOURS": "code_prod_backup_max_run_hours",
    "NONPROD_BACKUP_INTERVAL_HOURS": "code_nonprod_backup_period_hours",
    "NONPROD_BACKUP_MAX_RUN_HOURS": "code_nonprod_backup_max_run_hours",
    "AUTO_INTEGRITY_VERIFY_HOURS": "code_auto_integrity_verify_hours",
    "STORAGE_HALT_PCT": "code_storage_halt_pct",
    "MAX_DAILY_INGEST_GROWTH_PCT": "max_daily_ingest_growth_pct",
    "RETRY_BREAKER_LIMIT": "code_same_error_retry_max",
    "EGRESS_RECALL_DELAY_SEC": "code_egress_recall_delay_sec",
}
_ALERT_TO_WORLD = {
    "DAILY_BACKUP_STALE_ALERT_HOURS": "alert_daily_backup_stale_hours",
    "WEEKLY_BACKUP_STALE_ALERT_HOURS": "alert_weekly_backup_stale_hours",
    "WORM_RETENTION_DAYS": "worm_retention_days",
    "STORAGE_WARN_PCT": "alert_storage_warn_pct",
    "OPERATOR_REACTION_DAYS": "operator_reaction_days",
    "ERROR_PAGE_THRESHOLD": "alert_error_page_threshold",
}


def build_repo_ir(
    facts: dict[str, Any],
    priors: dict[str, Any],
    laws: list[dict[str, Any]],
    codeowners_path: Path = CODEOWNERS_PATH,
    production_path: Path = PRODUCTION_PATH,
    root: Path = REPO_ROOT,
    *,
    tofu_plan_json: dict[str, Any] | None = None,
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
        "/laws/",
        "/lib/engine/",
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
    staging_esc_errs = extract_staging_secret_escalation_errors(root)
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
    ir.assume(
        "public_hygiene_clean",
        True,
        "Stage 0 static guard enforced by python -m lib.engine.hygiene in CI (R-017)",
    )
    ir.assume(
        "actions_sha_pinned",
        True,
        "Stage 0 workflow SHA pinning enforced by python -m lib.engine.hygiene in CI (R-017)",
    )
    if not co_ok or runners:
        ir.fail_context[("R-017", "V-M1-01")] = (
            f"trust-root errors: missing={missing_co} extra={extra_co} "
            + f"dups={co_dups} bad_owners={bad_owners} runners={runners}"
        )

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
    ir.proxy(
        "prod_uses_train_tag_and_dual_approval",
        not prod_errs,
        "only the production.json format is checked, not the two approvals (#114, R-018)",
    )
    if r18_errs:
        ir.fail_context[("R-018", "V-M1-01")] = f"R-018 violations: {r18_errs}"

    net_gws = set(machines_by_tier(facts, "net_gateway"))
    lan_cfg = facts["networks"]["lan"]
    lan_net = ipaddress.ip_network(lan_cfg["cidr"])
    lan_reserved = lan_cfg.get("reserved") or {}
    b["ts_node_count"] = 2 + len(net_gws)  # pve_host + ops00 + declared net_gateway pool node(s)
    b["root_ssh_disabled"] = (
        "pve_host" in lan_reserved and bool(net_gws & set(lan_reserved)) and len(net_gws) <= 1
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
    b["iac_token_scoped_to_pool"] = not r05_errs
    if r05_errs:
        ir.fail_context[("R-005", "V-M2-01")] = f"rescue-base violations: {r05_errs}"

    found = extract_foundation_facts(root, tofu_plan_json=tofu_plan_json)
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

    public_labels = [
        k
        for k, v in (facts.get("shared") or {}).items()
        if isinstance(v, dict) and v.get("public_label")
    ]
    b["web_desktop_and_tty_available"] = bool(public_labels)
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
    b["vps_offline_days"] = (
        0
        if vps_bad
        else int(
            ((by_id.get("R-009") or {}).get("params") or {}).get("min_vps_offline_autonomy_days", 7)
        )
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
        validate_skill_mirrors(root)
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

    connect_hits = find_substring_hits(
        root,
        ("hosts", "services", "scripts", "stacks", "modules"),
        ("1password/connect",),
        case_insensitive=True,
    )
    b["connect_server_deployed"] = bool(connect_hits)
    ir.assume(
        "reusable_ts_auth_key_in_op",
        False,
        "1Password vault item contents verified out-of-band (R-013)",
    )
    ir.assume(
        "runtime_op_qps",
        0,
        "steady-state runtime 1Password CLI absence pending runtime probe (R-013)",
    )
    ir.assume(
        "daily_op_cli_calls",
        200,
        "account-wide 24h 1Password CLI call volume pending runtime telemetry (R-013)",
    )
    ir.assume(
        "secrets_tmpfs_only",
        True,
        "vault-agent tmpfs secret mount verified by runtime host probe (R-013)",
    )
    if connect_hits:
        ir.fail_context[("R-013", "V-M2-01")] = f"1password/connect reference(s): {connect_hits}"
    ir.fail_context.setdefault(("R-013", "V-M2-03"), "R-013 backoff quota breach")
    dk_status, dk_detail = extract_dokploy_unseal_fact(root)
    dk_timers = extract_dokploy_unseal_timers(root) if dk_status == "PASS" else None
    if dk_timers is not None:
        probe_sec = dk_timers.get("UNSEAL_WAN_PROBE_INTERVAL_SEC", 0)
        init_sec = dk_timers.get("UNSEAL_BACKOFF_INITIAL_SEC", 0)
        mult_val = dk_timers.get("UNSEAL_BACKOFF_MULTIPLIER", 0)
        cap_sec = dk_timers.get("UNSEAL_BACKOFF_CAP_SEC", 0)
        b["host_unseal_wan_probe_sec"] = probe_sec
        b["unseal_backoff_initial_sec"] = init_sec
        b["unseal_backoff_multiplier"] = mult_val
        b["unseal_backoff_cap_sec"] = cap_sec
        ir.fail_context[("R-013", "V-M2-03")] = (
            f"R-013 backoff quota breach (initial={init_sec}, mult={mult_val}, cap={cap_sec})"
        )
        ir.fail_context[("R-019", "V-M2-03")] = (
            f"R-019 post-WAN recovery breach (UNSEAL_WAN_PROBE_INTERVAL_SEC={probe_sec})"
        )
    if dk_status == "PENDING":
        ir.pending_gates[("R-013", "V-M2-03")] = dk_detail
        ir.pending_gates[("R-019", "V-M2-03")] = dk_detail
    elif dk_status == "FAIL":
        record_ir_error(ir, "R-013", "V-M2-03", dk_detail)
        record_ir_error(ir, "R-019", "V-M2-03", dk_detail)

    extract_capacity(ir)
    has_compose, bad_swap = extract_compose_db_swap_errors(root)
    if not has_compose:
        ir.pending_gates[("R-026", "V-M2-06")] = "services/*/compose.yaml not yet present"
    else:
        b["data_db_container_swap"] = bool(bad_swap)
        if bad_swap:
            ir.fail_context[("R-026", "V-M2-06")] = f"compose DB swap violations: {bad_swap}"

    reset_sla_sec, reset_err = extract_staging_reset_sla_sec(root)
    if reset_err:
        record_ir_error(ir, "R-002", "V-M2-07", reset_err)
        record_ir_error(ir, "R-020", "V-M2-07", reset_err)
    elif reset_sla_sec is None:
        ir.pending_gates[("R-002", "V-M2-07")] = "scripts/staging_reset.sh not yet present"
        ir.pending_gates[("R-020", "V-M3-04")] = "scripts/staging_reset.sh not yet present"
    else:
        b["staging_reset_sec"] = reset_sla_sec
    ir.assume(
        "bot_memory_external_preserved",
        True,
        "externalized bot memory Git repository verified by V-M2-08 drill (R-002)",
    )
    ir.assume(
        "bot_memory_and_r2_versioned",
        True,
        "$R2_BOT_BUCKET immutable object-key policy pending #60 probe (R-002)",
    )
    auth_hits = find_authentik_hits(root)
    b["authentik_deployed"] = bool(auth_hits)
    ir.assume(
        "app_releases_require_infra_ledger",
        False,
        "upstream application repositories release vX.Y.Z tags independently (R-015)",
    )
    ir.assume(
        "telemetry_outage_breaks_health",
        False,
        "application /health decoupling from OTLP verified by app_verify smoke (R-015)",
    )
    if auth_hits:
        ir.fail_context[("R-015", "V-M2-01")] = f"retired authentik reference(s): {auth_hits}"
    mod = extract_module_stack_facts(root)
    if mod["leaks"]:
        b["dokploy_provider_outside_stack_module"] = len(mod["leaks"])
        ir.fail_context[("R-016", "V-M2-04")] = (
            f"Dokploy declared outside modules/stack/: {mod['leaks']}"
        )
    else:
        b["dokploy_provider_outside_stack_module"] = 0
    if not mod["present"]:
        ir.pending_gates[("R-015", "V-M2-07")] = "modules/stack/*.tf pending"
        ir.pending_gates[("R-016", "V-M2-04")] = "modules/stack/*.tf pending"
        ir.pending_gates[("R-016", "V-M2-07")] = "modules/stack/*.tf pending"
    else:
        b["sdk_requires_app_code_rewrite"] = bool(mod["sdk_missing"] or mod["sdk_errs"])
        if mod["sdk_missing"] or mod["sdk_errs"]:
            ir.fail_context[("R-015", "V-M2-07")] = (
                f"SDK errs={mod['sdk_errs']} missing={mod['sdk_missing']}"
            )
        if not mod["mod_ok"]:
            detail = f"modules/stack/*.tf Dokploy err: {mod['mod_err']}"
            if mod["leaks"]:
                detail = (
                    f"Dokploy declared outside modules/stack/: {mod['leaks']}; {detail}"
                )
            record_ir_error(ir, "R-016", "V-M2-04", detail)
        b["sidecar_configs_inlined_in_compose"] = bool(mod["cfg_ok"])
        if not mod["cfg_ok"]:
            ir.fail_context[("R-016", "V-M2-07")] = "modules/stack/*.tf missing inline configs/$$"
    ir.assume(
        "component_swap_touch_points",
        2,
        "two-touch component swap audit verified by architecture review (R-016)",
    )
    ir.assume(
        "platform_swap_exceptions",
        3,
        "declared platform swap exception count (OpenBao, Traefik, OpenPanel) (R-016)",
    )
    ir.assume(
        "external_rebuild_source_count",
        3,
        "bare-metal rebuild authority count (GitHub, 1Password, Drive/R2) (R-016)",
    )
    ir.assume(
        "irreplaceable_local_only_state",
        False,
        "absence of unbacked local VM state verified by V-M2-10 rebuild drill (R-016)",
    )

    bo_errs = [
        f"{n}: missing positive int boot_order"
        for n, s in sorted(machines.items())
        if isinstance(s, dict)
        and not s.get("external")
        and (not is_strict_int(s.get("boot_order")) or s["boot_order"] <= 0)
    ]
    for earlier_t, later_t in _EXPECTED_BOOT_ORDER_TIERS:
        for u in machines_by_tier(facts, earlier_t):
            for v in machines_by_tier(facts, later_t):
                bu, bv = machines[u].get("boot_order"), machines[v].get("boot_order")
                if all(is_strict_int(x) for x in (bu, bv)) and (
                    (earlier_t == "prod_app" and bu > bv) or (earlier_t != "prod_app" and bu >= bv)
                ):
                    bo_errs.append(f"boot_order violation: {u}({bu}) vs {v}({bv})")
    ir.proxy(
        "openbao_boot_retries_until_wan",
        not bo_errs,
        "only the declared boot order is checked, not the retry itself (R-019)",
    )
    if bo_errs:
        ir.fail_context[("R-019", "V-M2-01")] = f"boot_order violations: {bo_errs}"

    keep_errs = (
        [
            f"{n}: missing boolean keep flag"
            for n, s in sorted(machines.items())
            if isinstance(s, dict) and not isinstance(s.get("keep"), bool)
        ]
        + [
            f"{n} ({t}) must declare keep: true"
            for t in sorted(KEEP_TRUE_TIERS)
            for n in machines_by_tier(facts, t)
            if machines[n].get("keep") is not True
        ]
        + [
            f"{n} ({t}) must declare keep: false"
            for t in sorted(VALID_TIERS - KEEP_TRUE_TIERS)
            for n in machines_by_tier(facts, t)
            if machines[n].get("keep") is not False
        ]
    )
    img_errs = extract_rustfs_and_driver_errors(root, priors)
    b["object_store_has_disk_full_safety"] = not any(
        "rustfs_outside_interval" in e for e in img_errs
    )
    b["docker_driver_has_cgroupv2_xfs_safety"] = not any(
        "forbidden_docker_storage_driver" in e for e in img_errs
    )
    ir.proxy(
        "backup_mount_verified_before_write",
        not keep_errs,
        "only the keep flags are checked, not the mount guard (#116, R-021)",
    )
    if keep_errs or img_errs:
        ir.fail_context[("R-021", "V-M2-01")] = f"R-021 violations: {[*keep_errs, *img_errs]}"
    ir.assume(
        "reject_wan_write_coupling",
        True,
        "architectural selection of asynchronous scheduled offsite backup (R-021)",
    )
    ir.assume(
        "prod_data_reproducible_in_diurnal_cycle",
        True,
        "workload diurnal reproducibility property of hosted apps (R-021)",
    )
    ir.assume(
        "worm_lock_enabled",
        True,
        "$R2_BACKUPS_BUCKET lock policy pending live bucket probe (#60, R-021)",
    )
    ir.assume(
        "worm_machine_token_can_delete",
        False,
        "runtime backup token delete denial pending live bucket probe (#60, R-021)",
    )
    ir.assume(
        "deploy_uses_cf_tcp_tunnel_forwarder",
        True,
        "cloudflared access tcp compensation exercised at CI deploy runtime (R-021)",
    )
    ir.assume(
        "l4_upstream_hard_quota_enforced",
        True,
        "upstream LLM/API provider spend caps configured in vendor consoles (R-023)",
    )
    cb = extract_circuit_breaker_facts(root)
    if not cb["present"]:
        ir.pending_gates[("R-023", "V-M2-09")] = (
            "runtime guard / alert runner artifacts not yet present"
        )
    else:
        b["storage_watchdog_auto_halt"] = cb["storage_halt_ok"]
        b["container_autostart_and_arp_check"] = cb["autostart_arp_ok"]
        b["alert_pages_on_breaker_open"] = cb["breaker_paging_ok"]
        if cb["errors"]:
            ir.fail_context[("R-023", "V-M2-09")] = (
                f"R-023 runtime guard violations: {cb['errors']}"
            )

    code_f, alert_f, ext_errs = extract_code_and_alert_facts(root)
    if ext_errs:
        record_ir_error(ir, "R-021", "V-M3-03", f"R-021 config extraction errors: {ext_errs}")
        record_ir_error(ir, "R-023", "V-M2-09", f"R-023 config extraction errors: {ext_errs}")
    else:
        for k, v in code_f.items():
            if k in _CODE_TO_WORLD:
                b[_CODE_TO_WORLD[k]] = v
        for k, v in alert_f.items():
            if k in _ALERT_TO_WORLD:
                b[_ALERT_TO_WORLD[k]] = v
        bkp_neg = [
            k for k in (*BACKUP_L2_KEYS, *BACKUP_L3_KEYS) if code_f.get(k, alert_f.get(k, 1)) <= 0
        ]
        brk_neg = [
            k for k in (*BREAKER_L2_KEYS, *BREAKER_L3_KEYS) if code_f.get(k, alert_f.get(k, 1)) <= 0
        ]
        bkp_timer_errs = extract_host_backup_timer_errors(root)
        if bkp_neg:
            record_ir_error(
                ir, "R-021", "V-M3-03", f"R-021 non-positive backup config value: {bkp_neg}"
            )
        elif bkp_timer_errs:
            record_ir_error(
                ir, "R-021", "V-M3-03", f"R-021 host backup timer violations: {bkp_timer_errs}"
            )
        else:
            missing_b = [k for k in BACKUP_L2_KEYS if k not in code_f] + [
                k for k in BACKUP_L3_KEYS if k not in alert_f
            ]
            if missing_b:
                ir.pending_gates[("R-021", "V-M3-03")] = (
                    f"backup schedule/alert configs pending ({missing_b})"
                )
            else:
                ir.pass_summaries[("R-021", "V-M3-03")] = (
                    "backup timers, code/alert ordering, and WORM retention hold "
                    + f"(code={code_f}, alert={alert_f})"
                )
        if brk_neg:
            record_ir_error(ir, "R-023", "V-M2-09", f"R-023 non-positive threshold: {brk_neg}")
        else:
            missing_k = [k for k in BREAKER_L2_KEYS if k not in code_f] + [
                k for k in BREAKER_L3_KEYS if k not in alert_f
            ]
            if missing_k:
                ir.pending_gates[("R-023", "V-M2-09")] = (
                    f"storage/retry code-vs-alert configs pending ({missing_k})"
                )
            else:
                ir.pass_summaries[("R-023", "V-M2-09")] = (
                    f"storage/retry alerts respect code facts (code={code_f}, alert={alert_f})"
                )

    ts_hits = extract_non_gw_tailscale_hits(root, net_gws)
    b["new_internal_vm_installs_tailscale"] = bool(ts_hits)
    b["bot_sandbox_installs_tailscale"] = bool(ts_hits)
    ir.assume(
        "new_internal_vm_modifies_public_dns",
        False,
        "internal VM onboarding zero-public-DNS property verified by V-M2-02 (R-024)",
    )
    b["internal_vm_single_control_via_gateway"] = len(net_gws) == 1 and all(
        m.get("lan_ip") is None
        for n, m in machines.items()
        if isinstance(m, dict) and not m.get("external") and n not in net_gws
    )
    if ts_hits:
        ir.fail_context[("R-024", "V-M2-02")] = f"R-024 violations: hits={ts_hits}"

    ir.assume(
        "red_or_empty_preview_mints_train",
        False,
        "ephemeral preview train-tag minting workflow pending V-M2-07 delivery (R-020)",
    )
    rt = extract_release_train_facts(root, production_path)
    if not rt["present"]:
        ir.pending_gates[("R-020", "V-M2-07")] = (
            ".github/workflows/iac.yml release-train workflow not yet present"
        )
        ir.pending_gates[("R-020", "V-M3-04")] = (
            ".github/workflows/iac.yml release-train workflow not yet present"
        )
    else:
        b["release_train_max_active_runs"] = rt["max_active_runs"]
        b["release_train_cancel_in_progress"] = rt["cancel_in_progress"]
        if rt["preview_workflow_present"]:
            b["dual_mode_triggers_all_envs"] = rt["dual_mode_triggers_all_envs"]
        else:
            ir.proxy(
                "dual_mode_triggers_all_envs",
                rt["dual_mode_triggers_all_envs"],
                "preview serial train trigger pending V-M2-07 workflow delivery (R-020)",
            )
        ir.proxy(
            "preview_ephemeral_destroyed_after_run",
            rt["preview_ephemeral_destroyed_after_run"],
            "ephemeral preview teardown and >2h orphan sweep pending V-M2-07 workflow "
            "extractor (R-020)",
        )
        b["red_candidate_rollback_ge_prod"] = rt["red_candidate_rollback_ge_prod"]
        b["train_manifest_digest_identical_across_envs"] = rt[
            "train_manifest_digest_identical_across_envs"
        ]
        b["staging_holds_full_prod_dump"] = rt["staging_holds_full_prod_dump"]
        b["prod_hook_mutating_task_count"] = rt["prod_hook_mutating_task_count"]
        if rt["max_reset_task_timeout"] > b.get("staging_reset_sec", 0):
            b["staging_reset_sec"] = rt["max_reset_task_timeout"]
        if rt["errors"]:
            ir.fail_context[("R-020", "V-M2-07")] = f"R-020 violations: {rt['errors']}"
        elif reset_sla_sec is None and not reset_err:
            ir.pending_gates[("R-020", "V-M2-07")] = "scripts/staging_reset.sh not yet present"
            ir.pending_gates[("R-020", "V-M3-04")] = "scripts/staging_reset.sh not yet present"

    mon = extract_monitoring_and_watchdog_facts(root, facts, production_path=production_path)
    if not mon["present"]:
        ir.pending_gates[("R-022", "V-M2-09")] = (
            "Monitoring and Cloudflare watchdog artifacts not yet present"
        )
    else:
        b["unmonitored_dag_root_count"] = mon["unmonitored_dag_root_count"]
        b["unmonitored_dag_terminal_count"] = mon["unmonitored_dag_terminal_count"]
        b["unmonitored_module_count"] = mon["unmonitored_module_count"]
        b["vps_offline_triggers_home_prod_alert"] = mon["vps_offline_triggers_home_prod_alert"]
        b["in_domain_monitor_unguarded_count"] = mon["in_domain_monitor_unguarded_count"]
        b["oob_deadman_chain_live_verified"] = mon["static_chain_wired"]
        b["p0_worst_case_detect_sec"] = mon["p0_worst_case_detect_sec"]
        b["missing_or_stale_signal_evaluates_green"] = mon[
            "missing_or_stale_signal_evaluates_green"
        ]
        b["single_status_surface_present"] = mon["single_status_surface_present"]
        b["sla_ledger_backdates_coalesce_window"] = mon["sla_ledger_backdates_coalesce_window"]
        b["alert_channels_isolated_by_env_and_kind"] = mon[
            "alert_channels_isolated_by_env_and_kind"
        ]
        b["monitor_probe_debounce_count"] = mon["monitor_probe_debounce_count"]
        b["im_channel_alerts_only_on_real_fault"] = mon["im_channel_alerts_only_on_real_fault"]
        b["monitor_suppresses_dag_child_cascades"] = mon[
            "monitor_suppresses_dag_child_cascades"
        ]
        b["alert_fallback_channel_independent"] = mon["alert_fallback_channel_independent"]
        b["monitor_holds_prod_write_creds"] = mon["monitor_holds_prod_write_creds"]
        b["monitor_uses_d1_backend"] = mon["monitor_uses_d1_backend"]
        b["monitor_daily_writes"] = mon["monitor_daily_writes"]
        b["monitor_daily_invocations"] = mon["monitor_daily_invocations"]
        b["monitor_public_surface_leaks_raw_detail"] = mon[
            "monitor_public_surface_leaks_raw_detail"
        ]
        if mon["errors"]:
            ir.fail_context[("R-022", "V-M2-09")] = f"R-022 violations: {mon['errors']}"

    app_owners_ok = all(
        RELEASE_TASKS[k].owner == "MOD-06" for k in ("app_verify", "app_benchmark")
    )
    gr = extract_glue_to_compose_ratio_facts(root, app_task_owners_ok=app_owners_ok)
    if not gr["present"]:
        ir.pending_gates[("R-025", "V-M3-07")] = (
            "services/*/compose.yaml manifests not yet populated for glue-ratio check"
        )
    elif gr["raw_compose_lines"] <= 0:
        record_ir_error(ir, "R-025", "V-M3-07", "declarative services/ line count is 0")
    else:
        b["control_plane_glue_lines"] = gr["glue_lines"]
        b["declarative_compose_lines"] = gr["compose_lines"]
        b["infra_duplicates_app_test_glue"] = gr["duplicates_app_glue"]
        max_ratio = int(
            ((by_id.get("R-025") or {}).get("params") or {}).get(
                "max_glue_to_compose_ratio", 3
            )
        )
        ratio_str = f"{gr['glue_lines']}/{gr['compose_lines']}"
        ir.pass_summaries[("R-025", "V-M3-07")] = (
            f"control-plane glue ratio {ratio_str} "
            + f"({gr['glue_lines'] / gr['compose_lines']:.2f}:1 <= {max_ratio}:1)"
        )
        ir.fail_context[("R-025", "V-M3-07")] = (
            f"R-025 violations: glue/compose={ratio_str} (max {max_ratio}:1), "
            + f"dup_app_glue={gr['dup_files']}"
        )
    extract_module_contracts(ir, root=root, laws=laws)
    extract_m3_gate_facts(ir, root=root, production_path=production_path)
    return ir
