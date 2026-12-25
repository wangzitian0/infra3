"""Pure non-Z3 repository conformance checks for L3-L5 reversion, boot, WORM, and breakers."""

from __future__ import annotations

import re
from pathlib import Path

from lib.formal.parsers import (
    extract_code_and_alert_facts,
    extract_hcl_providers,
    extract_hcl_vm_resources,
    extract_rustfs_image_tags,
    hcl_unquote,
    load_hcl_file,
    shell_installs_tailscale,
    walk_hcl_tokens,
    yaml_installs_tailscale,
)
from lib.formal.priors import (
    compute_backoff_11th_call_sec,
    derive_retry_breaker_k,
    derived_min_backup_disk_gib,
    derived_operation_bound_sec,
    version_in_capability_interval,
)
from lib.formal.registry import register_check
from lib.formal.verify import Finding, VerifyContext, iter_repo_text_files
from lib.ssot import (
    KEEP_TRUE_TIERS,
    VALID_TIERS,
    compute_disk_summary,
    is_strict_int,
    machines_by_tier,
)

_EXPECTED_BOOT_ORDER_TIERS = (
    ("net_gateway", "deploy_ctrl"),
    ("deploy_ctrl", "shared_data"),
    ("shared_data", "prod_app"),
    ("prod_app", "nonprod_app"),
    ("prod_app", "bot_sandbox"),
)


@register_check("R-002")
def check_r002(ctx: VerifyContext) -> list[Finding]:
    ops = ctx.priors["measured_baselines"]["operations"]
    rb_op = ops["lvm_thin_snapshot_rollback"]
    sr_op = ops["staging_clean_seed_reset"]
    rc_op = ops["human_async_interception"]
    rb = derived_operation_bound_sec(rb_op)
    sr = derived_operation_bound_sec(sr_op)
    rc = derived_operation_bound_sec(rc_op)
    ok = (
        rb <= rb_op["sync_wait_ceiling_sec"]
        and sr <= sr_op["sync_wait_ceiling_sec"]
        and rc <= rc_op["sync_wait_ceiling_sec"]
    )
    findings = [
        Finding(
            "PASS" if ok else "FAIL",
            f"derived bounds: rollback={rb}s<={rb_op['sync_wait_ceiling_sec']}s, "
            + f"staging_reset={sr}s<={sr_op['sync_wait_ceiling_sec']}s, "
            + f"recall={rc}s<={rc_op['sync_wait_ceiling_sec']}s"
            if ok
            else f"R-002 derived bound exceeds ceiling: rb={rb} sr={sr} rc={rc}",
            gate="V-M2-08",
        )
    ]
    reset_script = ctx.root / "scripts" / "staging_reset.sh"
    if not reset_script.is_file():
        findings.append(
            Finding(
                "PENDING",
                "scripts/staging_reset.sh not yet present for derived reset SLA verification",
                gate="V-M2-07",
            )
        )
    else:
        findings.append(Finding("PASS", "scripts/staging_reset.sh present", gate="V-M2-07"))
    return findings


_AUTHENTIK_RE = re.compile(r"authentik", re.IGNORECASE)
_SCAN_SUFFIXES = frozenset({".yml", ".yaml", ".tf", ".py", ".sh"})
_SDK_REQUIRED_ENV_TOKENS = (
    "DATABASE_URL", "REDIS_URL", "S3_ENDPOINT", "S3_PUBLIC_ENDPOINT",
    "OTEL_EXPORTER_OTLP_ENDPOINT", "OPENPANEL_API_URL", "LLM_API_KEY", "PORT",
    "ENVIRONMENT", "SERVICE_VERSION", "GIT_COMMIT_SHA", "IMAGE_DIGEST",
    "CONFIGURATION_SHA256", "RELEASE_ID", "INFRA_SERVICE_ID",
)


def _has_dokploy_ast(tf_path: Path) -> tuple[bool, str | None]:
    providers, req_keys, perr = extract_hcl_providers(tf_path)
    if perr:
        return False, perr
    if any(p.lower() == "dokploy" for p in (*providers, *req_keys)):
        return True, None
    data = load_hcl_file(tf_path)
    for sec in ("resource", "data"):
        for blk in data.get(sec) or ():
            if isinstance(blk, dict) and any(
                str(hcl_unquote(k)).lower().startswith("dokploy_") for k in blk
            ):
                return True, None
    return False, None


@register_check("R-015")
def check_r015(ctx: VerifyContext) -> list[Finding]:
    targets = [
        p
        for d in ("services", "modules", "stacks", "hosts", "scripts")
        if (ctx.root / d).is_dir()
        for p in sorted((ctx.root / d).rglob("*"))
        if p.is_file() and p.suffix.lower() in _SCAN_SUFFIXES
    ]
    if (ctx.root / "facts.yaml").is_file():
        targets.append(ctx.root / "facts.yaml")
    auth_hits = [
        p.relative_to(ctx.root).as_posix()
        for p in targets
        if _AUTHENTIK_RE.search(p.read_text(encoding="utf-8", errors="ignore"))
    ]
    findings = [
        Finding(
            "PASS" if not auth_hits else "FAIL",
            "zero authentik references across tracked runtime configs"
            if not auth_hits else f"retired authentik reference(s) found: {auth_hits}",
            gate="V-M2-01",
        )
    ]
    mod_dir = ctx.root / "modules" / "stack"
    mod_tfs = sorted(mod_dir.rglob("*.tf")) if mod_dir.is_dir() else []
    if not mod_tfs:
        findings.append(
            Finding(
                "PENDING",
                "modules/stack/*.tf pending for infra2-sdk env contract",
                gate="V-M2-07",
            )
        )
        return findings
    tokens, parse_errs = [], []
    for tf in mod_tfs:
        try:
            tokens.extend(walk_hcl_tokens(load_hcl_file(tf)))
        except ValueError as exc:
            parse_errs.append(str(exc))
    tok_text = "\n".join(tokens)
    missing = [
        t for t in _SDK_REQUIRED_ENV_TOKENS if not re.search(rf"\b{re.escape(t)}\b", tok_text)
    ]
    ok = not parse_errs and not missing
    findings.append(
        Finding(
            "PASS" if ok else "FAIL",
            "modules/stack/*.tf exposes full infra2-sdk env contract"
            if ok
            else f"modules/stack/*.tf SDK contract errs={parse_errs} missing={missing}",
            gate="V-M2-07",
        )
    )
    return findings


@register_check("R-016")
def check_r016(ctx: VerifyContext) -> list[Finding]:
    mod_dir = ctx.root / "modules" / "stack"
    mod_tfs = sorted(mod_dir.rglob("*.tf")) if mod_dir.is_dir() else []
    all_tfs = [
        p
        for d in ("stacks", "modules")
        if (ctx.root / d).is_dir()
        for p in sorted((ctx.root / d).rglob("*.tf"))
        if p.is_file()
    ]
    leaks = []
    for tf in all_tfs:
        rel = tf.relative_to(ctx.root).as_posix()
        if rel.startswith("modules/stack/"):
            continue
        found, perr = _has_dokploy_ast(tf)
        if perr or found:
            leaks.append(f"{rel}:{perr}" if perr else rel)
    findings: list[Finding] = []
    if leaks:
        findings.append(
            Finding("FAIL", f"Dokploy declared outside modules/stack/: {leaks}", gate="V-M2-04")
        )
    elif not mod_tfs:
        findings.append(
            Finding("PENDING", "modules/stack/*.tf pending for Dokploy lock", gate="V-M2-04")
        )
    else:
        mod_errs = [perr for tf in mod_tfs if (perr := _has_dokploy_ast(tf)[1])]
        ok_mod = not mod_errs and any(_has_dokploy_ast(tf)[0] for tf in mod_tfs)
        findings.append(
            Finding(
                "PASS" if ok_mod else "FAIL",
                "Dokploy provider encapsulated strictly inside modules/stack/"
                if ok_mod
                else f"modules/stack/*.tf Dokploy err: {mod_errs or 'missing provider'}",
                gate="V-M2-04",
            )
        )
    if not mod_tfs:
        findings.append(
            Finding("PENDING", "modules/stack/*.tf pending for configs: check", gate="V-M2-07")
        )
        return findings
    toks, perrs = [], []
    for tf in mod_tfs:
        try:
            toks.extend(walk_hcl_tokens(load_hcl_file(tf)))
        except ValueError as exc:
            perrs.append(str(exc))
    tok_text = "\n".join(toks)
    ok_cfg = not perrs and "configs" in tok_text and "$$" in tok_text
    findings.append(
        Finding(
            "PASS" if ok_cfg else "FAIL",
            "modules/stack/*.tf supports inline Compose configs: with $$ escaping"
            if ok_cfg
            else f"modules/stack/*.tf inline configs err: {perrs or 'missing configs/$$'}",
            gate="V-M2-07",
        )
    )
    return findings


@register_check("R-019")
def check_r019(ctx: VerifyContext) -> list[Finding]:
    machines = ctx.facts.get("machines") or {}
    errs: list[str] = []
    for name, spec in sorted(machines.items()):
        if not isinstance(spec, dict) or spec.get("external"):
            continue
        bo = spec.get("boot_order")
        if not is_strict_int(bo) or bo <= 0:
            errs.append(f"{name}: missing positive int boot_order")
    for earlier_tier, later_tier in _EXPECTED_BOOT_ORDER_TIERS:
        for u in machines_by_tier(ctx.facts, earlier_tier):
            for v in machines_by_tier(ctx.facts, later_tier):
                bo_u, bo_v = machines[u].get("boot_order"), machines[v].get("boot_order")
                if not all(is_strict_int(x) for x in (bo_u, bo_v)):
                    continue
                if (earlier_tier == "prod_app" and bo_u > bo_v) or (
                    earlier_tier != "prod_app" and bo_u >= bo_v
                ):
                    errs.append(f"boot_order violation: {u}({bo_u}) vs {v}({bo_v})")
    op_q = ctx.priors["vendor_and_platform_priors"]["onepassword_individual_quota"]
    t11 = compute_backoff_11th_call_sec(
        op_q["unseal_backoff_initial_sec"],
        op_q["unseal_backoff_multiplier"],
        op_q["unseal_backoff_cap_sec"],
    )
    ont_bound = derived_operation_bound_sec(
        ctx.priors["measured_baselines"]["operations"]["ont_optical_cold_sync"]
    )
    if t11 <= ont_bound:
        errs.append(f"unseal retry horizon {t11}s <= ONT cold sync bound {ont_bound}s")
    findings = [
        Finding(
            "PASS" if not errs else "FAIL",
            f"monotonic boot_order holds and unseal horizon {t11}s > ONT sync {ont_bound}s"
            if not errs
            else f"R-019 violations: {errs}",
            gate="V-M2-01",
        )
    ]
    tf_files = sorted((ctx.root / "stacks" / "00-foundation").rglob("*.tf"))
    if not tf_files:
        findings.append(
            Finding(
                "PENDING",
                "stacks/00-foundation/*.tf not yet present to verify VM on_boot = true",
                gate="V-M2-10",
            )
        )
    else:
        bad_onboot: list[str] = []
        found_vm = False
        for tf in tf_files:
            vms, dups, perr = extract_hcl_vm_resources(tf)
            if perr:
                bad_onboot.append(f"{tf.name}:{perr}")
            if dups:
                bad_onboot.append(f"{tf.name}:duplicate_vm_labels:{dups}")
            for label, body in vms:
                found_vm = True
                if body.get("on_boot") is not True:
                    bad_onboot.append(f"{tf.name}:{label}:invalid_on_boot")
        if not found_vm:
            bad_onboot.append("no proxmox_virtual_environment_vm resource found")
        findings.append(
            Finding(
                "PASS" if not bad_onboot else "FAIL",
                "all OpenTofu pool VM resources explicitly set on_boot = true"
                if not bad_onboot
                else f"R-019 on_boot violations: {bad_onboot}",
                gate="V-M2-10",
            )
        )
    return findings


def _check_r021_code_alert_schedule(ctx: VerifyContext) -> Finding:
    code_f, alert_f, ext_errs = extract_code_and_alert_facts(ctx.root)
    if ext_errs:
        return Finding("FAIL", f"R-021 config extraction errors: {ext_errs}", gate="V-M3-03")
    req_c = (
        "PROD_BACKUP_INTERVAL_HOURS",
        "PROD_BACKUP_MAX_RUN_HOURS",
        "NONPROD_BACKUP_INTERVAL_HOURS",
        "NONPROD_BACKUP_MAX_RUN_HOURS",
        "AUTO_INTEGRITY_VERIFY_HOURS",
    )
    req_a = (
        "DAILY_BACKUP_STALE_ALERT_HOURS",
        "WEEKLY_BACKUP_STALE_ALERT_HOURS",
        "WORM_RETENTION_DAYS",
    )
    if any(v <= 0 for k, v in {**code_f, **alert_f}.items() if k in (*req_c, *req_a)):
        return Finding(
            "FAIL",
            f"R-021 non-positive backup config value (code={code_f}, alert={alert_f})",
            gate="V-M3-03",
        )
    missing = [k for k in req_c if k not in code_f] + [k for k in req_a if k not in alert_f]
    if missing:
        return Finding(
            "PENDING",
            f"backup schedule/alert configs pending ({missing})",
            gate="V-M3-03",
        )
    cycles = ctx.priors["replication_topologies"]["workload_cycles"]
    cold_restore_hr = derived_operation_bound_sec(
        ctx.priors["measured_baselines"]["operations"]["cold_host_rebuild_restore"]
    ) // 3600
    pp, pr = code_f["PROD_BACKUP_INTERVAL_HOURS"], code_f["PROD_BACKUP_MAX_RUN_HOURS"]
    np_, nr = code_f["NONPROD_BACKUP_INTERVAL_HOURS"], code_f["NONPROD_BACKUP_MAX_RUN_HOURS"]
    verify_h = code_f["AUTO_INTEGRITY_VERIFY_HOURS"]
    da, wa, worm_d = (
        alert_f["DAILY_BACKUP_STALE_ALERT_HOURS"],
        alert_f["WEEKLY_BACKUP_STALE_ALERT_HOURS"],
        alert_f["WORM_RETENTION_DAYS"],
    )
    ok = (
        pp <= cycles["diurnal_settlement_hours"]
        and np_ <= cycles["weekly_nonprod_cycle_hours"]
        and pp + pr < da <= pp * 2
        and np_ + nr < wa <= np_ * 2
        and worm_d * 24 > verify_h + cold_restore_hr
        and worm_d * 24 > wa
    )
    return Finding(
        "PASS" if ok else "FAIL",
        f"backup code/alert ordering and WORM retention hold (code={code_f}, alert={alert_f})"
        if ok
        else f"R-021 code-vs-alert/WORM violation (code={code_f}, alert={alert_f})",
        gate="V-M3-03",
    )


@register_check("R-021")
def check_r021(ctx: VerifyContext) -> list[Finding]:
    caps = ctx.priors["component_capabilities"]
    rustfs_cap = caps["rustfs_strict_full_disk_safety"]
    docker_cap = caps["docker_overlay2_cgroupv2_xfs"]
    min_bkp = derived_min_backup_disk_gib(
        ctx.priors["measured_baselines"]["backup_staging_footprint"]
    )
    forbidden_drivers = [str(d).lower() for d in docker_cap.get("forbidden_drivers") or ()]
    driver_re = (
        re.compile(
            r'(?:["\']?storage[-_]driver["\']?\s*[:=]\s*|--storage-driver(?:=|\s+))'
            r'["\']?(?:' + "|".join(re.escape(d) for d in forbidden_drivers) + r')'
            r'(?=["\']|\s|,|}|$)',
            re.IGNORECASE,
        )
        if forbidden_drivers
        else None
    )
    cap = ctx.facts.get("capacity") or {}
    backup_gib = cap.get("host_backup_disk_gib")
    machines = ctx.facts.get("machines") or {}
    errs: list[str] = []
    if not is_strict_int(backup_gib) or backup_gib < min_bkp:
        errs.append(f"host_backup_disk_gib={backup_gib} < derived {min_bkp}")
    for name, spec in sorted(machines.items()):
        if isinstance(spec, dict) and not isinstance(spec.get("keep"), bool):
            errs.append(f"{name}: missing boolean keep flag")
    for tier in sorted(KEEP_TRUE_TIERS):
        for name in machines_by_tier(ctx.facts, tier):
            if machines[name].get("keep") is not True:
                errs.append(f"{name} ({tier}) must declare keep: true")
    for tier in sorted(VALID_TIERS - KEEP_TRUE_TIERS):
        for name in machines_by_tier(ctx.facts, tier):
            if machines[name].get("keep") is not False:
                errs.append(f"{name} ({tier}) must declare keep: false")
    for rel, text in iter_repo_text_files(
        ctx.root, ("services", "hosts"), suffixes=frozenset({".yml", ".yaml", ".json", ".toml"})
    ):
        cleaned = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        for tag in extract_rustfs_image_tags(cleaned):
            if not version_in_capability_interval(tag, rustfs_cap):
                errs.append(
                    f"{rel}:rustfs_outside_interval({tag},"
                    + f"[{rustfs_cap['min_version']},{rustfs_cap['max_version_exclusive']}))"
                )
        if driver_re is not None and driver_re.search(cleaned):
            errs.append(f"{rel}:forbidden_docker_storage_driver")
    interval = f"[{rustfs_cap['min_version']}, {rustfs_cap['max_version_exclusive']})"
    findings = [
        Finding(
            "PASS" if not errs else "FAIL",
            f"keep flags verified, host_backup_disk_gib={backup_gib}>={min_bkp}, "
            + f"RustFS interval {interval} and docker driver clean"
            if not errs
            else f"R-021 violations: {errs}",
            gate="V-M2-01",
        )
    ]
    tf_files = sorted((ctx.root / "stacks" / "00-foundation").rglob("*.tf"))
    if not tf_files:
        findings.append(
            Finding(
                "PENDING",
                "stacks/00-foundation/*.tf not yet present to verify persistent VM delete locks",
                gate="V-M2-02",
            )
        )
    else:
        bad_tf: list[str] = []
        found_persistent = False
        for tf in tf_files:
            vms, dups, perr = extract_hcl_vm_resources(tf)
            if perr:
                bad_tf.append(f"{tf.name}:{perr}")
            if dups:
                bad_tf.append(f"{tf.name}:duplicate_vm_labels:{dups}")
            for label, body in vms:
                if label == "disposable":
                    continue
                found_persistent = True
                if body.get("protection") is not True:
                    bad_tf.append(f"{tf.name}:{label}:invalid_protection")
                lc = body.get("lifecycle") or ()
                pd_vals = [b.get("prevent_destroy") for b in lc if isinstance(b, dict)]
                if not pd_vals or any(v is not True for v in pd_vals):
                    bad_tf.append(f"{tf.name}:{label}:invalid_prevent_destroy")
        if not found_persistent:
            bad_tf.append("missing persistent proxmox_virtual_environment_vm resource")
        findings.append(
            Finding(
                "PASS" if not bad_tf else "FAIL",
                "all non-disposable VM resources lock protection=true and prevent_destroy=true"
                if not bad_tf
                else f"R-021 persistent VM delete-lock violations: {bad_tf}",
                gate="V-M2-02",
            )
        )
    findings.append(_check_r021_code_alert_schedule(ctx))
    return findings


@register_check("R-023")
def check_r023(ctx: VerifyContext) -> list[Finding]:
    glitch = ctx.priors["measured_baselines"]["statistical_breakers"]["transient_api_glitch"]
    k = derive_retry_breaker_k(glitch)
    recall = derived_operation_bound_sec(
        ctx.priors["measured_baselines"]["operations"]["human_async_interception"]
    )
    findings = [
        Finding(
            "PASS",
            f"derived retry breaker k={k} (p={glitch['single_fault_prob_pct']}%, "
            + f"<= {glitch['max_false_trip_per_mille']}/1000 false-trip) and recall={recall}s",
            gate="V-M2-09",
        )
    ]
    code_f, alert_f, ext_errs = extract_code_and_alert_facts(ctx.root)
    if ext_errs:
        findings.append(
            Finding("FAIL", f"R-023 config extraction errors: {ext_errs}", gate="V-M2-09")
        )
        return findings
    req_c = (
        "STORAGE_HALT_PCT",
        "MAX_DAILY_INGEST_GROWTH_PCT",
        "RETRY_BREAKER_LIMIT",
        "EGRESS_RECALL_DELAY_SEC",
    )
    req_a = ("STORAGE_WARN_PCT", "OPERATOR_REACTION_DAYS", "ERROR_PAGE_THRESHOLD")
    thin_max_priors = ctx.priors["vendor_and_platform_priors"]["proxmox_memory_and_lvm_thin"][
        "thin_pool_max_pct"
    ]
    thin_max = min(thin_max_priors, compute_disk_summary(ctx.facts)["thin_pool_max_pct"])
    partial_bad: list[str] = []
    if any(v <= 0 for k_, v in {**code_f, **alert_f}.items() if k_ in (*req_c, *req_a)):
        partial_bad.append("non-positive threshold")
    if "STORAGE_HALT_PCT" in code_f and code_f["STORAGE_HALT_PCT"] > thin_max:
        partial_bad.append(f"STORAGE_HALT_PCT={code_f['STORAGE_HALT_PCT']}>{thin_max}")
    if "RETRY_BREAKER_LIMIT" in code_f and code_f["RETRY_BREAKER_LIMIT"] > k:
        partial_bad.append(f"RETRY_BREAKER_LIMIT={code_f['RETRY_BREAKER_LIMIT']}>{k}")
    if "EGRESS_RECALL_DELAY_SEC" in code_f and code_f["EGRESS_RECALL_DELAY_SEC"] < recall:
        partial_bad.append(f"EGRESS_RECALL_DELAY_SEC={code_f['EGRESS_RECALL_DELAY_SEC']}<{recall}")
    if partial_bad:
        findings.append(
            Finding("FAIL", f"R-023 threshold violation: {partial_bad}", gate="V-M2-09")
        )
        return findings
    missing = [x for x in req_c if x not in code_f] + [x for x in req_a if x not in alert_f]
    if missing:
        findings.append(
            Finding(
                "PENDING",
                f"storage/retry code-vs-alert configs pending ({missing})",
                gate="V-M2-09",
            )
        )
        return findings
    ok = (
        code_f["STORAGE_HALT_PCT"] <= thin_max
        and alert_f["STORAGE_WARN_PCT"]
        + code_f["MAX_DAILY_INGEST_GROWTH_PCT"] * alert_f["OPERATOR_REACTION_DAYS"]
        <= code_f["STORAGE_HALT_PCT"]
        and code_f["RETRY_BREAKER_LIMIT"] <= k
        and alert_f["ERROR_PAGE_THRESHOLD"] >= code_f["RETRY_BREAKER_LIMIT"]
        and code_f["EGRESS_RECALL_DELAY_SEC"] >= recall
    )
    findings.append(
        Finding(
            "PASS" if ok else "FAIL",
            f"storage/retry alerts respect code facts (code={code_f}, alert={alert_f})"
            if ok
            else f"R-023 code-vs-alert violation (code={code_f}, alert={alert_f})",
            gate="V-M2-09",
        )
    )
    return findings


@register_check("R-024")
def check_r024(ctx: VerifyContext) -> list[Finding]:
    ts_p = ctx.priors["vendor_and_platform_priors"]["tailscale_free_plan"]
    gw_names = set(machines_by_tier(ctx.facts, "net_gateway"))
    scan_dirs: list[Path] = []
    hosts_root = ctx.root / "hosts"
    if hosts_root.is_dir():
        scan_dirs.extend(
            p for p in sorted(hosts_root.iterdir()) if p.is_dir() and p.name not in gw_names
        )
    scripts_dir = ctx.root / "scripts"
    if scripts_dir.is_dir():
        scan_dirs.append(scripts_dir)
    hits: list[str] = []
    for base in scan_dirs:
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(ctx.root).as_posix()
            if p.suffix in {".yml", ".yaml"}:
                hits.extend(f"{rel}->{h}" for h in yaml_installs_tailscale(p))
            elif p.suffix == ".sh":
                try:
                    raw_sh = p.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    continue
                if shell_installs_tailscale(raw_sh):
                    hits.append(f"{rel}:shell_tailscale_install_or_start")
    ok = not hits and ts_p["max_rescue_mgmt_nodes"] <= 3
    return [
        Finding(
            "PASS" if ok else "FAIL",
            "zero Tailscale installs/enables in non-gateway hosts/ or scripts/; "
            + f"max_rescue_mgmt_nodes={ts_p['max_rescue_mgmt_nodes']}<=3"
            if ok
            else f"R-024 violations: hits={hits} max_nodes={ts_p['max_rescue_mgmt_nodes']}",
            gate="V-M2-02",
        )
    ]
