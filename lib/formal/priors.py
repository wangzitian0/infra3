"""Empirical priors loader, schema validator, and L0->L1 derivation helpers."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from lib.ssot import REPO_ROOT

PRIORS_PATH = REPO_ROOT / "laws" / "priors.yaml"

_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
_SLA_INT_KEYS = (
    "annual_hours_c_hr",
    "target_availability_bp",
    "annual_downtime_budget_c_hr",
    "mitigation_min_saved_c_hr",
    "black_swan_fiber_cut_c_hr",
)
_KNOWN_VENDOR_KEYS = frozenset(
    {
        "onepassword_individual_quota",
        "tailscale_free_plan",
        "github_public_repo_governance",
        "proxmox_memory_and_lvm_thin",
    }
)
_REQUIRED_MECHANISMS = frozenset({"cross_site_sync", "scheduled_worm_batch"})
_REQUIRED_CAPABILITIES = frozenset(
    {
        "rustfs_strict_full_disk_safety",
        "docker_overlay2_cgroupv2_xfs",
        "dokploy_official_tf_api",
        "dokploy_provider_native_cf_headers",
        "r2_compliance_worm_lock",
        "pve_vm_onboot_and_protection",
        "opentofu_lifecycle_prevent_destroy",
    }
)
_REQUIRED_OPERATIONS = frozenset(
    {
        "lvm_thin_snapshot_rollback",
        "staging_clean_seed_reset",
        "ont_optical_cold_sync",
        "human_async_interception",
        "cold_host_rebuild_restore",
    }
)


def _is_pos_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val > 0


def _is_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def load_priors(path: Path = PRIORS_PATH) -> dict[str, Any]:
    """Load laws/priors.yaml into a validated mapping."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must parse to a YAML mapping")
    return data


def effective_outage_c_hr(entry: dict[str, Any]) -> int:
    """Return observed override (hundredths of an hour) when recorded, else baseline prior."""
    override = entry.get("observed_override_c_hr")
    return int(override) if override is not None else int(entry["expected_c_hr"])


def parse_strict_semver(tag: str) -> tuple[int, int, int] | None:
    """Parse strict X.Y.Z (optional leading 'v'); reject :latest, short, and prerelease tags."""
    m = _SEMVER_RE.match(tag.strip())
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def version_in_capability_interval(tag: str, cap: dict[str, Any]) -> bool:
    """Return True iff capability is supported and tag falls in [min_version, max_exclusive)."""
    if cap.get("supported") is not True:
        return False
    ver = parse_strict_semver(tag)
    if ver is None:
        return False
    min_raw = cap.get("min_version")
    max_raw = cap.get("max_version_exclusive")
    if min_raw is not None:
        min_v = parse_strict_semver(str(min_raw))
        if min_v is None or ver < min_v:
            return False
    if max_raw is not None:
        max_v = parse_strict_semver(str(max_raw))
        if max_v is None or ver >= max_v:
            return False
    return True


def derived_operation_bound_sec(op_entry: dict[str, Any]) -> int:
    """Compute effective operation bound as (observed_override or p50) * jitter_multiplier."""
    override = op_entry.get("observed_override_sec")
    base = int(override) if override is not None else int(op_entry["measured_p50_sec"])
    return base * int(op_entry["jitter_multiplier"])


def derive_retry_breaker_k(glitch_cfg: dict[str, Any]) -> int:
    """Return smallest k>=1 with p^k <= max_false_trip_per_mille/1000, bounded by max_cost."""
    p = int(glitch_cfg["single_fault_prob_pct"])
    per_mille = int(glitch_cfg["max_false_trip_per_mille"])
    max_amp = int(glitch_cfg["max_cost_amplification"])
    for k in range(1, max_amp + 1):
        if 1000 * (p**k) <= per_mille * (100**k):
            return k
    raise ValueError(
        f"no retry count k<={max_amp} achieves <= {per_mille}/1000 false-trip rate at p={p}%"
    )


def derived_min_backup_disk_gib(footprint: dict[str, Any]) -> int:
    """Compute minimum local /srv/backup size from dump size, copies, and scratch headroom."""
    return (
        int(footprint["estimated_full_dump_gib"]) * int(footprint["local_staged_copies"])
        + int(footprint["scratch_headroom_gib"])
    )


def compute_backoff_11th_call_sec(
    initial_sec: int,
    multiplier: int,
    cap_sec: int,
    calls_before_limit: int = 10,
) -> int:
    """Return elapsed seconds from call #1 (t=0) to call #(calls_before_limit + 1)."""
    elapsed = 0
    delay = initial_sec
    for _ in range(calls_before_limit):
        elapsed += min(delay, cap_sec)
        delay = min(delay * multiplier, cap_sec)
    return elapsed


def known_prior_refs(priors: dict[str, Any]) -> set[str]:
    """Return all valid prior section names for law prior_refs checks."""
    refs = {
        "sla",
        "outage_priors",
        "rejected_mitigations",
        "replication_topologies",
        "component_capabilities",
        "measured_baselines",
    }
    for sec in ("vendor_and_platform_priors", "component_capabilities", "measured_baselines"):
        data = priors.get(sec)
        if isinstance(data, dict):
            refs.update(str(k) for k in data)
    return refs


def _validate_topologies(priors: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    topo = priors.get("replication_topologies")
    if not isinstance(topo, dict):
        return ["priors.yaml missing 'replication_topologies' mapping"]
    cycles = topo.get("workload_cycles")
    if not isinstance(cycles, dict):
        errors.append("replication_topologies missing 'workload_cycles' mapping")
    else:
        diurnal = cycles.get("diurnal_settlement_hours")
        weekly = cycles.get("weekly_nonprod_cycle_hours")
        if not _is_pos_int(diurnal) or not _is_pos_int(weekly):
            errors.append("replication_topologies.workload_cycles hours must be positive ints")
        elif diurnal >= weekly:
            errors.append(
                f"diurnal_settlement_hours ({diurnal}) must be < "
                + f"weekly_nonprod_cycle_hours ({weekly})"
            )
    mechs = topo.get("mechanisms")
    if not isinstance(mechs, list) or not mechs:
        errors.append("replication_topologies missing non-empty 'mechanisms' list")
    else:
        seen: set[str] = set()
        for idx, item in enumerate(mechs):
            if not isinstance(item, dict):
                errors.append(f"replication_topologies.mechanisms[{idx}] must be a mapping")
                continue
            mid = str(item.get("id", "")).strip()
            if not mid or mid in seen:
                errors.append(f"invalid or duplicate replication mechanism id {mid!r}")
            seen.add(mid)
            for bkey in ("wan_write_coupled", "requires_standby_compute"):
                if not isinstance(item.get(bkey), bool):
                    errors.append(f"replication mechanism {mid!r}: {bkey} must be bool")
            if not _is_nonneg_int(item.get("rpo_cycles")):
                errors.append(f"replication mechanism {mid!r}: rpo_cycles must be non-negative int")
            src = item.get("source_url")
            if src is not None and (not isinstance(src, str) or not src.startswith("https://")):
                errors.append(f"replication mechanism {mid!r}: source_url must start with https://")
            if not src and (not isinstance(item.get("basis"), str) or not item["basis"].strip()):
                errors.append(f"replication mechanism {mid!r}: must declare source_url or basis")
        missing = sorted(_REQUIRED_MECHANISMS - seen)
        if missing:
            errors.append(f"replication_topologies.mechanisms missing required ids: {missing}")
    return errors


def _validate_capabilities(priors: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    caps = priors.get("component_capabilities")
    if not isinstance(caps, dict):
        return ["priors.yaml missing 'component_capabilities' mapping"]
    missing = sorted(_REQUIRED_CAPABILITIES - set(caps))
    if missing:
        errors.append(f"component_capabilities missing required keys: {missing}")
    for ckey, cdata in caps.items():
        if not isinstance(cdata, dict):
            errors.append(f"component_capabilities.{ckey} must be a mapping")
            continue
        if not isinstance(cdata.get("supported"), bool):
            errors.append(f"component_capabilities.{ckey}.supported must be bool")
        src = cdata.get("source_url")
        if not isinstance(src, str) or not src.startswith("https://"):
            errors.append(f"component_capabilities.{ckey}.source_url must start with https://")
        if not isinstance(cdata.get("basis"), str) or not cdata["basis"].strip():
            errors.append(f"component_capabilities.{ckey}.basis must be non-empty text")
        min_raw = cdata.get("min_version")
        max_raw = cdata.get("max_version_exclusive")
        min_v = parse_strict_semver(str(min_raw)) if min_raw is not None else None
        max_v = parse_strict_semver(str(max_raw)) if max_raw is not None else None
        if min_raw is not None and min_v is None:
            errors.append(f"component_capabilities.{ckey}.min_version invalid semver: {min_raw!r}")
        if max_raw is not None and max_v is None:
            errors.append(
                f"component_capabilities.{ckey}.max_version_exclusive invalid semver: {max_raw!r}"
            )
        if min_v is not None and max_v is not None and min_v >= max_v:
            errors.append(
                f"component_capabilities.{ckey}: min_version {min_v} must be < {max_v}"
            )
        req_drv = cdata.get("required_driver")
        forb_drvs = [str(d).lower() for d in (cdata.get("forbidden_drivers") or ())]
        if req_drv is not None and str(req_drv).lower() in forb_drvs:
            errors.append(
                f"component_capabilities.{ckey}: required_driver {req_drv!r} in forbidden_drivers"
            )
    return errors


def _validate_measured_baselines(priors: dict[str, Any], outage_map: dict[str, int]) -> list[str]:
    errors: list[str] = []
    mb = priors.get("measured_baselines")
    if not isinstance(mb, dict):
        return ["priors.yaml missing 'measured_baselines' mapping"]

    ops = mb.get("operations")
    if not isinstance(ops, dict):
        errors.append("measured_baselines missing 'operations' mapping")
    else:
        missing_ops = sorted(_REQUIRED_OPERATIONS - set(ops))
        if missing_ops:
            errors.append(f"measured_baselines.operations missing required keys: {missing_ops}")
        for okey, odata in ops.items():
            if not isinstance(odata, dict):
                errors.append(f"measured_baselines.operations.{okey} must be a mapping")
                continue
            p50 = odata.get("measured_p50_sec")
            ovr = odata.get("observed_override_sec")
            mult = odata.get("jitter_multiplier")
            ceil = odata.get("sync_wait_ceiling_sec")
            if not _is_pos_int(p50) or not _is_pos_int(mult) or mult < 2 or not _is_pos_int(ceil):
                errors.append(
                    f"operation {okey!r}: p50/ceiling must be pos ints and jitter_multiplier >= 2"
                )
                continue
            if ovr is not None and not _is_pos_int(ovr):
                errors.append(f"operation {okey!r}: observed_override_sec must be null or pos int")
                continue
            if ovr is not None and (
                not isinstance(odata.get("source_url"), str)
                or not odata["source_url"].startswith("https://")
            ):
                errors.append(
                    f"operation {okey!r}: observed_override_sec requires https:// source_url"
                )
            bound = derived_operation_bound_sec(odata)
            if bound > ceil:
                errors.append(
                    f"operation {okey!r}: derived bound {bound}s exceeds ceiling {ceil}s"
                )
            src = odata.get("source_url")
            if src is not None and (not isinstance(src, str) or not src.startswith("https://")):
                errors.append(f"operation {okey!r}: source_url must start with https://")
            if not src and (not isinstance(odata.get("basis"), str) or not odata["basis"].strip()):
                errors.append(f"operation {okey!r}: must declare source_url or non-empty basis")
            if okey == "cold_host_rebuild_restore" and "nvme_ssd_failure_restore" in outage_map:
                cold_hours = bound // 3600
                if bound % 3600 != 0 or outage_map["nvme_ssd_failure_restore"] != cold_hours:
                    errors.append(
                        f"cold_host_rebuild_restore ({bound}s = {bound / 3600:.2f}h) out of sync "
                        + "with outage_priors.nvme_ssd_failure_restore "
                        + f"({outage_map['nvme_ssd_failure_restore']} c_hr)"
                    )

    sb = mb.get("statistical_breakers")
    glitch = sb.get("transient_api_glitch") if isinstance(sb, dict) else None
    if not isinstance(glitch, dict):
        errors.append("measured_baselines.statistical_breakers missing 'transient_api_glitch'")
    else:
        p = glitch.get("single_fault_prob_pct")
        pm = glitch.get("max_false_trip_per_mille")
        amp = glitch.get("max_cost_amplification")
        if not (
            _is_pos_int(p)
            and p < 100
            and _is_pos_int(pm)
            and pm <= 10
            and _is_pos_int(amp)
            and amp <= 5
        ):
            errors.append(
                "transient_api_glitch requires 0<p<100, 1<=per_mille<=10, 1<=max_amp<=5"
            )
        else:
            try:
                derive_retry_breaker_k(glitch)
            except ValueError as exc:
                errors.append(f"transient_api_glitch: {exc}")

    fp = mb.get("backup_staging_footprint")
    if not isinstance(fp, dict):
        errors.append("measured_baselines missing 'backup_staging_footprint' mapping")
    else:
        for fkey in ("estimated_full_dump_gib", "local_staged_copies", "scratch_headroom_gib"):
            if not _is_pos_int(fp.get(fkey)):
                errors.append(f"backup_staging_footprint.{fkey} must be a positive integer")
        src = fp.get("source_url")
        if not isinstance(src, str) or not src.startswith("https://"):
            errors.append("backup_staging_footprint.source_url must start with https://")
    return errors


def validate_priors(priors: dict[str, Any]) -> list[str]:
    """Validate priors.yaml schema, cross-field SLA math, capabilities, and baselines."""
    errors: list[str] = []
    if priors.get("schema_version") != 1:
        errors.append("priors.yaml must declare schema_version: 1")

    sla = priors.get("sla")
    if not isinstance(sla, dict):
        errors.append("priors.yaml missing 'sla' mapping")
    else:
        sla_ints_ok = all(_is_pos_int(sla.get(k)) for k in _SLA_INT_KEYS)
        for key in _SLA_INT_KEYS:
            if not _is_pos_int(sla.get(key)):
                errors.append(f"priors.sla.{key} must be a positive integer")
        if sla_ints_ok:
            annual = sla["annual_hours_c_hr"]
            avail = sla["target_availability_bp"]
            budget = sla["annual_downtime_budget_c_hr"]
            min_saved = sla["mitigation_min_saved_c_hr"]
            expected_budget = annual * (10000 - avail) // 10000
            if not (0 < avail < 10000):
                errors.append("priors.sla.target_availability_bp must be strictly in (0, 10000)")
            elif budget != expected_budget:
                errors.append(
                    f"priors.sla.annual_downtime_budget_c_hr ({budget}) "
                    + f"!= derived budget ({expected_budget})"
                )
            if min_saved < budget // 10 or min_saved > budget:
                errors.append(
                    f"priors.sla.mitigation_min_saved_c_hr ({min_saved}) "
                    + f"must lie in [{budget // 10}, {budget}]"
                )
        if not isinstance(sla.get("stationarity_assumption"), str) or not sla[
            "stationarity_assumption"
        ].strip():
            errors.append("priors.sla.stationarity_assumption must be non-empty text")

    outage_map: dict[str, int] = {}
    outages = priors.get("outage_priors")
    if not isinstance(outages, list) or not outages:
        errors.append("priors.yaml missing non-empty 'outage_priors' list")
    else:
        for idx, item in enumerate(outages):
            if not isinstance(item, dict):
                errors.append(f"priors.outage_priors[{idx}] must be a mapping")
                continue
            oid = str(item.get("id", "")).strip()
            if not oid:
                errors.append(f"priors.outage_priors[{idx}] missing id")
            elif oid in outage_map:
                errors.append(f"duplicate outage_prior id {oid!r}")
            exp = item.get("expected_c_hr")
            if not _is_nonneg_int(exp):
                errors.append(f"outage_prior {oid!r}: expected_c_hr must be non-negative int")
            elif oid and oid not in outage_map:
                outage_map[oid] = exp
            ovr = item.get("observed_override_c_hr")
            if ovr is not None and not _is_nonneg_int(ovr):
                errors.append(
                    f"outage_prior {oid!r}: observed_override_c_hr must be null or non-negative int"
                )
            src_url = item.get("source_url")
            basis = item.get("basis")
            if src_url is not None and (
                not isinstance(src_url, str) or not src_url.startswith("https://")
            ):
                errors.append(f"outage_prior {oid!r}: source_url must start with https://")
            if not src_url and (not isinstance(basis, str) or not basis.strip()):
                errors.append(f"outage_prior {oid!r}: must declare source_url or non-empty basis")

    mitigations = priors.get("rejected_mitigations")
    if not isinstance(mitigations, list) or not mitigations:
        errors.append("priors.yaml missing non-empty 'rejected_mitigations' list")
    else:
        seen_mits: set[str] = set()
        for idx, item in enumerate(mitigations):
            if not isinstance(item, dict):
                errors.append(f"priors.rejected_mitigations[{idx}] must be a mapping")
                continue
            mid = str(item.get("id", "")).strip()
            if not mid or mid in seen_mits:
                errors.append(f"invalid or duplicate rejected_mitigation id {mid!r}")
            seen_mits.add(mid)
            saved = item.get("saved_c_hr")
            if not _is_nonneg_int(saved):
                errors.append(f"rejected_mitigation {mid!r}: saved_c_hr must be non-negative int")
            if not isinstance(item.get("has_cost_or_maint"), bool):
                errors.append(f"rejected_mitigation {mid!r}: has_cost_or_maint must be bool")
            target = str(item.get("target_prior", "")).strip()
            if target not in outage_map:
                errors.append(f"rejected_mitigation {mid!r}: unknown target_prior {target!r}")
            elif _is_nonneg_int(saved) and saved > outage_map[target]:
                errors.append(
                    f"rejected_mitigation {mid!r}: saved_c_hr ({saved}) exceeds "
                    + f"target_prior {target!r} ({outage_map[target]})"
                )

    vendor = priors.get("vendor_and_platform_priors")
    if not isinstance(vendor, dict):
        errors.append("priors.yaml missing 'vendor_and_platform_priors' mapping")
    else:
        missing = sorted(_KNOWN_VENDOR_KEYS - set(vendor))
        if missing:
            errors.append(f"priors.vendor_and_platform_priors missing keys: {missing}")
        for vkey, vdata in vendor.items():
            if not isinstance(vdata, dict):
                errors.append(f"vendor prior {vkey!r} must be a mapping")
                continue
            urls: list[Any] = []
            if "source_url" in vdata:
                urls.append(vdata["source_url"])
            if "sources" in vdata:
                if not isinstance(vdata["sources"], list) or not vdata["sources"]:
                    errors.append(f"vendor prior {vkey!r}: sources must be non-empty list")
                else:
                    urls.extend(vdata["sources"])
            if not urls:
                errors.append(f"vendor prior {vkey!r}: must cite source_url or sources")
            for u in urls:
                if not isinstance(u, str) or not u.startswith("https://"):
                    errors.append(f"vendor prior {vkey!r}: citation URL must start with https://")
            for field_name, field_val in vdata.items():
                if field_name in {"source_url", "sources", "host_measured_usable_ram_gib"}:
                    continue
                if not _is_pos_int(field_val):
                    errors.append(
                        f"vendor prior {vkey}.{field_name} must be a positive integer"
                    )
            if vkey == "proxmox_memory_and_lvm_thin":
                raw_gib = vdata.get("host_measured_usable_ram_gib")
                base_gb = vdata.get("host_usable_ram_gb_const")
                try:
                    measured = float(str(raw_gib))
                except ValueError:
                    errors.append(
                        "vendor prior proxmox_memory_and_lvm_thin."
                        + "host_measured_usable_ram_gib must parse as float"
                    )
                else:
                    if _is_pos_int(base_gb) and not (base_gb <= measured <= base_gb + 2.0):
                        errors.append(
                            f"measured RAM {measured} GiB outside [{base_gb}, {base_gb + 2.0}]"
                        )

    errors.extend(_validate_topologies(priors))
    errors.extend(_validate_capabilities(priors))
    errors.extend(_validate_measured_baselines(priors, outage_map))
    return errors
