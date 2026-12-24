"""Empirical priors loader, schema validator, and backoff math helpers."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from lib.ssot import REPO_ROOT

PRIORS_PATH = REPO_ROOT / "laws" / "priors.yaml"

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


def load_priors(path: Path = PRIORS_PATH) -> dict[str, Any]:
    """Load laws/priors.yaml into a validated mapping."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must parse to a YAML mapping")
    return data


def effective_outage_c_hr(entry: dict[str, Any]) -> int:
    """Return observed override (hundredths of an hour) when recorded, else baseline prior."""
    override = entry.get("observed_override_c_hr")
    if override is not None:
        return int(override)
    return int(entry["expected_c_hr"])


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
    """Return all valid top-level and vendor prior section names for law prior_refs checks."""
    refs = {"sla", "outage_priors", "rejected_mitigations"}
    vendor = priors.get("vendor_and_platform_priors")
    if isinstance(vendor, dict):
        refs.update(str(k) for k in vendor)
    return refs


def validate_priors(priors: dict[str, Any]) -> list[str]:
    """Validate priors.yaml schema, cross-field SLA math, numeric types, and citation URLs."""
    errors: list[str] = []
    if priors.get("schema_version") != 1:
        errors.append("priors.yaml must declare schema_version: 1")

    sla = priors.get("sla")
    if not isinstance(sla, dict):
        errors.append("priors.yaml missing 'sla' mapping")
    else:
        sla_ints_ok = True
        for key in _SLA_INT_KEYS:
            val = sla.get(key)
            if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
                errors.append(f"priors.sla.{key} must be a positive integer")
                sla_ints_ok = False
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
            if not isinstance(exp, int) or isinstance(exp, bool) or exp < 0:
                errors.append(f"outage_prior {oid!r}: expected_c_hr must be non-negative int")
            elif oid and oid not in outage_map:
                outage_map[oid] = exp
            ovr = item.get("observed_override_c_hr")
            if ovr is not None and (not isinstance(ovr, int) or isinstance(ovr, bool) or ovr < 0):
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
            if not isinstance(saved, int) or isinstance(saved, bool) or saved < 0:
                errors.append(f"rejected_mitigation {mid!r}: saved_c_hr must be non-negative int")
            if not isinstance(item.get("has_cost_or_maint"), bool):
                errors.append(f"rejected_mitigation {mid!r}: has_cost_or_maint must be bool")
            target = str(item.get("target_prior", "")).strip()
            if target not in outage_map:
                errors.append(f"rejected_mitigation {mid!r}: unknown target_prior {target!r}")
            elif isinstance(saved, int) and not isinstance(saved, bool):
                if saved > outage_map[target]:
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
                if not isinstance(field_val, int) or isinstance(field_val, bool) or field_val <= 0:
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
                    if (
                        isinstance(base_gb, int)
                        and not isinstance(base_gb, bool)
                        and not (base_gb <= measured <= base_gb + 2.0)
                    ):
                        errors.append(
                            f"measured RAM {measured} GiB outside [{base_gb}, {base_gb + 2.0}]"
                        )

    return errors
