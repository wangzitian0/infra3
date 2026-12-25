"""Empirical priors loader, Pydantic schema validator, and L0->L1 derivation helpers."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

import yaml
from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    model_validator,
)

from lib.ssot import REPO_ROOT

PRIORS_PATH = REPO_ROOT / "laws" / "priors.yaml"


def _require_non_empty(val: str) -> str:
    if not val.strip():
        raise ValueError("must be non-empty text")
    return val


PosInt = Annotated[int, Field(strict=True, gt=0)]
NonNegInt = Annotated[int, Field(strict=True, ge=0)]
HttpsUrl = Annotated[str, Field(pattern=r"^https://\S+$")]
NonEmptyStr = Annotated[str, AfterValidator(_require_non_empty)]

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


def parse_strict_semver(tag: str) -> tuple[int, int, int] | None:
    """Parse strict X.Y.Z (optional lowercase 'v') via packaging; reject short/local/prerelease."""
    raw = tag.strip()
    if raw.startswith("V"):
        return None
    try:
        v = Version(raw)
    except InvalidVersion:
        return None
    if v.is_prerelease or v.is_devrelease or v.is_postrelease or v.local or v.epoch != 0:
        return None
    if len(v.release) != 3 or raw.removeprefix("v") != str(v):
        return None
    return v.release


def version_in_capability_interval(tag: str, cap: dict[str, Any]) -> bool:
    """Return True iff capability is supported and tag falls in [min_version, max_exclusive)."""
    if cap.get("supported") is not True or parse_strict_semver(tag) is None:
        return False
    specs: list[str] = []
    if cap.get("min_version") is not None:
        specs.append(f">={cap['min_version']}")
    if cap.get("max_version_exclusive") is not None:
        specs.append(f"<{cap['max_version_exclusive']}")
    return Version(tag.strip()) in SpecifierSet(",".join(specs))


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


def effective_outage_c_hr(entry: dict[str, Any]) -> int:
    override = entry.get("observed_override_c_hr")
    return int(override) if override is not None else int(entry["expected_c_hr"])


def compute_backoff_11th_call_sec(
    initial_sec: int, multiplier: int, cap_sec: int, calls_before_limit: int = 10
) -> int:
    """Return elapsed seconds from call #1 (t=0) to call #(calls_before_limit + 1)."""
    elapsed, delay = 0, initial_sec
    for _ in range(calls_before_limit):
        elapsed += min(delay, cap_sec)
        delay = min(delay * multiplier, cap_sec)
    return elapsed


def known_prior_refs(priors: dict[str, Any]) -> set[str]:
    refs = {
        "sla",
        "outage_priors",
        "rejected_mitigations",
        "replication_topologies",
        "component_capabilities",
        "measured_baselines",
    }
    for sec in ("vendor_and_platform_priors", "component_capabilities", "measured_baselines"):
        if isinstance(priors.get(sec), dict):
            refs.update(str(k) for k in priors[sec])
    return refs


def load_priors(path: Path = PRIORS_PATH) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must parse to a YAML mapping")
    return data


class _Sla(BaseModel):
    model_config = ConfigDict(extra="allow")
    annual_hours_c_hr: PosInt
    target_availability_bp: Annotated[int, Field(strict=True, gt=0, lt=10000)]
    annual_downtime_budget_c_hr: PosInt
    mitigation_min_saved_c_hr: PosInt
    black_swan_fiber_cut_c_hr: PosInt
    stationarity_assumption: NonEmptyStr

    @model_validator(mode="after")
    def _check_budget(self) -> _Sla:
        expected = self.annual_hours_c_hr * (10000 - self.target_availability_bp) // 10000
        if self.annual_downtime_budget_c_hr != expected:
            raise ValueError(
                f"annual_downtime_budget_c_hr ({self.annual_downtime_budget_c_hr}) "
                + f"!= derived budget ({expected})"
            )
        if not (expected // 10 <= self.mitigation_min_saved_c_hr <= expected):
            raise ValueError(
                f"mitigation_min_saved_c_hr must lie in [{expected // 10}, {expected}]"
            )
        return self


class _OutagePrior(BaseModel):
    id: NonEmptyStr
    expected_c_hr: NonNegInt
    observed_override_c_hr: NonNegInt | None = None
    source_url: HttpsUrl | None = None
    basis: str | None = None

    @model_validator(mode="after")
    def _check_citation(self) -> _OutagePrior:
        if not self.source_url and not (self.basis and self.basis.strip()):
            raise ValueError(f"outage_prior {self.id!r}: must declare source_url or basis")
        return self


class _RejectedMitigation(BaseModel):
    id: NonEmptyStr
    has_cost_or_maint: Annotated[bool, Field(strict=True)]
    saved_c_hr: NonNegInt
    target_prior: NonEmptyStr


class _Mechanism(BaseModel):
    id: NonEmptyStr
    wan_write_coupled: Annotated[bool, Field(strict=True)]
    requires_standby_compute: Annotated[bool, Field(strict=True)]
    rpo_cycles: NonNegInt
    source_url: HttpsUrl | None = None
    basis: str | None = None

    @model_validator(mode="after")
    def _check_citation(self) -> _Mechanism:
        if not self.source_url and not (self.basis and self.basis.strip()):
            raise ValueError(f"replication mechanism {self.id!r}: must declare source_url or basis")
        return self


class _Topologies(BaseModel):
    workload_cycles: dict[str, PosInt]
    mechanisms: list[_Mechanism] = Field(min_length=1)

    @model_validator(mode="after")
    def _check_cycles_and_mechs(self) -> _Topologies:
        diurnal = self.workload_cycles.get("diurnal_settlement_hours")
        weekly = self.workload_cycles.get("weekly_nonprod_cycle_hours")
        if diurnal is None or weekly is None or diurnal >= weekly:
            raise ValueError("diurnal_settlement_hours must be < weekly_nonprod_cycle_hours")
        ids = [m.id for m in self.mechanisms]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate replication mechanism id")
        missing = sorted(_REQUIRED_MECHANISMS - set(ids))
        if missing:
            raise ValueError(f"replication_topologies.mechanisms missing required ids: {missing}")
        return self


class _Capability(BaseModel):
    component: NonEmptyStr
    supported: Annotated[bool, Field(strict=True)]
    min_version: str | None = None
    max_version_exclusive: str | None = None
    required_driver: str | None = None
    forbidden_drivers: list[str] = Field(default_factory=list)
    source_url: HttpsUrl
    basis: NonEmptyStr

    @model_validator(mode="after")
    def _check_interval_and_driver(self) -> _Capability:
        lo = parse_strict_semver(self.min_version) if self.min_version is not None else None
        hi = (
            parse_strict_semver(self.max_version_exclusive)
            if self.max_version_exclusive is not None
            else None
        )
        if self.min_version is not None and lo is None:
            raise ValueError(f"invalid semver min_version: {self.min_version!r}")
        if self.max_version_exclusive is not None and hi is None:
            raise ValueError(
                f"invalid semver max_version_exclusive: {self.max_version_exclusive!r}"
            )
        if lo is not None and hi is not None and lo >= hi:
            raise ValueError(f"min_version {lo} must be < max_version_exclusive {hi}")
        if self.required_driver and self.required_driver.lower() in {
            d.lower() for d in self.forbidden_drivers
        }:
            raise ValueError(f"required_driver {self.required_driver!r} in forbidden_drivers")
        return self


class _Operation(BaseModel):
    measured_p50_sec: PosInt
    observed_override_sec: PosInt | None = None
    jitter_multiplier: PosInt
    sync_wait_ceiling_sec: PosInt
    source_url: HttpsUrl | None = None
    basis: str | None = None

    @model_validator(mode="after")
    def _check_bounds(self) -> _Operation:
        if self.jitter_multiplier < 2:
            raise ValueError("jitter_multiplier >= 2 required")
        if self.observed_override_sec is not None and not self.source_url:
            raise ValueError("observed_override_sec requires https:// source_url")
        bound = (self.observed_override_sec or self.measured_p50_sec) * self.jitter_multiplier
        if bound > self.sync_wait_ceiling_sec:
            raise ValueError(
                f"derived bound {bound}s exceeds ceiling {self.sync_wait_ceiling_sec}s"
            )
        return self


class _GlitchBreaker(BaseModel):
    single_fault_prob_pct: Annotated[int, Field(strict=True, gt=0, lt=100)]
    max_false_trip_per_mille: Annotated[int, Field(strict=True, ge=1, le=10)]
    max_cost_amplification: Annotated[int, Field(strict=True, ge=1, le=5)]
    basis: NonEmptyStr

    @model_validator(mode="after")
    def _check_k(self) -> _GlitchBreaker:
        derive_retry_breaker_k(self.model_dump())
        return self


class _BackupFootprint(BaseModel):
    estimated_full_dump_gib: PosInt
    local_staged_copies: PosInt
    scratch_headroom_gib: PosInt
    source_url: HttpsUrl
    basis: NonEmptyStr


class _MeasuredBaselines(BaseModel):
    operations: dict[str, _Operation]
    statistical_breakers: dict[str, _GlitchBreaker]
    backup_staging_footprint: _BackupFootprint

    @model_validator(mode="after")
    def _check_required(self) -> _MeasuredBaselines:
        missing = sorted(_REQUIRED_OPERATIONS - set(self.operations))
        if missing:
            raise ValueError(f"measured_baselines.operations missing required keys: {missing}")
        if "transient_api_glitch" not in self.statistical_breakers:
            raise ValueError("statistical_breakers missing 'transient_api_glitch'")
        return self


class _PriorsDoc(BaseModel):
    schema_version: Annotated[int, Field(strict=True, ge=1, le=1)]
    sla: _Sla
    outage_priors: list[_OutagePrior] = Field(min_length=1)
    rejected_mitigations: list[_RejectedMitigation] = Field(min_length=1)
    vendor_and_platform_priors: dict[str, dict[str, Any]]
    replication_topologies: _Topologies
    component_capabilities: dict[str, _Capability]
    measured_baselines: _MeasuredBaselines

    @model_validator(mode="after")
    def _check_cross_refs(self) -> _PriorsDoc:
        outage_map: dict[str, int] = {}
        for o in self.outage_priors:
            if o.id in outage_map:
                raise ValueError(f"duplicate outage_prior id {o.id!r}")
            outage_map[o.id] = o.expected_c_hr
        seen_m: set[str] = set()
        for m in self.rejected_mitigations:
            if m.id in seen_m:
                raise ValueError(f"duplicate rejected_mitigation id {m.id!r}")
            seen_m.add(m.id)
            if m.target_prior not in outage_map:
                raise ValueError(f"rejected_mitigation {m.id!r}: unknown target_prior")
            if m.saved_c_hr > outage_map[m.target_prior]:
                raise ValueError(f"rejected_mitigation {m.id!r}: saved_c_hr exceeds target_prior")
        missing_v = sorted(_KNOWN_VENDOR_KEYS - set(self.vendor_and_platform_priors))
        if missing_v:
            raise ValueError(f"vendor_and_platform_priors missing keys: {missing_v}")
        for vk, vd in self.vendor_and_platform_priors.items():
            urls: list[Any] = []
            if "source_url" in vd:
                urls.append(vd["source_url"])
            if "sources" in vd:
                if not isinstance(vd["sources"], list) or not vd["sources"]:
                    raise ValueError(f"vendor prior {vk!r}: sources must be non-empty list")
                urls.extend(vd["sources"])
            if not urls or any(
                not isinstance(u, str)
                or not u.startswith("https://")
                or any(c.isspace() for c in u)
                for u in urls
            ):
                raise ValueError(f"vendor prior {vk!r}: citation URL must start with https://")
            for fk, fv in vd.items():
                if fk in {"source_url", "sources", "host_measured_usable_ram_gib"}:
                    continue
                if isinstance(fv, bool) or not isinstance(fv, int) or fv <= 0:
                    raise ValueError(f"vendor prior {vk}.{fk} must be a positive integer")
        pve = self.vendor_and_platform_priors["proxmox_memory_and_lvm_thin"]
        try:
            measured = float(str(pve.get("host_measured_usable_ram_gib")))
        except ValueError as exc:
            raise ValueError("host_measured_usable_ram_gib must parse as float") from exc
        base_gb = pve.get("host_usable_ram_gb_const")
        if isinstance(base_gb, bool) or not isinstance(base_gb, int) or base_gb <= 0:
            raise ValueError("host_usable_ram_gb_const must be a positive integer")
        if not (base_gb <= measured <= base_gb + 2.0):
            raise ValueError(f"measured RAM {measured} GiB outside [{base_gb}, {base_gb + 2.0}]")
        missing_c = sorted(_REQUIRED_CAPABILITIES - set(self.component_capabilities))
        if missing_c:
            raise ValueError(f"component_capabilities missing required keys: {missing_c}")
        cold_op = self.measured_baselines.operations["cold_host_rebuild_restore"]
        bound = derived_operation_bound_sec(cold_op.model_dump())
        if "nvme_ssd_failure_restore" in outage_map and (
            bound % 3600 != 0 or outage_map["nvme_ssd_failure_restore"] != bound // 3600
        ):
            raise ValueError(
                f"cold_host_rebuild_restore ({bound}s) out of sync with nvme_ssd_failure_restore"
            )
        return self


def validate_priors(priors: dict[str, Any]) -> list[str]:
    """Validate priors.yaml via Pydantic v2 models and return formatted error strings."""
    errors: list[str] = []
    if isinstance(priors, dict):
        vendor = priors.get("vendor_and_platform_priors")
        pve = vendor.get("proxmox_memory_and_lvm_thin") if isinstance(vendor, dict) else None
        if isinstance(pve, dict) and "host_measured_usable_ram_gib" in pve:
            try:
                float(str(pve["host_measured_usable_ram_gib"]))
            except ValueError:
                errors.append("host_measured_usable_ram_gib must parse as float")
    try:
        _PriorsDoc.model_validate(priors)
    except ValidationError as exc:
        for err in exc.errors():
            msg = f"{'.'.join(str(x) for x in err['loc']) or 'priors'}: {err['msg']}"
            if msg not in errors:
                errors.append(msg)
    return errors
