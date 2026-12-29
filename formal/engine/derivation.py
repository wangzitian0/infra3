"""Explicit L0 -> L1 -> L2 < L3 vertical derivation chain for empirical thresholds."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# L2 behavioral code keys vs L3 alert paging keys (single authoritative registry).
L2_CODE_KEYS = (
    "STORAGE_HALT_PCT",
    "MAX_DAILY_INGEST_GROWTH_PCT",
    "PROD_BACKUP_INTERVAL_HOURS",
    "PROD_BACKUP_MAX_RUN_HOURS",
    "NONPROD_BACKUP_INTERVAL_HOURS",
    "NONPROD_BACKUP_MAX_RUN_HOURS",
    "AUTO_INTEGRITY_VERIFY_HOURS",
    "RETRY_BREAKER_LIMIT",
    "EGRESS_RECALL_DELAY_SEC",
)
L3_ALERT_KEYS = (
    "STORAGE_WARN_PCT",
    "OPERATOR_REACTION_DAYS",
    "DAILY_BACKUP_STALE_ALERT_HOURS",
    "WEEKLY_BACKUP_STALE_ALERT_HOURS",
    "ERROR_PAGE_THRESHOLD",
    "WORM_RETENTION_DAYS",
)
BACKUP_L2_KEYS = (
    "PROD_BACKUP_INTERVAL_HOURS",
    "PROD_BACKUP_MAX_RUN_HOURS",
    "NONPROD_BACKUP_INTERVAL_HOURS",
    "NONPROD_BACKUP_MAX_RUN_HOURS",
    "AUTO_INTEGRITY_VERIFY_HOURS",
)
BACKUP_L3_KEYS = (
    "DAILY_BACKUP_STALE_ALERT_HOURS",
    "WEEKLY_BACKUP_STALE_ALERT_HOURS",
    "WORM_RETENTION_DAYS",
)
BREAKER_L2_KEYS = (
    "STORAGE_HALT_PCT",
    "MAX_DAILY_INGEST_GROWTH_PCT",
    "RETRY_BREAKER_LIMIT",
    "EGRESS_RECALL_DELAY_SEC",
)
BREAKER_L3_KEYS = (
    "STORAGE_WARN_PCT",
    "OPERATOR_REACTION_DAYS",
    "ERROR_PAGE_THRESHOLD",
)


def derived_operation_bound_sec(op_entry: dict[str, Any]) -> int:
    """Compute effective L1 operation bound: (observed_override or p50) * jitter_multiplier."""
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
    return int(footprint["estimated_full_dump_gib"]) * int(footprint["local_staged_copies"]) + int(
        footprint["scratch_headroom_gib"]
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


@dataclass(frozen=True)
class DerivedThresholds:
    """Materialized L1 operational and safety bounds derived strictly from L0 priors.yaml."""

    baseline_expected_downtime_c_hr: int
    unseal_11th_call_elapsed_sec: int
    rollback_sla_sec: int
    rollback_sync_ceiling_sec: int
    staging_reset_sla_sec: int
    staging_reset_sync_ceiling_sec: int
    ont_cold_sync_sec: int
    ont_sync_ceiling_sec: int
    recall_min_sec: int
    recall_sync_ceiling_sec: int
    cold_restore_sec: int
    cold_restore_hours: int
    retry_breaker_k: int
    min_backup_disk_gib: int


def derive_l1_thresholds(priors: dict[str, Any]) -> DerivedThresholds:
    """Derive all L1 operational/retry/backup bounds from L0 empirical priors."""
    op_q = priors["vendor_and_platform_priors"]["onepassword_individual_quota"]
    mb = priors["measured_baselines"]
    ops = mb["operations"]
    rb = ops["lvm_thin_snapshot_rollback"]
    sr = ops["staging_clean_seed_reset"]
    ont = ops["ont_optical_cold_sync"]
    rc = ops["human_async_interception"]
    cold = ops["cold_host_rebuild_restore"]
    cold_sec = derived_operation_bound_sec(cold)
    return DerivedThresholds(
        baseline_expected_downtime_c_hr=sum(
            effective_outage_c_hr(item) for item in priors["outage_priors"]
        ),
        unseal_11th_call_elapsed_sec=compute_backoff_11th_call_sec(
            op_q["unseal_backoff_initial_sec"],
            op_q["unseal_backoff_multiplier"],
            op_q["unseal_backoff_cap_sec"],
        ),
        rollback_sla_sec=derived_operation_bound_sec(rb),
        rollback_sync_ceiling_sec=int(rb["sync_wait_ceiling_sec"]),
        staging_reset_sla_sec=derived_operation_bound_sec(sr),
        staging_reset_sync_ceiling_sec=int(sr["sync_wait_ceiling_sec"]),
        ont_cold_sync_sec=derived_operation_bound_sec(ont),
        ont_sync_ceiling_sec=int(ont["sync_wait_ceiling_sec"]),
        recall_min_sec=derived_operation_bound_sec(rc),
        recall_sync_ceiling_sec=int(rc["sync_wait_ceiling_sec"]),
        cold_restore_sec=cold_sec,
        cold_restore_hours=cold_sec // 3600,
        retry_breaker_k=derive_retry_breaker_k(mb["statistical_breakers"]["transient_api_glitch"]),
        min_backup_disk_gib=derived_min_backup_disk_gib(mb["backup_staging_footprint"]),
    )
