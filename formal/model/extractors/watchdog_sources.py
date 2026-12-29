"""Single parser for the Watchdog heartbeat source list (`services/watchdog/sources.json`).

`stacks/10-base/watchdog.tf` must pass this file unchanged to the Worker's
`WATCHDOG_HEARTBEATS_JSON` binding, and the repo-level extractor reports any other wiring. The
`tofu show -json` plan extractor reads the resolved binding with the same parser.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from lib.ssot import is_strict_int

SOURCES_REL = Path("services") / "watchdog" / "sources.json"
PROD_SOURCE = "platform-alerting-probes"
SCHED_SOURCE = "ops-checks-scheduler"
_NUMERIC_FIELDS = (
    "intervalSeconds", "missMultiplier", "maxAgeSeconds",
    "minWriteIntervalSeconds", "statusChangeWritesPerDay",
)

# Missing repo file or field is a hard zero (fail closed); a plan without the binding keeps the
# legacy budget defaults so the transitional estimate stays unchanged.
REPO_DEFAULTS: dict[str, int] = {
    "hb_source_count": 0, "prod_hb_max_age_sec": 0, "prod_hb_min_write_sec": 0,
    "prod_hb_changes": 0, "sched_hb_max_age_sec": 0, "sched_hb_min_write_sec": 0,
    "sched_hb_changes": 0,
}
PLAN_DEFAULTS: dict[str, int] = {
    "hb_source_count": 2, "prod_hb_max_age_sec": 900, "prod_hb_min_write_sec": 300,
    "prod_hb_changes": 24, "sched_hb_max_age_sec": 93600, "sched_hb_min_write_sec": 43200,
    "sched_hb_changes": 2,
}


def load_watchdog_sources(path: Path, errs: list[str]) -> list[Any]:
    """Read the source list; record an error and return [] when missing or malformed."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        errs.append(f"{SOURCES_REL.as_posix()}: {exc}")
        return []
    if not isinstance(data, list):
        errs.append(f"{SOURCES_REL.as_posix()}: top level must be a JSON list")
        return []
    return data


def _zero_bad_numbers(src: dict[str, Any], errs: list[str]) -> dict[str, Any]:
    """Zero and report each numeric field that is not a non-negative integer.

    The Worker does not reject such a value: `maxAgeSeconds: "15m"` becomes NaN there, so that
    source never goes stale.
    """
    bad = [
        f for f in _NUMERIC_FIELDS
        if f in src and not (is_strict_int(src[f]) and src[f] >= 0)
    ]
    errs.extend(
        f"heartbeat {src['name']!r}: {f} must be a non-negative integer, got {src[f]!r}"
        for f in bad
    )
    return {**src, **dict.fromkeys(bad, 0)}


def summarize_watchdog_sources(
    sources: Any, *, defaults: dict[str, int], errs: list[str]
) -> dict[str, int]:
    """Reduce the source list to the scalars the R-022 budget and closed-loop checks need."""
    named = [
        _zero_bad_numbers(s, errs) for s in sources if isinstance(s, dict) and s.get("name")
    ] if isinstance(sources, list) else []
    out = {**defaults, "hb_source_count": len(named) or defaults["hb_source_count"],
           "prod_hb_interval_sec": 0, "prod_hb_miss_mult": 0}
    for src in named:
        if src["name"] == PROD_SOURCE:
            out["prod_hb_interval_sec"] = int(src.get("intervalSeconds", 0))
            out["prod_hb_miss_mult"] = int(src.get("missMultiplier", 0))
            out["prod_hb_max_age_sec"] = int(src.get(
                "maxAgeSeconds",
                out["prod_hb_interval_sec"] * out["prod_hb_miss_mult"]
                or defaults["prod_hb_max_age_sec"],
            ))
            out["prod_hb_min_write_sec"] = int(
                src.get("minWriteIntervalSeconds", defaults["prod_hb_min_write_sec"])
            )
            out["prod_hb_changes"] = int(
                src.get("statusChangeWritesPerDay", defaults["prod_hb_changes"])
            )
        elif src["name"] == SCHED_SOURCE:
            out["sched_hb_max_age_sec"] = int(
                src.get("maxAgeSeconds", defaults["sched_hb_max_age_sec"])
            )
            out["sched_hb_min_write_sec"] = int(
                src.get("minWriteIntervalSeconds", defaults["sched_hb_min_write_sec"])
            )
            out["sched_hb_changes"] = int(
                src.get("statusChangeWritesPerDay", defaults["sched_hb_changes"])
            )
    return out
