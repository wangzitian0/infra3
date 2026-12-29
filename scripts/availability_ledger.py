#!/usr/bin/env python3
"""Monthly and trailing-365d availability ledger against the priors SLA budget (R-003)."""

from __future__ import annotations

import argparse
import calendar
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PRIORS = REPO_ROOT / "formal" / "pinned" / "priors.yaml"


def load_budget(priors_path: Path) -> tuple[float, float]:
    priors = yaml.safe_load(priors_path.read_text(encoding="utf-8"))
    budget_hr = float(priors["sla"]["annual_downtime_budget_c_hr"]) / 100.0
    baseline_hr = (
        sum(
            float(
                item["observed_override_c_hr"]
                if item.get("observed_override_c_hr") is not None
                else item["expected_c_hr"]
            )
            for item in priors["outage_priors"]
        )
        / 100.0
    )
    return budget_hr, baseline_hr


def _load_incidents(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        out.append(json.loads(line))
    return out


def compute_ledger(
    priors_path: Path, incidents_path: Path, now: datetime | None = None
) -> dict[str, Any]:
    now_dt = now or datetime.now(UTC)
    budget_hr, baseline_hr = load_budget(priors_path)
    incidents = _load_incidents(incidents_path)
    cutoff_365 = now_dt - timedelta(days=365)
    month_key = now_dt.strftime("%Y-%m")
    month_total_hr = calendar.monthrange(now_dt.year, now_dt.month)[1] * 24.0
    month_start = datetime(now_dt.year, now_dt.month, 1, tzinfo=UTC)
    month_end = month_start + timedelta(hours=month_total_hr)

    year_minutes = 0.0
    month_minutes = 0.0
    for inc in incidents:
        mins = float(inc.get("duration_minutes", 0.0))
        inc_start = datetime.fromisoformat(str(inc.get("timestamp", "")).replace("Z", "+00:00"))
        inc_end = inc_start + timedelta(minutes=mins)
        if inc_end > cutoff_365:
            year_minutes += max(0.0, (inc_end - max(inc_start, cutoff_365)).total_seconds() / 60.0)
        overlap = (min(inc_end, month_end) - max(inc_start, month_start)).total_seconds() / 60.0
        if overlap > 0:
            month_minutes += overlap

    year_hr = year_minutes / 60.0
    month_hr = month_minutes / 60.0
    year_avail_pct = max(0.0, round(100.0 * (8760.0 - year_hr) / 8760.0, 4))
    month_avail_pct = max(0.0, round(100.0 * (month_total_hr - month_hr) / month_total_hr, 4))
    return {
        "month": month_key,
        "generated_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "annual_budget_hours": round(budget_hr, 2),
        "empirical_baseline_hours": round(baseline_hr, 2),
        "trailing_365d_downtime_hours": round(year_hr, 2),
        "remaining_budget_hours": round(budget_hr - year_hr, 2),
        "trailing_365d_availability_pct": year_avail_pct,
        "current_month_downtime_hours": round(month_hr, 2),
        "current_month_availability_pct": month_avail_pct,
        "incident_count": len(incidents),
        "within_budget": year_hr <= budget_hr,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--priors", type=Path, default=DEFAULT_PRIORS)
    parser.add_argument("--incidents", type=Path, required=True)
    args = parser.parse_args(argv)
    if not args.incidents.exists():
        args.incidents.parent.mkdir(parents=True, exist_ok=True)
        args.incidents.write_text("", encoding="utf-8")
    report = compute_ledger(args.priors, args.incidents)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
