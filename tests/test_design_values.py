"""The code has the values the design chose.

The design (`formal/model/design.yaml` and `values.yaml`) is the source and the code follows it:
these tests read the code and compare. The proof board counts a value as checked when a test
here reads it with `design_value("name")`.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def design_value(name: str) -> int | bool:
    found = []
    for file in ("formal/model/design.yaml", "formal/model/values.yaml"):
        units = yaml.safe_load((ROOT / file).read_text(encoding="utf-8"))["units"]
        found += [unit[name] for unit in units.values() if name in unit]
    [value] = found
    return value


def test_the_backup_script_runs_on_the_designed_schedule() -> None:
    shown = subprocess.run(
        ["bash", "scripts/backup_and_verify.sh", "show-policy"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    policy = dict(line.split("=") for line in shown.split())
    assert int(policy["PROD_BACKUP_INTERVAL_HOURS"]) == design_value(
        "code_prod_backup_period_hours"
    )
    assert int(policy["PROD_BACKUP_MAX_RUN_HOURS"]) == design_value(
        "code_prod_backup_max_run_hours"
    )
    assert int(policy["NONPROD_BACKUP_INTERVAL_HOURS"]) == design_value(
        "code_nonprod_backup_period_hours"
    )
    assert int(policy["NONPROD_BACKUP_MAX_RUN_HOURS"]) == design_value(
        "code_nonprod_backup_max_run_hours"
    )


def test_the_alert_thresholds_are_the_designed_ones() -> None:
    alerts = yaml.safe_load((ROOT / "services/homer/alerts.yaml").read_text(encoding="utf-8"))
    assert alerts["DAILY_BACKUP_STALE_ALERT_HOURS"] == design_value(
        "alert_daily_backup_stale_hours"
    )
    assert alerts["WEEKLY_BACKUP_STALE_ALERT_HOURS"] == design_value(
        "alert_weekly_backup_stale_hours"
    )
    assert alerts["WORM_RETENTION_DAYS"] == design_value("worm_retention_days")
