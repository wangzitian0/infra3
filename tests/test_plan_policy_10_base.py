"""The one number the 10-base policy holds itself; `test_plan_policy.py` judges its rules."""

from __future__ import annotations

import re
from pathlib import Path

from formal.engine.derivation import derived_operation_bound_sec
from formal.engine.priors import load_priors

ROOT = Path(__file__).resolve().parents[1]
WATCHDOG = ROOT / ".github" / "actions" / "iac" / "policy" / "stack" / "10-base" / "watchdog.rego"


def test_the_detection_budget_is_the_one_of_the_older_check() -> None:
    """Deleted with the older check: the policy is then the only place that says the budget."""
    operations = load_priors()["measured_baselines"]["operations"]
    (budget,) = re.findall(r"^detect_budget_sec := (\d+)$", WATCHDOG.read_text("utf-8"), re.M)
    assert int(budget) == derived_operation_bound_sec(
        operations["operator_config_error_recovery"]
    ) - derived_operation_bound_sec(operations["human_async_interception"])
