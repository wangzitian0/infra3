"""The downtime estimates of R-003 are the planned ones."""

from __future__ import annotations

import yaml

from tests.design_fakes import ROOT
from tests.test_design_values import design_value


def _priors() -> dict:
    return yaml.safe_load((ROOT / "lib/pinned/priors.yaml").read_text(encoding="utf-8"))


def test_the_yearly_downtime_estimate_is_the_sum_of_the_planned_outages() -> None:
    # An observed figure replaces the expected one.
    outages = _priors()["outage_priors"]
    used = [(o.get("observed_override_c_hr"), o["expected_c_hr"]) for o in outages]
    hundredths = sum(expected if seen is None else seen for seen, expected in used)

    assert hundredths / 100 == design_value("planned_yearly_downtime_hours")


def test_the_long_fiber_cut_is_the_planned_one() -> None:
    hundredths = _priors()["sla"]["black_swan_fiber_cut_c_hr"]

    assert hundredths / 100 == design_value("planned_long_fiber_cut_hours")
