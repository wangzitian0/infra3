"""The downtime estimates of R-003 are the planned ones."""

from __future__ import annotations

import yaml

from tests.design_fakes import ROOT
from tests.test_design_values import design_value


def _priors() -> dict:
    return yaml.safe_load((ROOT / "formal/pinned/priors.yaml").read_text(encoding="utf-8"))


def _outage_hundredths(entry: dict) -> int:
    """Hours a year, in hundredths: what was read of a year, else what was expected."""
    override = entry.get("observed_override_c_hr")
    return int(override) if override is not None else int(entry["expected_c_hr"])


def test_the_yearly_downtime_estimate_is_the_sum_of_the_planned_outages() -> None:
    hundredths = sum(_outage_hundredths(item) for item in _priors()["outage_priors"])

    assert hundredths / 100 == design_value("planned_yearly_downtime_hours")


def test_the_long_fiber_cut_is_the_planned_one() -> None:
    hundredths = _priors()["sla"]["black_swan_fiber_cut_c_hr"]

    assert hundredths / 100 == design_value("planned_long_fiber_cut_hours")
