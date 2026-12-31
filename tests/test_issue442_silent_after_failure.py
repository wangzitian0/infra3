"""Issue #442: a monitor that goes silent is paged at once, whatever it reported before."""

from __future__ import annotations

from typing import Any

import pytest

from tests.design_fakes import outside_watchdog

PRELUDE = """
const failing = { schema: 2, environment: "production", name: monitor.name, ok: false,
  service_ok: false, failing_public_routes: [] };
const told = [];
const check = async (afterSec) => {
  clock += afterSec * 1000;
  await cron();
  told.push(pushed.splice(0).map((t) => t.match(/heartbeat_stale|pipeline_unhealthy/)?.[0]));
};
// Two checks in a row see the failure: the pipeline alert goes out.
const fail = async () => {
  await beat(failing); await check(0);
  await beat(failing); await check(60);
};
"""


def told_after(steps: str) -> list[Any]:
    """What the watchdog pushes at each check of these steps."""
    return outside_watchdog(f"{PRELUDE}\n{steps}\nconsole.log(JSON.stringify(told));")


def test_a_monitor_that_dies_after_a_failure_is_paged_at_the_next_check() -> None:
    told = told_after("await fail(); await check(300); await check(300);")
    assert told == [[], ["pipeline_unhealthy"], ["heartbeat_stale"], []]


def test_a_monitor_that_beats_once_and_dies_again_is_paged_again() -> None:
    # The ok beat closes the alert. No check runs before the monitor is silent again.
    told = told_after("await beat(); await check(300); await beat(); await check(300);")
    assert told == [["heartbeat_stale"], ["heartbeat_stale"]]


@pytest.mark.parametrize("between", ["failing", "{ ...failing, liveness: true }"])
def test_a_beat_that_is_not_healthy_also_ends_a_silence(between: str) -> None:
    # The alert stays open for want of a healthy beat, yet the next silence is a new one.
    steps = f"await beat(); await check(300); await beat({between}); await check(300);"
    told = told_after(f"{steps} await check(300);")
    assert told == [["heartbeat_stale"], ["heartbeat_stale"], []]


def test_a_pipeline_fault_that_flaps_between_two_checks_is_not_sent_again() -> None:
    told = told_after("await fail(); await beat(); await beat(failing); await check(60);")
    assert told == [[], ["pipeline_unhealthy"], []]
