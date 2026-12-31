"""Issue #433: an alert recovers on proof of health, and only on that."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from tests.design_fakes import alert_evaluator, cards_sent, healthy_report, home_machines

Reports = dict[str, dict[str, Any]]


def evaluator(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> tuple[ModuleType, Reports, Callable[[int], list[str]]]:
    """The evaluator, the VM reports it reads, and a runner of checks that returns their cards."""
    runner = alert_evaluator(monkeypatch, tmp_path)
    sent = cards_sent(runner, monkeypatch)
    reports = {name: healthy_report(name) for name in home_machines()}
    monkeypatch.setattr(runner, "fetch_host_snapshots", lambda *a, **k: reports)

    def checks(count: int) -> list[str]:
        sent.clear()
        for _ in range(count):
            runner.run_cycle(state_file=tmp_path / "state", ledger_file=tmp_path / "ledger")
        return [title.removeprefix("[infra3] ") for _, title in sent]

    return runner, reports, checks


def old(runner: ModuleType, report: dict[str, Any]) -> dict[str, Any]:
    return report | {"generated_at_unix": report["generated_at_unix"] - runner.HOST_STALE_SEC - 60}


def test_an_app_down_alert_recovers_once_and_the_next_outage_pages_again(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("EXPECTED_PROD_APP_CONTAINERS", "an-app")
    runner, reports, checks = evaluator(monkeypatch, tmp_path)
    up = healthy_report("prod00") | {"running_containers": ["an-app"]}

    def app_cards(report: dict[str, Any] | None, count: int) -> list[str]:
        if report is None:
            reports.pop("prod00", None)
        else:
            reports["prod00"] = report
        return [card for card in checks(count) if "app/an-app" in card]

    assert app_cards(healthy_report("prod00"), 3) == ["P0: app/an-app"]
    # No proof that the app is back: an unread list, no report, an old report. `docker ps` also
    # lists a restarting or unhealthy container, so a listed name is not proof either.
    for report in (
        up | {"running_containers": None},
        None,
        old(runner, up),
        up | {"unhealthy_containers": ["an-app"]},
        up | {"unhealthy_containers": None},
    ):
        assert app_cards(report, 3) == [], report
    assert app_cards(up, 1) == []
    assert app_cards(up, 4) == ["RESOLVED: app/an-app"]
    assert app_cards(healthy_report("prod00"), 3) == ["P0: app/an-app"]


def test_one_start_between_two_outages_resets_the_count(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("EXPECTED_PROD_APP_CONTAINERS", "an-app")
    _, reports, checks = evaluator(monkeypatch, tmp_path)
    cards: list[str] = []
    for running in ([], [], ["an-app"], [], []):
        reports["prod00"]["running_containers"] = running
        cards += checks(1)
    assert cards == []


def test_a_host_fault_is_not_resolved_without_a_fresh_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    runner, reports, checks = evaluator(monkeypatch, tmp_path)
    sound = healthy_report("prod00")

    def disk_alert_is_out() -> bool:
        items = json.loads((tmp_path / "state").read_text(encoding="utf-8"))["items"]
        return items["host:prod00:disk"]["active"]

    reports["prod00"] = sound | {"disk_pct": 99}
    assert checks(3) == ["P1: host/prod00"]
    del reports["prod00"]
    assert checks(3) == ["P0: host/prod00"]  # the VM is silent: its disk is not known to be well
    assert disk_alert_is_out()
    reports["prod00"] = old(runner, sound)
    assert checks(3) == []
    assert disk_alert_is_out()
    reports["prod00"] = sound
    assert checks(2) == ["RESOLVED: host/prod00"] * 2  # the disk and the silence
    assert not disk_alert_is_out()


def test_the_alerts_of_a_host_that_is_no_longer_expected_are_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _, _, checks = evaluator(monkeypatch, tmp_path)
    monkeypatch.setenv("EXPECTED_GUARD_HOSTS", "extra00")
    assert checks(3) == ["P0: host/extra00"]
    monkeypatch.delenv("EXPECTED_GUARD_HOSTS")
    assert checks(2) == ["RESOLVED: host/extra00"]


@pytest.mark.parametrize("between", ["restarting", "unread", "silent"])
def test_two_good_checks_apart_close_no_app_alert(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, between: str
) -> None:
    monkeypatch.setenv("EXPECTED_PROD_APP_CONTAINERS", "an-app")
    _, reports, checks = evaluator(monkeypatch, tmp_path)
    up = healthy_report("prod00") | {"running_containers": ["an-app"]}
    no_proof = {
        "restarting": up | {"unhealthy_containers": ["an-app"]},
        "unread": up | {"running_containers": None},
        "silent": None,
    }[between]

    def app_cards(*sequence: dict[str, Any] | None) -> list[str]:
        cards = []
        for report in sequence:
            reports.pop("prod00", None)
            if report is not None:
                reports["prod00"] = report
            cards += [card for card in checks(1) if "app/an-app" in card]
        return cards

    down = healthy_report("prod00")
    assert app_cards(down, down, down) == ["P0: app/an-app"]
    assert app_cards(up, no_proof, up, no_proof, up) == []
    assert app_cards(up) == ["RESOLVED: app/an-app"]
