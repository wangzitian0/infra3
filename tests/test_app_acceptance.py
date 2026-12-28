"""The post-deploy run of an app slot: what may write, and what counts as a pass."""

from __future__ import annotations

import json
import subprocess

import pytest

from lib.formal.probes import app_acceptance as acceptance

REPORT = {"trace_id": "0" * 31 + "a", "ok": True, "steps": [{"name": "health", "ok": True}]}


def _fake(
    monkeypatch: pytest.MonkeyPatch,
    spans: int | None,
    logs: int = 2,
    report: dict = REPORT,
    samples: int = 4,
    events: int = 11,
) -> list[str]:
    commands: list[str] = []

    def on(ip: str, command: str) -> subprocess.CompletedProcess[str]:
        commands.append(command)
        if "journey.py" in command:
            return subprocess.CompletedProcess([], 0, json.dumps(report) + "\n", "")
        if spans is None:
            return subprocess.CompletedProcess([], 1, "", "Code: 516. Authentication failed")
        tables = {"logs_v2": logs, "samples_v4": samples, "openpanel.events": events}
        count = next((n for table, n in tables.items() if table in command), spans)
        return subprocess.CompletedProcess([], 0, f"{count}\n", "")

    slot = {"domain": "app.example.invalid", "container": "app-1", "machine": "m"}
    monkeypatch.setattr(acceptance, "on", on)
    monkeypatch.setattr(
        acceptance, "run", lambda argv: subprocess.CompletedProcess(argv, 0, "200", "")
    )
    addresses = (slot, "192.0.2.1", "192.0.2.2", "192.0.2.3")
    monkeypatch.setattr(acceptance, "slot_of", lambda app, env: addresses)
    monkeypatch.setattr(acceptance.time, "sleep", lambda seconds: None)
    return commands


@pytest.mark.parametrize(("env", "read_only"), [("staging", False), ("production", True)])
def test_only_the_slots_whose_model_tasks_write_are_written_to(
    monkeypatch: pytest.MonkeyPatch, env: str, read_only: bool
) -> None:
    commands = _fake(monkeypatch, spans=3)
    assert acceptance.main(["canary", env]) == 0
    journey = next(c for c in commands if "journey.py" in c)
    assert ("--read-only" in journey) is read_only


@pytest.mark.parametrize(("spans", "logs"), [(0, 2), (3, 0)])
def test_a_run_that_monitoring_got_only_in_part_fails(
    monkeypatch: pytest.MonkeyPatch, spans: int, logs: int
) -> None:
    _fake(monkeypatch, spans=spans, logs=logs)
    assert acceptance.main(["canary", "staging"]) == 1


@pytest.mark.parametrize(("samples", "events"), [(0, 11), (4, 0)])
def test_a_run_that_writes_needs_its_counter_and_its_product_events(
    monkeypatch: pytest.MonkeyPatch, samples: int, events: int
) -> None:
    _fake(monkeypatch, spans=3, samples=samples, events=events)
    assert acceptance.main(["canary", "staging"]) == 1


def test_a_run_that_only_reads_asks_for_neither(monkeypatch: pytest.MonkeyPatch) -> None:
    commands = _fake(monkeypatch, spans=3, samples=0, events=0)
    assert acceptance.main(["canary", "production"]) == 0
    assert not any("samples_v4" in c or "openpanel" in c for c in commands)


def test_a_store_that_cannot_be_read_is_not_a_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake(monkeypatch, spans=None)
    assert acceptance.main(["canary", "staging"]) == 3


def test_a_trace_id_that_is_not_hex_never_reaches_a_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    commands = _fake(monkeypatch, spans=3, report={**REPORT, "trace_id": "$(id)"})
    assert acceptance.main(["canary", "staging"]) == 3
    assert not any("clickhouse" in command for command in commands)
