"""The post-deploy run of an app slot: what may write, and what counts as a pass."""

from __future__ import annotations

import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("app_acceptance", ROOT / "scripts/app_acceptance.py")
acceptance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acceptance)

REPORT = {"trace_id": "0" * 31 + "a", "ok": True, "steps": [{"name": "health", "ok": True}]}


def _fake(monkeypatch: pytest.MonkeyPatch, spans: int | None) -> list[str]:
    commands: list[str] = []

    def on(ip: str, command: str) -> subprocess.CompletedProcess[str]:
        commands.append(command)
        if "journey.py" in command:
            return subprocess.CompletedProcess([], 0, json.dumps(REPORT) + "\n", "")
        if spans is None:
            return subprocess.CompletedProcess([], 1, "", "Code: 516. Authentication failed")
        return subprocess.CompletedProcess([], 0, f"{spans}\n", "")

    slot = {"domain": "app.example.invalid", "container": "app-1", "machine": "m"}
    monkeypatch.setattr(acceptance, "on", on)
    monkeypatch.setattr(
        acceptance, "run", lambda argv: subprocess.CompletedProcess(argv, 0, "200", "")
    )
    monkeypatch.setattr(acceptance, "slot_of", lambda app, env: (slot, "192.0.2.1", "192.0.2.2"))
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


def test_a_run_that_monitoring_never_got_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake(monkeypatch, spans=0)
    assert acceptance.main(["canary", "staging"]) == 1


def test_a_store_that_cannot_be_read_is_not_a_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake(monkeypatch, spans=None)
    assert acceptance.main(["canary", "staging"]) == 3
