"""Issue #464: while the telemetry store is down, the evaluator reports the store and no more."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.design_fakes import (
    alert_evaluator,
    cards_sent,
    faked_probes,
    healthy_report,
    home_machines,
)


def test_a_store_outage_neither_reports_a_vm_silent_nor_resolves_its_alert(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    runner = alert_evaluator(monkeypatch, tmp_path)
    sent = cards_sent(runner, monkeypatch)
    _, down = faked_probes(runner, monkeypatch)
    reports = {name: healthy_report(name) for name in home_machines()}
    monkeypatch.setattr(runner, "fetch_host_snapshots", lambda *a, **k: reports)

    monkeypatch.setenv("EXPECTED_GUARD_HOSTS", "extra00")

    def checks(count: int) -> list[str]:
        sent.clear()
        for _ in range(count):
            runner.run_cycle(state_file=tmp_path / "state", ledger_file=tmp_path / "ledger")
        return [title.removeprefix("[infra3] ") for _, title in sent]

    reports["prod00"]["disk_pct"] = 99
    assert checks(3) == ["P0: host/extra00", "P1: host/prod00"]
    # A host that leaves the list during the outage keeps its alert open too.
    monkeypatch.delenv("EXPECTED_GUARD_HOSTS")
    down.add("clickhouse-otlp")
    assert checks(3) == ["P0: clickhouse-otlp"]
    # The cycle reads no report during an outage; the evaluator holds an old one back too.
    old = {**healthy_report("prod00"), "generated_at_unix": 0}
    assert not runner.evaluate_host_faults(
        {"prod00": old},
        runner.DEFAULT_THRESHOLDS,
        now_ts=3600,
        expected_hosts=("prod00",),
        clickhouse_ok=False,
    )
