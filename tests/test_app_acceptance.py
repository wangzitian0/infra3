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


def _fake_public(
    monkeypatch: pytest.MonkeyPatch,
    rows: int = 2,
    points: int = 3,
    answer: Exception | None = None,
    ignores_filter: bool = False,
) -> dict:
    """The public mode with its two outsides replaced: the journey process and the query API."""
    seen: dict = {"queries": []}

    def run(argv: list[str], env: dict[str, str] | None = None):
        seen["argv"], seen["env"] = argv, env
        return subprocess.CompletedProcess(argv, 0, json.dumps(REPORT) + "\n", "")

    def query_store(url: str, headers: dict[str, str], body: dict) -> dict:
        if answer is not None:
            raise answer
        spec = body["compositeQuery"]["queries"][0]["spec"]
        seen["queries"].append((url, headers, spec))
        asked = spec["filter"]["expression"]
        mine = ignores_filter or REPORT["trace_id"] in asked or "infra3-canary-" in asked
        series = [{"values": [{}] * points}] if points and mine else []
        result = {"rows": [{}] * rows} if rows and mine else {"rows": None}
        if spec["signal"] == "metrics":
            result = {"aggregations": [{"series": series}]}
        return {"data": {"data": {"results": [result]}}}

    names = {"shared": {"otlp": {"public_label": "monitor"}}}
    slot = {"domain": "app.example.invalid"}
    monkeypatch.setattr(acceptance, "run", run)
    monkeypatch.setattr(acceptance, "query_store", query_store)
    monkeypatch.setattr(acceptance, "slot_of", lambda app, env: (slot, "", "", ""))
    monkeypatch.setattr(acceptance, "names_of", lambda env: names)
    monkeypatch.setattr(acceptance, "inventory", lambda: {"domain": "example.invalid"})
    monkeypatch.setattr(acceptance.time, "sleep", lambda seconds: None)
    monkeypatch.setenv("CF_ACCESS_CLIENT_ID", "gate-id")
    monkeypatch.setenv("CF_ACCESS_CLIENT_SECRET", "gate-secret")
    monkeypatch.setenv("SIGNOZ_API_KEY", "store-key")
    return seen


def _public(env: str) -> int:
    return acceptance.main(["canary", env, "--public", "journey.py"])


@pytest.mark.parametrize(("env", "read_only"), [("staging", False), ("production", True)])
def test_the_public_run_goes_through_the_links_and_writes_only_where_the_model_does(
    monkeypatch: pytest.MonkeyPatch, env: str, read_only: bool
) -> None:
    seen = _fake_public(monkeypatch)
    assert _public(env) == 0
    assert seen["argv"][1:4] == [
        "journey.py",
        "https://app.example.invalid",
        "--no-presigned-fetch",
    ]
    assert ("--read-only" in seen["argv"]) is read_only
    url, headers, _ = seen["queries"][0]
    assert url == "https://monitor.example.invalid/api/v5/query_range"
    assert headers["SIGNOZ-API-KEY"] == "store-key"
    assert headers["CF-Access-Client-Secret"] == "gate-secret"
    signals = [spec["signal"] for _, _, spec in seen["queries"]]
    once = ["traces", "logs"] if read_only else ["traces", "logs", "metrics"]
    assert signals == once * 2  # the run's reads, then the same for a run that does not exist


def test_the_journey_gets_the_gate_headers_and_no_store_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = _fake_public(monkeypatch)
    assert _public("staging") == 0
    assert json.loads(seen["env"]["JOURNEY_HEADERS"])["CF-Access-Client-Id"] == "gate-id"
    assert not {"SIGNOZ_API_KEY", "CF_ACCESS_CLIENT_SECRET"} & set(seen["env"])


@pytest.mark.parametrize(("rows", "points"), [(0, 3), (2, 0)])
def test_a_run_that_the_query_api_does_not_show_fails(
    monkeypatch: pytest.MonkeyPatch, rows: int, points: int
) -> None:
    _fake_public(monkeypatch, rows=rows, points=points)
    assert _public("staging") == 1


def test_a_query_api_that_ignores_the_filter_is_not_a_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_public(monkeypatch, ignores_filter=True)
    assert _public("staging") == 3


def test_an_unreadable_query_api_is_not_a_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_public(monkeypatch, answer=ValueError("the monitoring API answered HTTP 401"))
    assert _public("staging") == 3


@pytest.mark.parametrize("name", ["CF_ACCESS_CLIENT_ID", "SIGNOZ_API_KEY"])
def test_a_missing_credential_is_not_a_pass(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    _fake_public(monkeypatch)
    monkeypatch.delenv(name)
    assert _public("staging") == 3


def test_a_refused_credential_is_not_repeated_in_the_message() -> None:
    with pytest.raises(ValueError) as refused:
        acceptance.query_store("https://127.0.0.1:1/q", {"SIGNOZ-API-KEY": "store-key\n"}, {})
    assert "store-key" not in str(refused.value)
    assert refused.value.__suppress_context__

