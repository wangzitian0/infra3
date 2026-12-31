"""The post-deploy run of an app slot: what may write, and what counts as a pass."""

from __future__ import annotations

import http.server
import json
import subprocess
import threading

import pytest

from lib.probes import app_acceptance as acceptance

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
    assert journey.endswith(" --read-only" if read_only else " --summary")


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
    ignores: str = "",
    declared: tuple = ("canary:staging", "canary:production", "otlp"),
    bare: str = "",
    version: str = "4.0.0",
    sdk_version: str | None = None,
    stamp: int = 10**15,
    apps: dict | None = None,
) -> dict:
    """The public mode with its two outsides replaced: the journey process and the query API."""
    seen: dict = {"queries": []}

    def run(argv: list[str], env: dict[str, str] | None = None, timeout: int = 240):
        seen["argv"], seen["env"], seen["timeout"] = argv, env, timeout
        return subprocess.CompletedProcess(argv, 0, json.dumps(REPORT) + "\n", "")

    def query_store(url: str, headers: dict[str, str], body: dict) -> dict:
        if answer is not None:
            raise answer
        spec = body["compositeQuery"]["queries"][0]["spec"]
        seen["queries"].append((url, headers, spec))
        asked = spec["filter"]["expression"]
        # The store holds this run's telemetry only; `ignores` names the filter term it drops.
        trace_ok = ignores in ("trace", "all") or "trace_id" not in asked
        trace_ok = trace_ok or REPORT["trace_id"] in asked
        service_ok = ignores in ("service", "all") or "infra3-canary-" in asked
        mine = trace_ok and service_ok
        series = [{"values": [{"timestamp": stamp}] * points}] if points and mine else []
        result = {"rows": [{}] * rows} if rows and mine else {"rows": None}
        if spec["signal"] == "metrics":
            result = {"aggregations": [{"series": series}]}
        return {"data": {"data": {"results": [result]}}}

    names = {"shared": {"otlp": {"public_host": "monitor.example.invalid"}}}
    slot = {"domain": "app.example.invalid"}
    monkeypatch.setattr(acceptance, "run", run)
    monkeypatch.setattr(acceptance, "query_store", query_store)
    monkeypatch.setattr(acceptance, "slot_of", lambda app, env: (slot, "", "", ""))
    monkeypatch.setattr(acceptance, "names_of", lambda env: names)
    facts = {
        "domain": "example.invalid",
        "public_routes": list(declared),
        "apps": (
            apps
            if apps is not None
            else {"canary": {"repo": "infra2-sdk", "accept": {"metric": "canary.todo.operations"}}}
        ),
    }
    monkeypatch.setattr(acceptance, "facts_of", lambda env: facts)
    monkeypatch.setattr(acceptance, "gated", lambda url: not (bare and bare in url))
    def released(app: str, env: str) -> str:
        seen["slot_env"] = env
        return "v4.0.0"

    def health_of(url: str, gate: dict[str, str]) -> dict:
        seen["health"] = url
        says = {"version": f"v{version}", "sdk_version": sdk_version or version}
        return says | {"environment": seen["slot_env"], "domain": slot["domain"]}

    monkeypatch.setattr(acceptance, "released", released)
    monkeypatch.setattr(acceptance, "health_of", health_of)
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
    assert seen["argv"][-1] == ("--read-only" if read_only else "--summary")
    url, headers, _ = seen["queries"][0]
    assert url == "https://monitor.example.invalid/api/v5/query_range"
    assert headers["SIGNOZ-API-KEY"] == "store-key"
    assert headers["CF-Access-Client-Secret"] == "gate-secret"
    signals = [spec["signal"] for _, _, spec in seen["queries"]]
    once = ["traces", "logs"] if read_only else ["traces", "logs", "metrics"]
    # The run's reads, then another trace of this service, then this trace of another service.
    assert signals == once + ["traces", "logs"] + once


def test_the_journey_gets_the_gate_headers_and_no_store_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = _fake_public(monkeypatch)
    monkeypatch.setenv("SOME_OTHER_TOKEN", "unrelated")
    assert _public("staging") == 0
    assert json.loads(seen["env"]["JOURNEY_HEADERS"])["CF-Access-Client-Id"] == "gate-id"
    assert set(seen["env"]) <= {*acceptance.CHILD_ENV, "JOURNEY_HEADERS"}
    of_run = [spec["filter"]["expression"] for _, _, spec in seen["queries"][:2]]
    assert all("service.name = 'infra3-canary-staging'" in one for one in of_run)


@pytest.mark.parametrize("bare", ["app.example.invalid", "monitor.example.invalid"])
def test_nothing_secret_goes_to_a_host_without_the_access_gate(
    monkeypatch: pytest.MonkeyPatch, bare: str
) -> None:
    seen = _fake_public(monkeypatch, bare=bare)
    assert _public("staging") == 3
    assert "health" not in seen and "argv" not in seen and not seen["queries"]


@pytest.mark.parametrize("declared", [(), ("canary:staging",), ("otlp",)])
def test_a_link_that_the_stack_does_not_declare_is_not_used(
    monkeypatch: pytest.MonkeyPatch, declared: tuple
) -> None:
    seen = _fake_public(monkeypatch, declared=declared)
    assert _public("staging") == 3
    assert "health" not in seen and "argv" not in seen and not seen["queries"]


def test_another_release_behind_the_link_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _fake_public(monkeypatch, version="3.9.9")
    assert _public("staging") == 1
    assert "argv" not in seen


def test_counter_points_from_before_the_run_do_not_count(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_public(monkeypatch, stamp=1)
    assert _public("staging") == 1


@pytest.mark.parametrize(("rows", "points"), [(0, 3), (2, 0)])
def test_a_run_that_the_query_api_does_not_show_fails(
    monkeypatch: pytest.MonkeyPatch, rows: int, points: int
) -> None:
    _fake_public(monkeypatch, rows=rows, points=points)
    assert _public("staging") == 1


@pytest.mark.parametrize("env", ["staging", "production"])  # production has no counter read
@pytest.mark.parametrize("ignores", ["trace", "service", "all"])
def test_a_query_api_that_drops_a_filter_term_is_not_a_pass(
    monkeypatch: pytest.MonkeyPatch, ignores: str, env: str
) -> None:
    _fake_public(monkeypatch, ignores=ignores)
    assert _public(env) == 3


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



@pytest.mark.parametrize(
    ("status", "location", "answer"),
    [
        (302, "https://team.cloudflareaccess.com/cdn-cgi/access/login", True),
        (302, "https://login.example.invalid/", False),
        (200, "", False),
        (404, "", False),
    ],
)
def test_only_an_access_login_counts_as_a_gate(status: int, location: str, answer: bool) -> None:
    class Host(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(status)
            if location:
                self.send_header("Location", location)
            self.end_headers()

        def log_message(self, *_a: object) -> None:
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Host)
    threading.Thread(target=server.handle_request, daemon=True).start()
    try:
        assert acceptance.gated(f"http://127.0.0.1:{server.server_address[1]}/") is answer
    finally:
        server.server_close()


def test_the_release_that_a_slot_should_run_is_read_from_its_pin() -> None:
    pins = json.loads((acceptance.ROOT / "production.json").read_text(encoding="utf-8"))
    assert acceptance.released("canary", "production") == pins["apps"]["canary"]["version"]
    staging = acceptance.released("canary", "staging")
    compose = (acceptance.ROOT / "services" / "canary" / "compose.yaml").read_text(encoding="utf-8")
    assert f"infra2-canary-todo:{staging}@sha256:" in compose


def test_non_sdk_app_without_metric_skips_sdk_version_and_metric(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen = _fake_public(
        monkeypatch,
        sdk_version="0.0.1",
        apps={"canary": {"repo": "other-app", "accept": {}}},
    )
    assert _public("staging") == 0
    out = capsys.readouterr().out
    assert "NOT CHECKED metric" in out
    assert [spec["signal"] for _, _, spec in seen["queries"]] == [
        "traces",
        "logs",
        "traces",
        "logs",
        "traces",
        "logs",
    ]


def test_production_rollback_pin_without_accept_still_accepts_canary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = _fake_public(monkeypatch, apps={"canary": {"repo": "infra2-sdk"}})
    assert _public("production") == 0
    assert [spec["signal"] for _, _, spec in seen["queries"]] == [
        "traces",
        "logs",
        "traces",
        "logs",
        "traces",
        "logs",
    ]


@pytest.mark.parametrize(
    ("env", "mode", "rc", "stdout", "expected"),
    [
        ("staging", "--summary", 0, "PASS component configuration: ok\n", 0),
        ("production", "--read-only", 0, "PASS component configuration: ok\n", 0),
        ("staging", "--summary", 1, "FAIL component model call: err\n", 1),
        ("staging", "--summary", 3, "CANNOT TELL component trace: unreadable\n", 3),
        ("staging", "--summary", 0, "", 3),
        ("staging", "--summary", 0, "PASS component ok\nFAIL component bad\n", 1),
        ("staging", "--summary", 0, "PASS component ok\nCANNOT TELL component x\n", 3),
    ],
)
def test_public_probe_runs_check_py_when_image_provides_it(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    env: str,
    mode: str,
    rc: int,
    stdout: str,
    expected: int,
) -> None:
    _fake_public(monkeypatch)
    captured: dict = {}

    def fake_run(argv: list[str], env: dict[str, str] | None = None, timeout: int = 240):
        captured["argv"], captured["env"], captured["timeout"] = argv, env, timeout
        return subprocess.CompletedProcess(argv, rc, stdout, "")

    monkeypatch.setattr(acceptance, "run", fake_run)
    monkeypatch.setattr(
        acceptance, "image_with_check", lambda app, e, j: "ghcr.io/example/canary@sha256:abc"
    )
    assert _public(env) == expected
    out = capsys.readouterr().out
    assert captured["argv"][-4:] == [
        "/app/check.py",
        "https://app.example.invalid",
        "--no-presigned-fetch",
        mode,
    ]
    assert captured["timeout"] == 420
    assert captured["env"]["ENVIRONMENT"] == env
    assert captured["env"]["CHECK_SIGNOZ_URL"] == "https://monitor.example.invalid"
    assert captured["env"]["CHECK_SIGNOZ_API_KEY"] == "store-key"
    assert captured["env"]["CHECK_SERVICE_NAME"] == f"infra3-canary-{env}"
    assert json.loads(captured["env"]["CHECK_SIGNOZ_HEADERS"])["CF-Access-Client-Id"] == "gate-id"
    if stdout:
        assert stdout.strip() in out
    elif expected == 3:
        assert "CANNOT TELL check" in out
