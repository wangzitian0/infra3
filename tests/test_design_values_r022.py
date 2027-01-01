"""The job alerts and the health body of R-022, run from the source of each signal to its alert."""

from __future__ import annotations

import io
import json
import re
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import hcl2
import pytest
import yaml

from tests.design_fakes import (
    ROOT,
    alert_evaluator,
    healthy_report,
    home_machines,
    outside_watchdog,
    private_module,
)
from tests.test_design_values import design_value

PRODUCTION, STAGING = "canary-app-prefect", "canary-app-staging-prefect"
HOST_OF = {PRODUCTION: "prod00", STAGING: "ubuntu100"}
PRIVATE = "a private detail"


def run(name: str, state: str, due: int, start: int | None = None, end: int | None = None) -> dict:
    """A run as Prefect 3.9.9 returns it; the times are in minutes before now."""
    kind, _, label = state.partition("/")

    def at(minutes: int | None) -> str | None:
        when = datetime.now(UTC) - timedelta(minutes=minutes or 0)
        return None if minutes is None else when.replace(microsecond=0).isoformat()

    return {
        "id": f"id-{name}",
        "name": "brave-otter",
        "parameters": {"kind": name, "payload": {"note": PRIVATE}},
        "state": {"type": kind, "name": label or kind.title(), "message": PRIVATE},
        "expected_start_time": at(due),
        "start_time": at(start),
        "end_time": at(end),
    }


FAILED = [run("failed", "FAILED", 10, 10, 9), run("crashed", "CRASHED", 10, 10, 9)]
MISSED = [
    run("late", "SCHEDULED/Late", 20),
    run("stuck", "PENDING", 20),
    run("skipped", "CANCELLED/Skipped", 30, 10, 9),
    run("blocked", "CANCELLED", 10, 9, 9),  # the run before it still held the only slot
]
FINE = [
    run("done", "COMPLETED", 10, 10, 9),
    run("just-due", "SCHEDULED/Late", 1),
    run("running", "RUNNING", 90, 90),
    run("called-off", "CANCELLED", -30, 9, 9),
    run("stopped", "CANCELLED", 30, 30, 9),
]


def prefect(runs: list[dict], body: dict[str, Any]) -> list[dict]:
    """What POST /flow_runs/filter gives for the filters that the reader uses."""
    asked = body["flow_runs"]
    assert set(asked) <= {"state", "end_time", "expected_start_time", "start_time"}
    when = datetime.fromisoformat

    def fits(r: dict) -> bool:
        ended = "end_time" not in asked or (
            r["end_time"] and when(r["end_time"]) >= when(asked["end_time"]["after_"])
        )
        due = "expected_start_time" not in asked or (
            when(r["expected_start_time"]) <= when(asked["expected_start_time"]["before_"])
        )
        unstarted = "start_time" not in asked or r["start_time"] is None
        return bool(
            r["state"]["type"] in asked["state"]["type"]["any_"] and ended and due and unstarted
        )

    return [r for r in runs if fits(r)]


class Platform:
    """Two Prefect servers, the reader on each host, the log store and the evaluator."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
        self.runs: dict[str, list[dict] | None] = {PRODUCTION: [], STAGING: []}  # None: down
        self.store: dict[str, str] = {}
        self.cards: list[tuple[str, str]] = []
        self.chat_down = False
        self.state = tmp_path
        self.patch = monkeypatch
        servers = [f"{env}|{HOST_OF[s]}|{s}" for env, s in
                   (("production", PRODUCTION), ("staging", STAGING))]
        monkeypatch.setenv("EXPECTED_JOB_SERVERS", ",".join(servers))
        monkeypatch.setenv("OTLP_CLICKHOUSE_READER_PASSWORD", "p")
        self.evaluator = alert_evaluator(monkeypatch, tmp_path)
        monkeypatch.setattr(self.evaluator, "_http_req", self.query_the_store)
        monkeypatch.setattr(self.evaluator, "deliver_card", self.deliver)

    def query_the_store(self, url: str, **_: object) -> tuple[int, str]:
        query = self.evaluator.urllib.parse.unquote_plus(url)
        [service] = re.findall(r"'service.name'\] = '([^']+)'", query)
        [host] = re.findall(r"'host.name'\] = '([^']+)'", query)
        if service == "infra3-host-guard":
            body = json.dumps(healthy_report(host)) if host in home_machines() else ""
        else:
            body = self.store.get(host, "")
        return 200, json.dumps({"body": body}) if body else ""

    def deliver(self, cfg: dict, card: dict, *, env_name: str) -> None:
        if self.chat_down:
            raise RuntimeError("the chat is down")
        self.cards.append((env_name, json.dumps(card)))

    def report(self) -> None:
        """One run of the reader on each host."""
        reader = private_module("services/otlp/job_states.py", "job_states_under_test")
        for server, host in HOST_OF.items():

            def docker(*args: str, name: str = server) -> str:
                return name if args[0] == "ps" else '{"n": {"IPAddress": "192.0.2.1"}}'

            def urlopen(request: Any, timeout: int, server: str = server, host: str = host) -> Any:
                body = json.loads(request.data)
                if request.full_url == "http://store.invalid/v1/logs":
                    [logs] = body["resourceLogs"]
                    attributes = {a["key"]: a["value"] for a in logs["resource"]["attributes"]}
                    assert attributes["service.name"] == {"stringValue": "infra3-job-states"}
                    assert attributes["host.name"] == {"stringValue": host}
                    [record] = logs["scopeLogs"][0]["logRecords"]
                    self.store[host] = record["body"]["stringValue"]
                    return io.BytesIO()
                assert request.full_url == "http://192.0.2.1:4200/api/flow_runs/filter"
                if (runs := self.runs[server]) is None:
                    raise TimeoutError
                return io.BytesIO(json.dumps(prefect(runs, body)).encode())

            self.patch.setattr(reader, "docker", docker)
            self.patch.setattr(reader.urllib.request, "urlopen", urlopen)
            self.patch.setattr(reader.socket, "gethostname", lambda host=host: host)
            self.patch.setattr(sys, "argv", ["x", "--otlp-url", "http://store.invalid/v1/logs"])
            assert reader.main() == 0

    def check(self, times: int = 4) -> list[tuple[str, str]]:
        """What the evaluator sends in this many of its checks, as (chat, card)."""
        self.cards.clear()
        for _ in range(times):
            self.evaluator.run_cycle(self.state / "state", self.state / "ledger")
        return list(self.cards)


@pytest.fixture
def platform(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> Platform:
    return Platform(monkeypatch, tmp_path)


def test_a_failed_and_a_missed_job_are_told_once_and_a_sound_one_never(platform: Platform) -> None:
    platform.runs[PRODUCTION] = list(FINE)
    platform.report()
    assert not platform.check()

    platform.runs[PRODUCTION] = [*FINE, *FAILED, *MISSED]
    platform.report()
    told = platform.check()
    platform.report()
    again = platform.check()

    assert [chat for chat, _ in told] == ["production"]
    [(_, card)] = told
    wanted = [f"{r['parameters']['kind']} failed" for r in FAILED]
    wanted += [f"{r['parameters']['kind']} missed" for r in MISSED]
    alerts = all(w in card for w in wanted) and "6 job run(s)" in card and not again
    assert alerts is design_value("failed_and_late_jobs_raise_an_alert")
    assert PRIVATE not in card + "".join(platform.store.values())

    platform.runs[PRODUCTION].append(run("next", "FAILED", 3, 3, 2))
    platform.report()
    [(_, card)] = platform.check()
    assert "1 job run(s): next failed" in card


def test_a_job_of_staging_stays_off_the_production_chat(platform: Platform) -> None:
    platform.runs[STAGING] = [*FAILED]
    platform.report()
    platform.runs[STAGING] = None
    told = platform.check()
    platform.report()
    told += platform.check()

    assert [chat for chat, _ in told] == ["staging", "staging"]


def test_an_alert_that_did_not_get_out_is_sent_again(platform: Platform) -> None:
    platform.runs[PRODUCTION] = [*FAILED]
    platform.report()
    platform.chat_down = True
    assert not platform.check()
    platform.chat_down = False
    assert len(platform.check()) == 1


def no_report(platform: Platform) -> None:
    platform.store.pop("prod00")


def server_down(platform: Platform) -> None:
    platform.runs[PRODUCTION] = None
    platform.report()


def server_gone(platform: Platform) -> None:
    platform.store["prod00"] = json.dumps(
        {"generated_at_unix": int(time.time()), "host": "prod00", "servers": {}}
    )


def server_garbled(platform: Platform) -> None:
    platform.store["prod00"] = json.dumps(
        {"generated_at_unix": 1, "host": "prod00", "servers": {PRODUCTION: {"runs": [{}, 1]}}}
    )


@pytest.mark.parametrize("breaks", [no_report, server_down, server_gone, server_garbled])
def test_a_job_server_that_cannot_be_read_is_an_alert_and_recovers(
    platform: Platform, breaks: Callable[[Platform], None]
) -> None:
    platform.report()
    assert not platform.check()
    breaks(platform)
    [(chat, card)] = platform.check()
    assert chat == "production" and "Job states not read" in card
    state = json.loads((platform.state / "state").read_text("utf-8"))
    assert state["items"][f"jobs:{PRODUCTION}:unread"]["status"] == "UNKNOWN"

    platform.runs[PRODUCTION] = []
    platform.report()
    [(_, card)] = platform.check()
    assert "RESOLVED" in card


def test_the_hosts_read_the_jobs_every_5_minutes_and_the_evaluator_knows_which() -> None:
    tasks = yaml.safe_load((ROOT / "hosts/common/runtime_guards.yml").read_text("utf-8"))
    units = {
        t["ansible.builtin.copy"]["dest"].rsplit("/", 1)[1]: t["ansible.builtin.copy"]
        for t in tasks
        if "ansible.builtin.copy" in t
    }
    [minutes] = re.findall(
        r"^OnCalendar=\*:0/(\d+)$", units["infra3-job-states.timer"]["content"], re.M
    )
    assert int(minutes) == design_value("minutes_between_reads_of_the_job_states")
    assert units["infra3-job-states"]["src"].endswith("/services/otlp/job_states.py")
    for host in HOST_OF.values():
        [play] = yaml.safe_load((ROOT / f"hosts/{host}/playbook.yml").read_text("utf-8"))
        given = [t.get("vars", {}) for t in play["tasks"]]
        assert any(v.get("guard_job_states") is True for v in given), host

    with (ROOT / "stacks/20-platform/main.tf").open(encoding="utf-8") as file:
        [module] = hcl2.load(file)["module"]
    [stacks] = [m["compose_stacks"] for m in module.values()]
    handed = stacks["otlp"]["extra_env"]["EXPECTED_JOB_SERVERS"]
    assert handed == "${local.expected_job_servers}"
    compose = yaml.safe_load((ROOT / "services/otlp/compose.yaml").read_text("utf-8"))
    evaluator = compose["services"]["alert-bridge"]["environment"]
    assert evaluator["EXPECTED_JOB_SERVERS"] == "${EXPECTED_JOB_SERVERS:-}"


def health_page(body: str, declared: bool = True) -> dict[str, Any]:
    """Three checks of a production page that answers 200 with this body."""
    target = {"name": "app", "environment": "production", "severity": "P0", "statuses": [200],
              "url": "https://app.invalid/health", "gated": False, "health_body": declared}
    return outside_watchdog(f"""
fresh({{ WATCHDOG_TARGETS_JSON: {json.dumps(json.dumps([target]))} }});
const plain = globalThis.fetch;
globalThis.fetch = async (url, init) => String(url) === "https://app.invalid/health"
  ? new Response({json.dumps(body)}) : plain(url, init);
for (let turn = 0; turn < 3; turn++) {{ await beat(); await cron(); clock += 300000; }}
console.log(JSON.stringify({{ pushed, outages: shim.readCronMeta().outages || [] }}));
""")


def body(status: str, *checks: tuple[str, bool, bool]) -> str:
    listed = {n: {"ok": ok, "detail": "", "duration_ms": 1, "critical": c} for n, ok, c in checks}
    return json.dumps({"status": status, "checks": listed, "reasons": [], "verdicts": []})


def test_the_watchdog_reads_the_body_of_the_health_page() -> None:
    down = health_page(body("degraded", ("database", False, True), ("cache", True, False)))
    told = len(down["pushed"]) == 1 and "degraded(database)" in down["pushed"][0]
    assert told is design_value("the_watchdog_reads_the_body_of_the_health_page")
    assert len(down["outages"]) == 1

    well = health_page(body("healthy", ("database", True, True)))
    assert well == {"pushed": [], "outages": []}


def test_a_broken_part_that_is_not_critical_is_told_and_is_no_outage() -> None:
    seen = health_page(body("degraded", ("model", False, False)))
    assert len(seen["pushed"]) == 1 and not seen["outages"]


@pytest.mark.parametrize("text", ["", "<html>ok</html>", "null", "[]", '{"ok": true}'])
def test_a_body_that_cannot_be_read_is_a_fault_only_where_the_contract_is_declared(
    text: str,
) -> None:
    declared = health_page(text)
    assert len(declared["pushed"]) == 1 and "health_body_unreadable" in declared["pushed"][0]
    assert health_page(text, declared=False) == {"pushed": [], "outages": []}


def test_an_app_declares_the_contract_by_the_manifest_that_it_exports() -> None:
    with (ROOT / "stacks/10-base/watchdog.tf").open(encoding="utf-8") as file:
        [settings] = hcl2.load(file)["locals"]
    targets = str(settings["watchdog_route_targets_json"])
    assert "health_body" in targets and "/env.manifest.json" in targets
    assert (ROOT / "services/canary/env.manifest.json").is_file()
