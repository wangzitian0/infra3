#!/usr/bin/env python3
"""Report the failed and missed jobs of each Prefect server on this host (R-022).

Prefect listens on an internal container network that only its own host reaches, so each host reads
its own servers and sends the result with its health reports: no port opens, and no environment
reads another. services/otlp/alert_runner.py alerts on the report, and on a missing one.
"""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import time
import urllib.request
from datetime import UTC, datetime, timedelta
from typing import Any

LOOK_BACK = timedelta(hours=24)
# Prefect calls a run late after 15 s. A release restarts the worker, which takes longer.
LATE_AFTER = timedelta(minutes=5)


def run_queries(now: datetime) -> list[tuple[str, str, dict[str, Any]]]:
    """(what the runs are, sort, filter) for POST /flow_runs/filter."""
    since, due = (now - LOOK_BACK).isoformat(), (now - LATE_AFTER).isoformat()
    return [
        (
            "failed",
            "END_TIME_DESC",
            {"state": {"type": {"any_": ["FAILED", "CRASHED"]}}, "end_time": {"after_": since}},
        ),
        (
            "missed",
            "EXPECTED_START_TIME_DESC",
            {
                "state": {"type": {"any_": ["SCHEDULED", "PENDING"]}},
                "expected_start_time": {"before_": due},
                "start_time": {"is_null_": True},
            },
        ),
        (
            "missed",
            "END_TIME_DESC",
            {"state": {"type": {"any_": ["CANCELLED"]}}, "end_time": {"after_": since}},
        ),
    ]


def never_ran(run: dict[str, Any]) -> bool:
    """A cancelled run that was due and did no work: infra2-sdk skipped it as too late, or the run
    before it still held the only slot. Prefect gives such a run one time as its start and end."""
    if run["state"]["name"] == "Skipped":
        return True
    due, start, end = (
        datetime.fromisoformat(run[key])
        for key in ("expected_start_time", "start_time", "end_time")
    )
    return start == end and end >= due


def read_runs(api: str, now: datetime) -> list[dict[str, str]]:
    runs = []
    for what, sort, flow_runs in run_queries(now):
        request = urllib.request.Request(
            f"{api}/flow_runs/filter",
            data=json.dumps({"sort": sort, "limit": 100, "flow_runs": flow_runs}).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=5) as reply:
            found = json.load(reply)
        for run in found:
            if run["state"]["type"] != "CANCELLED" or never_ran(run):
                # The kind of job only: a payload or a state message can hold private data.
                job = str((run.get("parameters") or {}).get("kind") or run["name"])[:60]
                runs.append({"id": run["id"], "what": what, "job": job})
    return runs


def docker(*args: str) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, check=True, timeout=10)
    return done.stdout


def read_servers(now: datetime) -> dict[str, dict[str, Any]]:
    label = "label=com.docker.compose.service=prefect"
    servers: dict[str, dict[str, Any]] = {}
    for name in docker("ps", "-a", "--filter", label, "--format", "{{.Names}}").split():
        try:
            networks = json.loads(
                docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", name)
            )
            [address, *_] = [n["IPAddress"] for n in networks.values() if n["IPAddress"]]
            servers[name] = {"runs": read_runs(f"http://{address}:4200/api", now)}
        except Exception as exc:  # one server that cannot be read hides no other
            servers[name] = {"error": type(exc).__name__}
    return servers


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--otlp-url", required=True)
    args = parser.parse_args()
    host, now = socket.gethostname().split(".")[0], int(time.time())
    report = {
        "generated_at_unix": now,
        "host": host,
        "servers": read_servers(datetime.fromtimestamp(now, UTC)),
    }

    def attr(key: str, value: str) -> dict[str, Any]:
        return {"key": key, "value": {"stringValue": value}}

    record = {
        "timeUnixNano": str(now * 1_000_000_000),
        "severityText": "INFO",
        "body": {"stringValue": json.dumps(report, sort_keys=True)},
    }
    resource = {"attributes": [attr("service.name", "infra3-job-states"), attr("host.name", host)]}
    logs = [{"resource": resource, "scopeLogs": [{"logRecords": [record]}]}]
    request = urllib.request.Request(
        args.otlp_url,
        data=json.dumps({"resourceLogs": logs}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=5):
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
