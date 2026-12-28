#!/usr/bin/env python3
"""Black-box probe of a deployed app slot: its own journey, then whether monitoring recorded it.

What may write comes from the release train model; the checks are `/app/journey.py` of the
image. Needs a route to the pool and INFRA3_SSH_USER:
`python -m lib.formal.probes.app_acceptance canary staging`
Exit 0 pass, 1 fail, 3 a check could not be taken, which is not a pass.
"""

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from lib.formal.extractors.release_train import RELEASE_TASKS, RELEASE_TRAIN_HOOKS
from lib.formal.parsers import strict_yaml_load

ROOT = Path(__file__).resolve().parents[3]
STORE = "sudo -n docker exec otlp-clickhouse clickhouse-client --user telemetry_reader"


def run(argv: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, timeout=240, check=False)


def on(ip: str, command: str) -> subprocess.CompletedProcess[str]:
    ssh = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
    return run([*ssh, f"{os.environ['INFRA3_SSH_USER']}@{ip}", command])


def slot_of(app: str, env: str) -> tuple[dict, str, str]:
    """The slot, its machine's address and the telemetry store's address, as `env` runs them."""
    text = (ROOT / "names.json").read_text(encoding="utf-8")
    if env == "production":  # production runs the pinned commit, which may name things differently
        pin = json.loads((ROOT / "production.json").read_text(encoding="utf-8"))["iac"]
        text = run(["git", "-C", str(ROOT), "show", f"{pin}:names.json"]).stdout
    names = json.loads(text)
    facts = strict_yaml_load((ROOT / "facts.yaml").read_text(encoding="utf-8"), "facts.yaml", [])
    slot, machines = names["instances"][f"{app}:{env}"], facts["machines"]
    return slot, machines[slot["machine"]]["ip"], machines[names["shared"]["otlp"]["at"]]["ip"]


def stored(ip: str, table: str, trace_id: str) -> int:
    done = on(ip, f"{STORE} -q \"SELECT count() FROM {table} WHERE trace_id = '{trace_id}'\"")
    if done.returncode != 0:
        raise ValueError((done.stderr.strip() or "the query failed").splitlines()[0])
    return int(done.stdout.strip())


def probe(app: str, env: str) -> int:
    tasks = RELEASE_TRAIN_HOOKS[(env, "deploy", "post")]
    writes = any(RELEASE_TASKS[task].writes for task in tasks)
    slot, host_ip, store_ip = slot_of(app, env)
    print(f"{app} {env}: {', '.join(tasks)} ({'writes' if writes else 'read-only'})")

    pin, url = f"{slot['domain']}:443:{host_ip}", f"https://{slot['domain']}/health"
    curl = ["curl", "-sk", "-m", "15", "-o", "/dev/null", "-w", "%{http_code}", "--resolve", pin]
    status = run([*curl, url]).stdout.strip()
    print(f"{'PASS' if status == '200' else 'FAIL'} health through the host's proxy: HTTP {status}")

    journey = (
        f"sudo -n docker exec {slot['container']} python /app/journey.py http://127.0.0.1:8000"
    )
    done = on(host_ip, journey + ("" if writes else " --read-only"))
    try:
        report = json.loads(done.stdout.strip().splitlines()[-1])
        trace_id, steps = str(report["trace_id"]), report["steps"]
        if not re.fullmatch(r"[0-9a-f]{32}", trace_id):  # it goes into a command on another host
            raise ValueError("unusable trace id")
    except (IndexError, KeyError, TypeError, ValueError):
        print(f"CANNOT TELL journey: {(done.stderr.strip() or 'no report').splitlines()[-1]}")
        return 3 if status in ("200", "000") else 1
    for step in steps:
        print(f"{'PASS' if step['ok'] else 'FAIL'} {step['name']}: {step.get('detail', '')}")
    failed = status != "200" or not report["ok"] or done.returncode != 0

    try:
        for _ in range(18):  # the collector batches: give the run ninety seconds to arrive
            spans = stored(store_ip, "signoz_traces.signoz_index_v3", trace_id)
            logs = stored(store_ip, "signoz_logs.logs_v2", trace_id)
            if spans and logs:
                break
            time.sleep(5)
    except (ValueError, subprocess.TimeoutExpired) as exc:
        print(f"CANNOT TELL monitoring: {exc}")
        return 1 if failed else 3
    recorded = bool(spans and logs)
    verdict = "PASS" if recorded else "FAIL"
    print(f"{verdict} monitoring: {spans} spans, {logs} log lines for trace {trace_id}")
    return 0 if recorded and not failed else 1


def main(argv: list[str]) -> int:
    app, env = argv
    try:
        return probe(app, env)
    except (KeyError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"CANNOT TELL: {exc!r}")  # no user, slot, address or pinned commit, or no answer
        return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
