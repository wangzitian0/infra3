#!/usr/bin/env python3
"""Black-box probe of a deployed app slot: its own journey, then whether monitoring recorded it.

Recorded means spans and log lines of the run's trace. A run that writes also needs a sample of the
app's action counter and a product event of its trace: proof that each pipe carries. That every
action is instrumented is proven where the app is built (infra2-sdk canary/todo/stack_check.py).
A run that writes also asks for the weekly report, so it fails when the slot's model does not
answer. A read-only run calls no model.

What may write comes from `lib/release_tasks.py`; the checks are `/app/journey.py` of the
image. Needs a route to the pool and INFRA3_SSH_USER:
`python -m lib.probes.app_acceptance canary staging`

With `--public <journey.py>` it uses only the links that users and the monitoring UI use, from
anywhere. It first proves that both links are declared and answer through Cloudflare Access, so
no credential goes to another host, and that the app there runs the release of this slot. Then it
runs the journey of the given script and reads the run's telemetry from the monitoring query API.
Needs CF_ACCESS_CLIENT_ID, CF_ACCESS_CLIENT_SECRET and SIGNOZ_API_KEY (a viewer key). Product
events have no public query, so they are not part of this mode: its verdict says so.
Exit 0 pass, 1 fail, 3 a check could not be taken, which is not a pass.
"""

import http.client
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from lib.release_tasks import RELEASE_TASKS, RELEASE_TRAIN_HOOKS
from lib.strict_yaml import strict_yaml_load

ROOT = Path(__file__).resolve().parents[2]
STORE = "sudo -n docker exec otlp-clickhouse clickhouse-client --user telemetry_reader"
# The analytics store has one user. Its password stays inside the container and the read is held
# to reading.
ANALYTICS = (
    "sudo -n docker exec -i analytics-ch sh -c '. /secrets/app.env && exec clickhouse-client"
    " --readonly 1 --user default"
    ' --password "${ANALYTICS_CLICKHOUSE_PASSWORD:-$CLICKHOUSE_PASSWORD}"'
    "'"
)
# The counter fallback for production pins that predate apps.<app>.accept in facts.yaml.
_LEGACY_CANARY_METRIC = "canary.todo.operations"
ACCESS = ("CF_ACCESS_CLIENT_ID", "CF_ACCESS_CLIENT_SECRET")
STORE_KEY = "SIGNOZ_API_KEY"
CHILD_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "SSL_CERT_FILE", "HTTPS_PROXY", "NO_PROXY")


def run(
    argv: list[str], env: dict[str, str] | None = None, timeout: int = 240
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv, capture_output=True, text=True, timeout=timeout, check=False, env=env
    )


def on(ip: str, command: str) -> subprocess.CompletedProcess[str]:
    ssh = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
    return run([*ssh, f"{os.environ['INFRA3_SSH_USER']}@{ip}", command])


def as_run(env: str, path: str) -> str:
    """A file as `env` runs it: production runs the pinned commit, which may differ."""
    if env != "production":
        return (ROOT / path).read_text(encoding="utf-8")
    pin = json.loads((ROOT / "production.json").read_text(encoding="utf-8"))["iac"]
    return run(["git", "-C", str(ROOT), "show", f"{pin}:{path}"]).stdout


def names_of(env: str) -> dict:
    return json.loads(as_run(env, "names.json"))


def facts_of(env: str) -> dict:
    return strict_yaml_load(as_run(env, "facts.yaml"), "facts.yaml", [])


def released(app: str, env: str) -> str:
    """The app version that `env` should run: production.json pins it, staging runs the compose."""
    if env == "production":
        pins = json.loads((ROOT / "production.json").read_text(encoding="utf-8"))["apps"]
        return str(pins[app]["version"])
    compose = (ROOT / "services" / app / "compose.yaml").read_text(encoding="utf-8")
    tags = set(re.findall(r"image:[^\n]*:(v\d+\.\d+\.\d+)@sha256:", compose))
    if len(tags) != 1:
        raise ValueError(f"services/{app}/compose.yaml names {len(tags)} release tags, not one")
    return tags.pop()


def inventory() -> dict:
    return strict_yaml_load((ROOT / "facts.yaml").read_text(encoding="utf-8"), "facts.yaml", [])


def slot_of(app: str, env: str) -> tuple[dict, str, str, str]:
    """The slot and the addresses of its machine and of the two stores, as `env` runs them."""
    names, facts = names_of(env), inventory()
    slot, machines = names["instances"][f"{app}:{env}"], facts["machines"]
    otlp, analytics = (machines[names["shared"][s]["at"]]["ip"] for s in ("otlp", "analytics"))
    return slot, machines[slot["machine"]]["ip"], otlp, analytics


def number(ip: str, command: str) -> int:
    done = on(ip, command)
    if done.returncode != 0:
        raise ValueError((done.stderr.strip() or "the query failed").splitlines()[0])
    return int(done.stdout.strip())


def stored(ip: str, table: str, trace_id: str) -> int:
    return number(ip, f"{STORE} -q \"SELECT count() FROM {table} WHERE trace_id = '{trace_id}'\"")


def _app_accept(app: str, env: str, facts: dict | None = None) -> tuple[bool, str | None]:
    """Return (is_infra2_sdk_app, optional_action_metric) from facts.yaml."""
    app_facts = ((facts if facts is not None else facts_of(env)).get("apps") or {}).get(app) or {}
    is_sdk = app_facts.get("repo") == "infra2-sdk"
    accept_cfg = app_facts.get("accept")
    # Rollback compatibility: pinned production commits may predate apps.canary.accept.
    if env == "production" and accept_cfg is None and app == "canary":
        accept_cfg = {"metric": _LEGACY_CANARY_METRIC}
    metric = accept_cfg.get("metric") if isinstance(accept_cfg, dict) else None
    return is_sdk, str(metric) if metric else None


def _slot_image_ref(app: str, env: str) -> str | None:
    """Resolve the pinned <repository>@<digest> image ref for app in env."""
    compose_path = ROOT / "services" / app / "compose.yaml"
    if not compose_path.is_file():
        return None
    compose = strict_yaml_load(compose_path.read_text(encoding="utf-8"), compose_path.name, [])
    raw_img = str(((compose.get("services") or {}).get("app") or {}).get("image") or "")
    if "@" not in raw_img:
        return None
    ref, digest = raw_img.split("@", 1)
    if env == "production":
        pins = json.loads((ROOT / "production.json").read_text(encoding="utf-8"))["apps"]
        digest = str(pins[app]["images"]["app"])
    repository = ref.rsplit(":", 1)[0]
    return f"{repository}@{digest}"


def image_with_check(app: str, env: str, journey: str) -> str | None:
    """Return the image ref if `journey` wraps a container image carrying /app/check.py."""
    journey_path = Path(journey)
    if not journey_path.is_file():
        return None
    text = journey_path.read_text(encoding="utf-8")
    if "docker" not in text or "/app/journey.py" not in text:
        return None
    image = _slot_image_ref(app, env)
    if not image or image not in text:
        return None
    probe_cmd = [
        "docker",
        "run",
        "--rm",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--network",
        "none",
        "--entrypoint",
        "python",
        image,
        "-c",
        "import os, sys; sys.exit(0 if os.path.isfile('/app/check.py') else 1)",
    ]
    return image if run(probe_cmd).returncode == 0 else None


def counted(ip: str, service: str, since_ms: int, metric_name: str) -> int:
    """Samples of the app's action counter that reached the store since `since_ms`. The counter is
    cumulative and sent again each minute: this shows that it arrives, not that it counted this
    run. The run's own actions are in its spans, log lines and product events."""
    named = f"WHERE metric_name = '{metric_name}'"
    of = f"resource_attrs['service.name'] = '{service}'"
    series = f"SELECT fingerprint FROM signoz_metrics.distributed_time_series_v4 {named} AND {of}"
    query = (
        f"SELECT count() FROM signoz_metrics.distributed_samples_v4 {named} "
        f"AND unix_milli >= {since_ms} AND fingerprint GLOBAL IN ({series})"
    )
    return number(ip, f'{STORE} -q "{query}"')


def events(ip: str, trace_id: str) -> int:
    """Product events that the app sent in the run's trace."""
    query = f"SELECT count() FROM openpanel.events WHERE properties['trace_id'] = '{trace_id}'"
    return number(ip, f'echo "{query}" | {ANALYTICS}')


def report_of(done: subprocess.CompletedProcess[str]) -> tuple[str, list, bool] | None:
    """The trace id, steps and verdict of the journey's one line, or None when it gave none."""
    try:
        report = json.loads(done.stdout.strip().splitlines()[-1])
        trace_id, steps = str(report["trace_id"]), report["steps"]
        if not re.fullmatch(r"[0-9a-f]{32}", trace_id):  # it goes into a query elsewhere
            raise ValueError("unusable trace id")
    except (IndexError, KeyError, TypeError, ValueError):
        print(f"CANNOT TELL journey: {(done.stderr.strip() or 'no report').splitlines()[-1]}")
        return None
    for step in steps:
        print(f"{'PASS' if step['ok'] else 'FAIL'} {step['name']}: {step.get('detail', '')}")
    return trace_id, steps, bool(report["ok"]) and done.returncode == 0


def arrived(reads: dict, trace_id: str, tries: int = 18) -> int:
    """0 when each read found something within `tries` times five seconds, 1 when not, 3 when
    unreadable."""
    seen = dict.fromkeys(reads, 0)
    try:
        for _ in range(tries):  # the collector batches: give the run time to arrive
            seen = {name: count or reads[name]() for name, count in seen.items()}
            if all(seen.values()):
                break
            time.sleep(5)
    except (ValueError, KeyError, IndexError, TypeError, subprocess.TimeoutExpired) as exc:
        print(f"CANNOT TELL monitoring: {exc!r}")
        return 3
    found = ", ".join(f"{count} {name}" for name, count in seen.items())
    print(f"{'PASS' if all(seen.values()) else 'FAIL'} monitoring of trace {trace_id}: {found}")
    return 0 if all(seen.values()) else 1


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_a):  # a login wall answers with its status, not its page
        return None


def gated(url: str) -> bool:
    """Whether Cloudflare Access answers an anonymous request here. Nothing secret goes to a host
    that does not: the name may still belong to another server."""
    request = urllib.request.Request(url, headers={"User-Agent": "infra3-acceptance"})
    try:
        with urllib.request.build_opener(_NoRedirect()).open(request, timeout=20):
            return False
    except urllib.error.HTTPError as exc:
        login = urllib.parse.urlsplit(exc.headers.get("Location", "")).hostname or ""
        exc.close()
        return exc.code == 302 and login.endswith(".cloudflareaccess.com")
    except (OSError, ValueError, http.client.HTTPException):
        return False


def health_of(url: str, gate: dict[str, str]) -> dict:
    request = urllib.request.Request(
        f"{url}/api/health", headers={**gate, "User-Agent": "infra3-acceptance"}
    )
    try:
        with urllib.request.build_opener(_NoRedirect()).open(request, timeout=30) as response:
            return dict(json.load(response))
    except urllib.error.HTTPError as exc:
        exc.close()
        raise ValueError(f"the app's health answered HTTP {exc.code}") from None
    except (OSError, ValueError, TypeError, http.client.HTTPException) as exc:
        raise ValueError(f"the app's health: {type(exc).__name__}") from None


def query_store(url: str, headers: dict[str, str], body: dict) -> dict:
    """One query to the monitoring API. Anything but a JSON answer is not a measurement."""
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        headers={**headers, "Content-Type": "application/json", "User-Agent": "infra3-acceptance"},
        method="POST",
    )
    try:
        with urllib.request.build_opener(_NoRedirect()).open(request, timeout=20) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        exc.close()
        raise ValueError(f"the monitoring API answered HTTP {exc.code}") from None
    # http.client names a header value it refuses in its message, and these hold secrets.
    except (OSError, ValueError, http.client.HTTPException) as exc:
        raise ValueError(f"the monitoring API: {type(exc).__name__}") from None


def found(url: str, headers: dict, since_ms: int, signal: str, filter_: str, **spec) -> int:
    """Rows, or for `metrics` points, that the store holds for this filter since `since_ms`. The
    store widens a metrics window to whole steps, so earlier points are dropped here."""
    query = {"name": "A", "signal": signal, "filter": {"expression": filter_}, **spec}
    body = {
        "start": since_ms,
        "end": int(time.time() * 1000) + 60_000,
        "requestType": "time_series" if signal == "metrics" else "raw",
        "compositeQuery": {"queries": [{"type": "builder_query", "spec": query}]},
    }
    result = query_store(url, headers, body)["data"]["data"]["results"][0]
    if signal != "metrics":
        return len(result["rows"] or [])
    series = [one for agg in result["aggregations"] or [] for one in agg["series"] or []]
    return sum(point["timestamp"] >= since_ms for one in series for point in one["values"])


def filtered(reads: dict) -> int:
    """0 when the reads for a run that does not exist find nothing. Without that, the store may
    have ignored the filter, and then what the run's reads found proves nothing."""
    try:
        stray = [name for name, read in reads.items() if read()]
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        print(f"CANNOT TELL monitoring control: {exc!r}")
        return 3
    if stray:
        names = ", ".join(stray)
        print(f"CANNOT TELL monitoring: {names} also found for a run that does not exist")
        return 3
    return 0


def journey_mode(writes: bool) -> str:
    """A run that may write also asks for the weekly report, so it calls the model."""
    return "--summary" if writes else "--read-only"


def public_probe(app: str, env: str, journey: str) -> int:
    tasks = RELEASE_TRAIN_HOOKS[(env, "deploy", "post")]
    writes = any(RELEASE_TASKS[task].writes for task in tasks)
    missing = [name for name in ACCESS if not os.environ.get(name)]
    if missing:
        print(f"CANNOT TELL: {', '.join(missing)} is not set")
        return 3
    slot = slot_of(app, env)[0]
    names, facts = names_of(env), facts_of(env)
    link = f"https://{slot['domain']}"
    store_host = names["shared"]["otlp"].get("public_host")
    if not store_host:
        print(f"CANNOT TELL: the {env} names declare no public host for the monitoring store")
        return 3
    store = f"https://{store_host}"
    closed = {f"{app}:{env}", "otlp"} - set(facts.get("public_routes") or ())
    if closed:
        print(f"CANNOT TELL: the {env} stack declares no public link for {sorted(closed)}")
        return 3
    bare = [url for url in (link, store) if not gated(url)]
    if bare:
        print(f"CANNOT TELL: no Access gate answers at {bare}; nothing was sent there")
        return 3
    print(f"{app} {env} via {link} ({'writes' if writes else 'read-only'})")

    gate = {
        "CF-Access-Client-Id": os.environ[ACCESS[0]],
        "CF-Access-Client-Secret": os.environ[ACCESS[1]],
    }
    is_sdk, metric_name = _app_accept(app, env, facts)
    version = released(app, env)
    release = health_of(link, gate)
    expected = {"version": version, "environment": env, "domain": slot["domain"]}
    if is_sdk:
        expected["sdk_version"] = version.lstrip("v")
    other = [
        f"{name}={release.get(name)!r}, not {value!r}"
        for name, value in expected.items()
        if release.get(name) != value
    ]
    if other:
        print(f"FAIL release: the app behind {link} says {'; '.join(other)}")
        return 1
    print(f"PASS release: {version} of {env} answers")

    service = f"infra3-{app}-{env}"
    check_image = image_with_check(app, env, journey)
    if check_image is not None:
        if not os.environ.get(STORE_KEY):
            print(f"CANNOT TELL monitoring: {STORE_KEY} is not set")
            return 3
        check_env = {
            **{k: os.environ[k] for k in CHILD_ENV if k in os.environ},
            "ENVIRONMENT": env,
            "JOURNEY_HEADERS": json.dumps(gate),
            "CHECK_SIGNOZ_URL": store,
            "CHECK_SIGNOZ_API_KEY": os.environ[STORE_KEY],
            "CHECK_SIGNOZ_HEADERS": json.dumps(gate),
            "CHECK_SERVICE_NAME": service,
        }
        cmd = [
            "docker",
            "run",
            "--rm",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--env",
            "ENVIRONMENT",
            "--env",
            "JOURNEY_HEADERS",
            "--env",
            "CHECK_SIGNOZ_URL",
            "--env",
            "CHECK_SIGNOZ_API_KEY",
            "--env",
            "CHECK_SIGNOZ_HEADERS",
            "--env",
            "CHECK_SERVICE_NAME",
            "--entrypoint",
            "python",
            check_image,
            "/app/check.py",
            link,
            "--no-presigned-fetch",
            journey_mode(writes),
        ]
        done = run(cmd, env=check_env, timeout=420)
        if done.stdout:
            print(done.stdout, end="")
        if done.stderr:
            print(done.stderr, end="", file=sys.stderr)
        lines = done.stdout.splitlines()
        if done.returncode != 0:
            return done.returncode
        if any(line.startswith("FAIL ") for line in lines):
            return 1
        if any(line.startswith("CANNOT TELL ") for line in lines):
            return 3
        if not any(line.startswith("PASS ") for line in lines):
            print("CANNOT TELL check: /app/check.py produced no PASS line")
            return 3
        if writes and not any("product event" in line for line in lines):
            print(
                "NOT CHECKED product events: no public query, so this verdict does not cover them"
            )
        return 0

    # The journey comes from the app's repository: it gets the gate headers and no other secret.
    child = {k: os.environ[k] for k in CHILD_ENV if k in os.environ}
    child["JOURNEY_HEADERS"] = json.dumps(gate)
    # The object store is inside the network: the app forwards the download.
    argv = [sys.executable, journey, link, "--no-presigned-fetch"]
    since_ms = int(time.time() * 1000)
    report = report_of(run(argv + [journey_mode(writes)], env=child))
    if report is None:
        return 3
    trace_id, _, passed = report

    if not os.environ.get(STORE_KEY):
        print(f"CANNOT TELL monitoring: {STORE_KEY} is not set")
        return 3 if passed else 1
    url = f"{store}/api/v5/query_range"
    headers = {**gate, "SIGNOZ-API-KEY": os.environ[STORE_KEY]}
    counter = {"metricName": metric_name, "timeAggregation": "increase"} if metric_name else None
    if counter is not None:
        counter["spaceAggregation"] = "sum"

    def of_trace(trace: str, service: str) -> dict:
        since = since_ms - 60_000  # the trace id already picks the run; the clocks may differ
        # The service ties the telemetry to this slot's web process, not its workers.
        of_run = f"service.name = '{service}' AND trace_id = '{trace}'"
        return {
            "spans": lambda: found(url, headers, since, "traces", of_run, limit=100),
            "log lines": lambda: found(url, headers, since, "logs", of_run, limit=100),
        }

    def of_counter(service: str) -> dict:
        if not writes or counter is None:
            return {}
        of_service = f"service.name = '{service}'"
        counted_after = lambda: found(  # noqa: E731
            url,
            headers,
            since_ms,
            "metrics",
            of_service,
            stepInterval=60,
            aggregations=[counter],
        )
        return {"counter points (any run)": counted_after}

    # A counter point needs a whole step after the run began, then the next export: 150 s.
    monitored = arrived(of_trace(trace_id, service) | of_counter(service), trace_id, tries=30)
    if monitored == 0:
        # One term of the filters is wrong at a time: a store that ignores either one still finds
        # something here, and then what the reads above found proves nothing.
        nobody = f"infra3-nobody-{secrets.token_hex(4)}"
        other_trace = of_trace(secrets.token_hex(16), service)
        other_service = of_trace(trace_id, nobody) | of_counter(nobody)
        wrong = {f"{name} of another trace": read for name, read in other_trace.items()}
        wrong |= {f"{name} of another service": read for name, read in other_service.items()}
        monitored = filtered(wrong)
    code = 1 if not passed or monitored == 1 else monitored
    if writes and counter is None:
        print("NOT CHECKED metric: no action metric declared in facts.yaml")
    if writes:
        print("NOT CHECKED product events: no public query, so this verdict does not cover them")
    return code


def probe(app: str, env: str) -> int:
    tasks = RELEASE_TRAIN_HOOKS[(env, "deploy", "post")]
    writes = any(RELEASE_TASKS[task].writes for task in tasks)
    slot, host_ip, store_ip, events_ip = slot_of(app, env)
    print(f"{app} {env}: {', '.join(tasks)} ({'writes' if writes else 'read-only'})")

    pin, url = f"{slot['domain']}:443:{host_ip}", f"https://{slot['domain']}/health"
    curl = ["curl", "-sk", "-m", "15", "-o", "/dev/null", "-w", "%{http_code}", "--resolve", pin]
    status = run([*curl, url]).stdout.strip()
    print(f"{'PASS' if status == '200' else 'FAIL'} health through the host's proxy: HTTP {status}")

    journey = (
        f"sudo -n docker exec {slot['container']} python /app/journey.py http://127.0.0.1:8000"
    )
    since_ms = int(time.time() * 1000)
    done = on(host_ip, f"{journey} {journey_mode(writes)}")
    report = report_of(done)
    if report is None:
        return 3 if status in ("200", "000") else 1
    trace_id, _, passed = report
    failed = status != "200" or not passed

    reads = {
        "spans": lambda: stored(store_ip, "signoz_traces.signoz_index_v3", trace_id),
        "log lines": lambda: stored(store_ip, "signoz_logs.logs_v2", trace_id),
    }
    if writes:  # a run that only reads takes no action, so it counts none and sends no event
        service = f"infra3-{app}-{env}"  # OTEL_SERVICE_NAME, as stacks/30-apps sets it
        _, metric_name = _app_accept(app, env)
        if metric_name:
            reads["counter samples (any run)"] = lambda: counted(
                store_ip, service, since_ms, metric_name
            )
        else:
            print("NOT CHECKED metric: no action metric declared in facts.yaml")
        reads["product events"] = lambda: events(events_ip, trace_id)
    monitored = arrived(reads, trace_id)
    return 1 if failed or monitored == 1 else monitored


def main(argv: list[str]) -> int:
    app, env, *options = argv
    try:
        if options:
            flag, journey = options
            if flag != "--public":
                raise ValueError(f"unknown option {flag}")
            return public_probe(app, env, journey)
        return probe(app, env)
    except (KeyError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"CANNOT TELL: {exc!r}")  # no user, slot, address or pinned commit, or no answer
        return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
