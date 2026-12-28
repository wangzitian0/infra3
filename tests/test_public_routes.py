"""Public routes: the outside watchdog probes each one through its gate, and R-022 knows it."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from lib.formal.extractors.monitoring import (
    SOURCES_REL,
    _parse_watchdog_tf,
    extract_monitoring_and_watchdog_facts,
)
from lib.formal.parsers import strict_yaml_load

ROOT = Path(__file__).resolve().parents[1]
WATCHDOG_TF = ROOT / "stacks" / "10-base" / "watchdog.tf"


def test_the_worker_probes_listed_routes_beside_the_plain_ones_and_a_redirect_is_red() -> None:
    node = shutil.which("node")
    assert node is not None, "node runtime required for the Worker behavioral test"
    harness = f"""
import worker from {json.dumps((ROOT / "services" / "watchdog" / "worker.js").as_uri())};

const seen = [];
globalThis.fetch = async (url, opts = {{}}) => {{
  seen.push({{ url, redirect: opts.redirect, id: (opts.headers || {{}})["CF-Access-Client-Id"] }});
  return new Response("", {{ status: url.startsWith("https://app.") ? 302 : 200 }});
}};
const env = {{
  WATCHDOG_AUTH_TOKEN: "t",
  WATCHDOG_RETRY_MS: "0",
  WATCHDOG_TARGETS: "https://home.example/",
  WATCHDOG_TARGETS_JSON: JSON.stringify([
    {{ name: "app", url: "https://app.example/health", statuses: [200], severity: "P2" }},
  ]),
  CF_ACCESS_CLIENT_ID: "watchdog-id",
  CF_ACCESS_CLIENT_SECRET: "watchdog-secret",
}};
const headers = {{ Authorization: "Bearer t" }};
const request = new Request("https://w.example/probe", {{ headers }});
const body = await (await worker.fetch(request, env)).json();
console.log(JSON.stringify({{ seen, body }}));
"""
    done = subprocess.run(
        [node, "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    out = json.loads(done.stdout.strip().splitlines()[-1])
    assert [s["url"] for s in out["seen"][:2]] == [
        "https://home.example/",
        "https://app.example/health",
    ]
    assert {(s["redirect"], s["id"]) for s in out["seen"]} == {("manual", "watchdog-id")}
    failures = json.dumps(out["body"])
    assert "https://app.example/health" in failures and "302" in failures


def _unmonitored(public_routes: list[str]) -> int:
    facts = strict_yaml_load((ROOT / "facts.yaml").read_text(encoding="utf-8"), "facts.yaml", [])
    facts["public_routes"] = public_routes
    ir = extract_monitoring_and_watchdog_facts(
        ROOT, facts, production_path=ROOT / "production.json"
    )
    return ir["unmonitored_dag_terminal_count"]


def test_a_route_with_a_hostname_is_watched_and_a_name_without_one_is_not() -> None:
    assert _unmonitored(["canary:staging", "canary:production", "otlp"]) == 0
    assert _unmonitored(["otlp", "nothing:production"]) == 1


@pytest.mark.parametrize(
    ("wired", "broken"),
    [
        ("for k, r in local.enabled_opt_in_routes :", "for k, r in {} :"),
        ("statuses    = [200]", "statuses    = [200, 302]"),
        ("text = local.watchdog_route_targets_json", 'text = ""'),
        ("cloudflare_zero_trust_access_service_token.watchdog.client_secret", '""'),
    ],
)
def test_broken_wiring_means_the_routes_are_not_watched(
    tmp_path: Path, wired: str, broken: str
) -> None:
    text = WATCHDOG_TF.read_text(encoding="utf-8")
    assert wired in text
    for source, expected in ((text, True), (text.replace(wired, broken), False)):
        tf = tmp_path / "watchdog.tf"
        tf.write_text(source, encoding="utf-8")
        parsed = _parse_watchdog_tf(tf, ROOT / SOURCES_REL, [], [])
        assert parsed["probes_public_routes"] is expected
