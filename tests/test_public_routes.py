"""Public routes: the outside watchdog probes each one through its gate, and the gates know it."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import hcl2
import pytest

from formal.model.extractors.monitoring import (
    SOURCES_REL,
    _parse_watchdog_tf,
    extract_monitoring_and_watchdog_facts,
)
from formal.model.extractors.plan_10_base import route_gaps
from formal.model.parsers import strict_yaml_load

ROOT = Path(__file__).resolve().parents[1]
WATCHDOG_TF = ROOT / "stacks" / "10-base" / "watchdog.tf"
TARGETS = [
    {"name": "p", "environment": "production", "url": "https://p.example/h", "statuses": [200]},
    {"name": "s", "environment": "staging", "url": "https://s.example/h", "statuses": [200]},
    {"name": "o", "url": "https://open.example/h", "statuses": [200], "gated": False},
]


def _worker(script: str) -> dict:
    """Run the Worker with a fake network and D1. `script` drives it and prints one JSON line."""
    node = shutil.which("node")
    assert node is not None, "node runtime required for the Worker behavioral test"
    harness = f"""
import worker from {json.dumps((ROOT / "services" / "watchdog" / "worker.js").as_uri())};
import {{ createD1Shim }} from {json.dumps((ROOT / "tests" / "helpers" / "d1_shim.mjs").as_uri())};

const shim = createD1Shim();
const seen = [], pushed = [], status = {{}};
globalThis.fetch = async (url, opts = {{}}) => {{
  if (url === "https://hook.example/") {{
    pushed.push(JSON.parse(opts.body).content.text);
    return new Response(JSON.stringify({{ code: 0 }}), {{ status: 200 }});
  }}
  seen.push({{ url, redirect: opts.redirect, id: (opts.headers || {{}})["CF-Access-Client-Id"] }});
  return new Response("", {{ status: status[url] || 200 }});
}};
const env = {{
  WATCHDOG_RETRY_MS: "0",
  WATCHDOG_TARGETS: "https://home.example/",
  WATCHDOG_TARGETS_JSON: JSON.stringify({json.dumps(TARGETS)}),
  ALERT_WEBHOOK_URL: "https://hook.example/",
  CF_ACCESS_CLIENT_ID: "prod-id",
  CF_ACCESS_CLIENT_SECRET: "prod-secret",
  CF_ACCESS_STAGING_CLIENT_ID: "staging-id",
  CF_ACCESS_STAGING_CLIENT_SECRET: "staging-secret",
  WATCHDOG_DB: shim.d1,
}};
const cron = async () => {{
  const waited = [];
  await worker.scheduled({{}}, env, {{ waitUntil: (p) => waited.push(p) }});
  await Promise.all(waited);
}};
const outages = () => shim.readCronMeta().outages || [];
{script}
"""
    done = subprocess.run(
        [node, "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_home_target_is_a_name_that_the_home_tunnel_answers_by_itself() -> None:
    # python-hcl2 keeps the quotes of block labels and of strings.
    with (ROOT / "stacks" / "10-base" / "locals.tf").open(encoding="utf-8") as file:
        [home] = [
            block["primary_control_plane_routes"]
            for block in hcl2.load(file)["locals"]
            if "primary_control_plane_routes" in block
        ]
    assert home["home_health"]["service"] == '"http_status:200"'
    with WATCHDOG_TF.open(encoding="utf-8") as file:
        assert "local.control_plane_routes.home_health.hostname" in json.dumps(hcl2.load(file))


def test_each_target_gets_its_own_token_and_a_redirect_is_not_followed() -> None:
    out = _worker("await cron(); console.log(JSON.stringify({ seen }));")
    assert {s["url"]: s.get("id") for s in out["seen"]} == {
        "https://home.example/": "prod-id",
        "https://p.example/h": "prod-id",
        "https://s.example/h": "staging-id",
        "https://open.example/h": None,
    }
    assert {s["redirect"] for s in out["seen"]} == {"manual"}


def test_only_a_production_fault_is_pushed_and_counted_as_an_outage() -> None:
    out = _worker("""
status["https://s.example/h"] = 302;
await cron();
const alerts = Object.keys(shim.readCronMeta().active_alerts || {});
const staging = { alerts, pushed: [...pushed], outages: outages() };
status["https://p.example/h"] = 502;
await cron();
console.log(JSON.stringify({ staging, pushed, outages: outages() }));
""")
    # The redirect reads red and stays in the status; nobody is paged and no outage opens.
    assert out["staging"] == {"alerts": ["staging:s:entrypoint"], "pushed": [], "outages": []}
    assert len(out["pushed"]) == 1
    assert "https://p.example/h" in out["pushed"][0]
    assert "https://s.example/h" not in out["pushed"][0]
    assert [o["end"] for o in out["outages"]] == [None]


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
        ("cloudflare_zero_trust_access_service_token.watchdog_staging.client_id", '""'),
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


def _planned(kind: str, label: str, key: str, **values: str) -> dict:
    return {"type": kind, "name": label, "index": key, "values": values}


def test_a_planned_route_needs_its_access_application_and_its_target() -> None:
    facts = {"public_routes": ["app:production", "site:production"]}
    facts["apps"] = {"site": {"access": "public"}}
    records = [
        _planned("cloudflare_dns_record", "tunnel_cnames", key, name=host)
        for key, host in (("app:production", "a.example"), ("site:production", "s.example"))
    ]
    gate = _planned(
        "cloudflare_zero_trust_access_application",
        "browser_endpoints",
        "app:production",
        domain="a.example",
    )
    targets = [{"url": "https://a.example/h"}, {"url": "https://s.example/h"}]
    assert route_gaps([*records, gate], facts, targets) == ([], [])
    assert route_gaps(records, facts, targets[1:]) == (["app:production"], ["app:production"])
