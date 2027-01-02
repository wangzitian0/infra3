"""What an application gets from the platform (R-015), watched on the real gateway.

The gateway tests start the pinned Traefik with the labels that the To Do app renders and the peer
that the host playbooks trust. 127.0.0.2 stands for the tunnel, and every other peer is a stranger.
"""

from __future__ import annotations

import http.client
import json
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
import yaml

from lib.compose import resolve_app_settings
from lib.names import build_names_table
from tests.design_fakes import ROOT
from tests.test_design_values import design_value

FACTS = yaml.safe_load((ROOT / "facts.yaml").read_text("utf-8"))
NAMES = json.loads((ROOT / "names.json").read_text("utf-8"))
DEMO = yaml.safe_load((ROOT / "services/canary/compose.yaml").read_text("utf-8"))["services"]
WORKER = (ROOT / "hosts/common/dokploy_worker.yml").read_text("utf-8")
TUNNEL, STRANGER, HOST = "127.0.0.2", "127.0.0.1", "app.invalid"
VISITOR, FORGED = "203.0.113.9", "198.51.100.66"
GATEWAY_IP = "{{ infra3_facts.machines.gateway00.ip }}"
Ask = Callable[..., tuple[int, dict[str, str]]]


def trusted_by(host: str) -> list[str]:
    """Whom the Traefik of a host believes about a visitor's address, as its playbook says."""
    [play] = yaml.safe_load((ROOT / f"hosts/{host}/playbook.yml").read_text("utf-8"))
    for task in play["tasks"]:
        given = task.get("vars") or {}
        if str(task.get("ansible.builtin.import_tasks", "")).endswith("dokploy_worker.yml"):
            [static] = [
                yaml.safe_load(t["ansible.builtin.copy"]["content"])
                for t in yaml.safe_load(WORKER)
                if str(t.get("ansible.builtin.copy", {}).get("dest", "")).endswith("/traefik.yml")
            ]
            [peer] = static["entryPoints"]["websecure"]["forwardedHeaders"]["trustedIPs"]
            assert peer == "{{ traefik_tunnel_ip | default('127.0.0.1') }}"
            return [given.get("traefik_tunnel_ip", "127.0.0.1")]
        if "tunnel" in given:
            return given["tunnel"]["entryPoints"]["websecure"]["forwardedHeaders"]["trustedIPs"]
    return []


def dynamic(labels: list[str], upstream: int) -> dict[str, Any]:
    """The labels as the same settings in Traefik's file form."""
    doc: dict[str, Any] = {}
    for label in labels:
        name, _, value = label.partition("=")
        value = value.replace("${ENVIRONMENT}", "staging").replace("${PUBLIC_DOMAIN}", HOST)
        path = name.replace("${ENVIRONMENT}", "staging").split(".")[1:]
        if path == ["enable"]:
            continue
        at = doc
        for part in path[:-1]:
            at = at.setdefault(part, {})
        listed = path[-1] in ("middlewares", "entrypoints")
        at[path[-1]] = value.split(",") if listed else value.replace("$$", "$")
    for service in doc["http"]["services"].values():
        service["loadbalancer"] = {"servers": [{"url": f"http://127.0.0.1:{upstream}"}]}
    return doc


class App(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = json.dumps({k.lower(): v for k, v in self.headers.items()}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture(scope="module")
def ask(tmp_path_factory: pytest.TempPathFactory, own_containers: None) -> Iterator[Ask]:
    if not shutil.which("docker"):
        pytest.fail("cannot tell: docker is required to run the gateway")
    app = ThreadingHTTPServer(("127.0.0.1", 0), App)
    threading.Thread(target=app.serve_forever, daemon=True).start()
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    believed = [TUNNEL if peer == GATEWAY_IP else peer for peer in trusted_by("prod00")]
    static = {
        "providers": {"file": {"filename": "/etc/traefik/dynamic.yml"}},
        "entryPoints": {
            "websecure": {
                "address": f"127.0.0.1:{port}",
                "forwardedHeaders": {"trustedIPs": believed},
            }
        },
    }
    work = tmp_path_factory.mktemp("traefik")
    (work / "traefik.yml").write_text(yaml.safe_dump(static), "utf-8")
    rules = dynamic(DEMO["app"]["labels"], app.server_port)
    (work / "dynamic.yml").write_text(yaml.safe_dump(rules), "utf-8")
    image = re.search(r'traefik_img="([^"]+)"', WORKER)
    assert image
    run = ["docker", "run", "-d", "--rm", "--network", "host", "-v", f"{work}:/etc/traefik:ro"]
    box = subprocess.check_output([*run, image[1]], text=True).strip()

    def send(path: str, sent: dict[str, str], peer: str = TUNNEL, method: str = "GET") -> Any:
        link = http.client.HTTPSConnection(
            "127.0.0.1",
            port,
            timeout=5,
            source_address=(peer, 0),
            context=ssl._create_unverified_context(),
        )
        try:
            link.request(method, path, headers={"Host": HOST, **sent})
            answer = link.getresponse()
            body = answer.read()
            return answer.status, json.loads(body) if answer.status == 200 else {}
        finally:
            link.close()

    try:
        for _ in range(60):
            try:
                if send("/", {})[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(0.5)
        else:
            logs = subprocess.run(["docker", "logs", box], capture_output=True, text=True)
            pytest.fail(f"the gateway did not start: {logs.stdout}{logs.stderr}")
        yield send
    finally:
        subprocess.run(["docker", "rm", "-f", box], stdout=subprocess.DEVNULL, check=False)
        app.shutdown()


def seen_by_the_app(headers: dict[str, str]) -> str:
    """The address the app takes: the last one that is not a proxy it trusts (uvicorn)."""
    chain = [a.strip() for a in headers.get("x-forwarded-for", "").split(",") if a.strip()]
    return next((a for a in reversed(chain) if a != TUNNEL), "the gateway")


def test_the_app_sees_the_true_address_and_trusts_the_gateway_only(ask: Ask) -> None:
    internal = NAMES["shared"]["otlp"]["internal_host"].split(".", 1)[1]
    settings = resolve_app_settings("canary", "production", FACTS, NAMES, {})
    trusts = set(settings["FORWARDED_ALLOW_IPS"].split(","))
    told = ask("/", {"X-Forwarded-For": VISITOR})[1]
    stranger = ask("/", {"X-Forwarded-For": FORGED}, peer=STRANGER)[1]

    only_the_gateway = (
        trusts == {"dokploy-traefik", f"gateway00.{internal}"}
        and "FORWARDED_ALLOW_IPS" in DEMO["app"]["environment"]
        and trusted_by("prod00") == trusted_by("ubuntu100") == [GATEWAY_IP]
        and seen_by_the_app(told) == VISITOR
        and FORGED not in str(stranger)
    )
    assert only_the_gateway is design_value("the_application_trusts_the_gateway_only")


def test_the_gateway_drops_the_addresses_that_a_visitor_sends(ask: Ask) -> None:
    sent = {
        "X-Forwarded-For": f"{FORGED}, {VISITOR}",
        "X-Real-Ip": FORGED,
        "True-Client-Ip": FORGED,
        "Forwarded": f"for={FORGED}",
    }
    kept = {
        name
        for path, method in (("/", "GET"), ("/api/users/login", "POST"))
        for name, value in ask(path, sent, method=method)[1].items()
        if FORGED in value
    }
    assert len(kept) == design_value("addresses_sent_by_a_visitor_that_the_gateway_keeps"), kept


def test_the_gateway_limits_sign_in_for_each_address(ask: Ask) -> None:
    def tries(path: str, address: str, count: int, forge: bool = False) -> set[int]:
        sent = [f"198.51.100.{n}, {address}" if forge else address for n in range(count)]
        return {ask(path, {"X-Forwarded-For": a}, method="POST")[0] for a in sent}

    limited = (
        tries("/api/users/login", "203.0.113.20", 75) == {200, 429}
        and tries("/api/users/login", "203.0.113.21", 1) == {200}
        # A new made-up address for each try opens no new account of tries.
        and tries("/api/users/bearer/login", "203.0.113.22", 75, forge=True) == {200, 429}
        and tries("/api/todos", "203.0.113.20", 75) == {200}
    )
    assert limited is design_value("the_gateway_limits_sign_in_by_address")


def test_a_public_address_is_given_only_once_its_route_is_open() -> None:
    """An app that signs a link to a name without a route hands out links that nobody can open."""
    names = ("S3_PUBLIC_ENDPOINT", "NEXT_PUBLIC_OTEL_EXPORTER_OTLP_ENDPOINT")
    opened = json.loads(json.dumps(FACTS))
    opened["public_routes"] += ["rustfs:production", "otlp:ingest"]
    gated = build_names_table(opened)  # the store's route still asks for sign-in
    opened["apps"]["rustfs"]["access"] = "public"

    def given(env: str, table: dict[str, Any]) -> list[str | None]:
        settings = resolve_app_settings("canary", env, opened, table, {})
        return [settings.get(name) for name in names]

    traces = f"https://{NAMES['shared']['otlp']['ingest_host']}"
    files = f"https://{NAMES['instances']['rustfs:production']['domain']}"
    assert given("production", NAMES) == [None, None]
    assert given("production", gated) == [None, traces]
    assert given("production", build_names_table(opened)) == [files, traces]
    assert given("staging", build_names_table(opened)) == [None, traces]


def test_the_collector_takes_traces_from_the_pages_of_the_apps() -> None:
    config = yaml.safe_load((ROOT / "services/otlp/otel-collector-config.yaml").read_text("utf-8"))
    origins = config["receivers"]["otlp"]["protocols"]["http"]["cors"]["allowed_origins"]
    allowed = re.compile("|".join(re.escape(o).replace(r"\*", r"[\w-]+") for o in origins))
    for env in ("staging", "production"):
        assert allowed.fullmatch(f"https://{NAMES['instances'][f'canary:{env}']['domain']}")
