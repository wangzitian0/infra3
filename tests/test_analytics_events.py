"""Behavioral tests for OpenPanel product-event read-back and idempotent client setup (#233)."""

from __future__ import annotations

import json
import os
import urllib.parse
from pathlib import Path

import pytest

from formal.model.probes import analytics_events as ae

TRACE = "a" * 32


def test_check_product_events_exits_0_1_and_3(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    base_env = {
        "OPENPANEL_API_URL": "http://analytics.example:3000",
        "OPENPANEL_READ_CLIENT_ID": "11111111-1111-4111-8111-111111111111",
        "OPENPANEL_READ_CLIENT_SECRET": "sec_read",
    }

    # Positive: matching trace_id + service returns exit 0 and passes negative control.
    def hit(_method, url, headers, _payload=None, _timeout=20.0):
        assert headers["openpanel-client-secret"] == "sec_read"
        assert "includes=properties" in url
        return (
            200,
            {},
            {
                "data": [
                    {
                        "name": "todo_created",
                        "properties": json.dumps({"trace_id": TRACE, "service": "canary-staging"}),
                    }
                ]
            },
        )

    assert ae.check_product_events("canary", "staging", TRACE, settings=base_env, call_fn=hit) == 0
    assert f"PASS product events of trace {TRACE}: 1 events" in capsys.readouterr().out

    # Negative: empty rows after timeout returns exit 1.
    def empty(*_args):
        return 200, {}, {"data": []}

    assert (
        ae.check_product_events(
            "canary", "staging", TRACE, timeout=0.0, settings=base_env, call_fn=empty
        )
        == 1
    )
    assert f"FAIL product events of trace {TRACE}: 0 events" in capsys.readouterr().out

    # Negative: rejected credentials return exit 1 without leaking secret.
    def unauth(*_args):
        return 401, {}, {"error": "Unauthorized"}

    assert (
        ae.check_product_events("canary", "staging", TRACE, settings=base_env, call_fn=unauth) == 1
    )
    out = capsys.readouterr().out
    assert "HTTP 401" in out and "sec_read" not in out

    # Cannot tell: missing credentials, invalid trace_id, or server 503 return exit 3.
    assert ae.check_product_events("canary", "staging", "bad-trace", settings=base_env) == 3
    assert ae.check_product_events("canary", "staging", TRACE, settings={}) == 3
    assert (
        ae.check_product_events(
            "canary",
            "staging",
            TRACE,
            settings=base_env,
            call_fn=lambda *_a: (503, {}, {}),
        )
        == 3
    )

    # Cannot tell: --public refuses an ungated host without sending credentials.
    monkeypatch.setattr(ae, "gated", lambda _url: False)
    monkeypatch.setattr(
        ae, "names_of", lambda _e: {"shared": {"analytics": {"public_host": "op.example"}}}
    )
    monkeypatch.setattr(ae, "facts_of", lambda _e: {"public_routes": ["analytics"]})
    pub_env = {
        **base_env,
        "CF_ACCESS_CLIENT_ID": "cf-id",
        "CF_ACCESS_CLIENT_SECRET": "cf-sec",
    }
    assert ae.check_product_events("canary", "staging", TRACE, public=True, settings=pub_env) == 3
    assert "no Access gate" in capsys.readouterr().out

    # Fallback: reads openpanel_read_client_* from kv/data/ci/<env>/monitoring (read-only).
    def bao_hit(_method, url, headers, _payload=None, _timeout=20.0):
        if url == "http://bao/v1/kv/data/ci/staging/monitoring":
            assert headers["X-Vault-Token"] == "tok"
            return (
                200,
                {},
                {
                    "data": {
                        "data": {
                            "openpanel_read_client_id": "22222222-2222-4222-8222-222222222222",
                            "openpanel_read_client_secret": "sec_from_bao",
                        },
                        "metadata": {"version": 1},
                    }
                },
            )
        assert headers["openpanel-client-secret"] == "sec_from_bao"
        return (
            200,
            {},
            {
                "data": [
                    {
                        "name": "todo_created",
                        "properties": json.dumps({"trace_id": TRACE, "service": "canary-staging"}),
                    }
                ]
            },
        )

    bao_env = {
        "OPENPANEL_API_URL": "http://analytics.example:3000",
        "BAO_ADDR": "http://bao",
        "BAO_TOKEN": "tok",
    }
    assert (
        ae.check_product_events("canary", "staging", TRACE, settings=bao_env, call_fn=bao_hit) == 0
    )


def test_ensure_analytics_clients_bootstraps_is_idempotent_and_restores(tmp_path: Path) -> None:
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "fields": [
                    {"env": "OPENPANEL_CLIENT_ID", "source": "service"},
                    {"env": "OPENPANEL_CLIENT_SECRET", "source": "service"},
                ]
            }
        )
    )
    kv: dict[str, tuple[dict[str, str], int]] = {}
    state = {"projects": [], "clients": [], "seq": 0, "writes": 0, "deletes": 0, "posts": 0}
    provision_calls: list[tuple[list[str], dict[str, str]]] = []

    def fake_provision(argv, settings):
        provision_calls.append((argv, settings))
        cur, ver = kv.get("canary/staging/app", ({}, 0))
        cur = {
            **cur,
            "OPENPANEL_CLIENT_ID": settings["EXTERNAL_OPENPANEL_CLIENT_ID"],
            "OPENPANEL_CLIENT_SECRET": settings["EXTERNAL_OPENPANEL_CLIENT_SECRET"],
        }
        kv["canary/staging/app"] = (cur, ver + 1)
        return 0

    def next_id(prefix: str) -> str:
        state["seq"] += 1
        return f"{prefix}-{state['seq']}"

    def fake_http(method, url, headers=None, payload=None, _timeout=20.0):
        headers = headers or {}
        if url.startswith("http://bao/v1/kv/data/"):
            path = url.removeprefix("http://bao/v1/kv/data/")
            if method == "GET":
                if path not in kv:
                    return 404, {}, {}
                d, v = kv[path]
                return 200, {}, {"data": {"data": dict(d), "metadata": {"version": v}}}
            raise AssertionError(f"must not write OpenBao directly: {path}")
        if url.endswith("/trpc/auth.signUpEmail"):
            state["posts"] += 1
            return 200, {"set-cookie": "session=sess-1; HttpOnly"}, {"result": {"data": {}}}
        if url.endswith("/trpc/onboarding.project"):
            state["posts"] += 1
            proj = {
                "id": "proj-1",
                "name": payload["json"]["project"],
                "cors": payload["json"]["cors"],
            }
            state["projects"].append(proj)
            return (
                200,
                {},
                {"result": {"data": {"json": {"organizationId": "org-1", "projectId": "proj-1"}}}},
            )
        if url.endswith("/trpc/client.create"):
            state["posts"] += 1
            cid = next_id("root")
            sec = f"sec_{cid}"
            rec = {"id": cid, "secret": sec, "type": "root", "name": "infra3-root"}
            state["clients"].append(rec)
            return 200, {}, {"result": {"data": {"json": rec}}}
        if url.endswith("/manage/projects") and method == "GET":
            ok = any(
                c["type"] == "root"
                and c["id"] == headers.get("openpanel-client-id")
                and c["secret"] == headers.get("openpanel-client-secret")
                for c in state["clients"]
            )
            return (200, {}, {"data": list(state["projects"])}) if ok else (401, {}, {})
        parsed = urllib.parse.urlsplit(url)
        if parsed.path == "/manage/clients" and method == "GET":
            return 200, {}, {"data": list(state["clients"])}
        if parsed.path == "/manage/clients" and method == "POST":
            state["posts"] += 1
            cid = next_id(payload["type"])
            sec = f"sec_{cid}"
            rec = {
                "id": cid,
                "secret": sec,
                "type": payload["type"],
                "name": payload["name"],
                "projectId": payload["projectId"],
            }
            state["clients"].append(rec)
            return 200, {}, {"data": rec}
        if parsed.path.startswith("/manage/clients/") and method == "DELETE":
            state["deletes"] += 1
            cid = parsed.path.rsplit("/", 1)[1]
            state["clients"] = [c for c in state["clients"] if c["id"] != cid]
            return 200, {}, {"success": True}
        if parsed.path == "/export/events" and method == "GET":
            ok = any(
                c["type"] == "read"
                and c["id"] == headers.get("openpanel-client-id")
                and c["secret"] == headers.get("openpanel-client-secret")
                for c in state["clients"]
            )
            return (200, {}, {"data": []}) if ok else (401, {}, {})
        raise AssertionError(f"unexpected call: {method} {url}")

    env = {"BAO_ADDR": "http://bao", "BAO_TOKEN": "tok", "OPENPANEL_URL": "http://op:3000"}
    lines: list[str] = []

    def invoke(
        *, apply: bool, extra_env: dict[str, str] | None = None
    ) -> tuple[int, dict[str, str]]:
        r_fd, w_fd = os.pipe()
        try:
            rc = ae.ensure_analytics_clients(
                "canary",
                "staging",
                manifest,
                apply=apply,
                credentials_fd=w_fd,
                settings={**env, **(extra_env or {})},
                say=lines.append,
                call_fn=fake_http,
                provision_main=fake_provision,
            )
        finally:
            os.close(w_fd)
        with os.fdopen(r_fd, "r", encoding="utf-8") as reader:
            raw = reader.read().strip()
        return rc, (json.loads(raw) if raw else {})

    # Dry-run reports bootstrap without writing.
    rc, emitted = invoke(apply=False)
    assert rc == 1 and emitted == {} and state["writes"] == 0 and state["posts"] == 0

    # First apply bootstraps org, root client, project, write client (provision.py), read client.
    rc, emitted = invoke(apply=True)
    assert rc == 0
    assert len(provision_calls) == 1
    assert kv["canary/staging/app"][0]["OPENPANEL_CLIENT_SECRET"].startswith("sec_write-")
    assert "sec_" not in "\n".join(lines)
    assert emitted["root_client_secret"].startswith("sec_root-")
    assert emitted["read_client_secret"].startswith("sec_read-")
    assert emitted["admin_password"]

    # Second apply is completely idempotent both with and without read creds: zero POST/DELETE.
    root_env = {
        "OPENPANEL_ROOT_CLIENT_ID": emitted["root_client_id"],
        "OPENPANEL_ROOT_CLIENT_SECRET": emitted["root_client_secret"],
    }
    full_env = {
        **root_env,
        "OPENPANEL_READ_CLIENT_ID": emitted["read_client_id"],
        "OPENPANEL_READ_CLIENT_SECRET": emitted["read_client_secret"],
    }
    snap = dict(state)
    lines.clear()
    rc, emitted2 = invoke(apply=True, extra_env=full_env)
    assert rc == 0 and emitted2 == {}
    assert state == snap and len(provision_calls) == 1
    assert any("keep write client" in ln for ln in lines)
    assert any("keep read client" in ln for ln in lines)

    lines.clear()
    rc, emitted3 = invoke(apply=True, extra_env=root_env)
    assert rc == 0 and emitted3 == {}
    assert state == snap and len(provision_calls) == 1
    assert any("keep read client" in ln for ln in lines)

    # Simulated rebuild (empty OpenPanel DB): re-bootstraps and updates OpenBao via provision.py.
    state["projects"].clear()
    state["clients"].clear()
    rc, emitted4 = invoke(apply=True, extra_env=full_env)
    assert rc == 0 and len(provision_calls) == 2
    assert emitted4["root_client_id"] != emitted["root_client_id"]
    assert emitted4["read_client_id"] != emitted["read_client_id"]


def test_ensure_analytics_clients_handles_provision_exit_3_and_flushes_emitted(
    tmp_path: Path,
) -> None:
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"fields": []}))
    kv: dict[str, tuple[dict[str, str], int]] = {}
    state = {"projects": [], "clients": [], "seq": 0}
    mode = {"write_kv": True}

    def next_id(prefix: str) -> str:
        state["seq"] += 1
        return f"{prefix}-{state['seq']}"

    def prov_exit_3(_argv, settings):
        if mode["write_kv"]:
            kv["canary/staging/app"] = (
                {
                    "OPENPANEL_CLIENT_ID": settings["EXTERNAL_OPENPANEL_CLIENT_ID"],
                    "OPENPANEL_CLIENT_SECRET": settings["EXTERNAL_OPENPANEL_CLIENT_SECRET"],
                },
                1,
            )
        return 3  # simulates unrelated unsupplied external vars (LLM_API_KEY, NOTIFY_URLS)

    def fake_http(method, url, _headers=None, payload=None, _timeout=20.0):
        if url.startswith("http://bao/v1/kv/data/"):
            path = url.removeprefix("http://bao/v1/kv/data/")
            if path not in kv:
                return 404, {}, {}
            d, v = kv[path]
            return 200, {}, {"data": {"data": dict(d), "metadata": {"version": v}}}
        if url.endswith("/trpc/auth.signUpEmail"):
            return 200, {"set-cookie": "session=sess-1; HttpOnly"}, {"result": {"data": {}}}
        if url.endswith("/trpc/onboarding.project"):
            proj = {
                "id": "proj-1",
                "name": payload["json"]["project"],
                "cors": payload["json"]["cors"],
            }
            state["projects"].append(proj)
            state["clients"].append(
                {"id": "default-w", "type": "write", "name": "canary-staging Client"}
            )
            return (
                200,
                {},
                {"result": {"data": {"json": {"organizationId": "org-1", "projectId": "proj-1"}}}},
            )
        if url.endswith("/trpc/client.create"):
            cid = next_id("root")
            rec = {"id": cid, "secret": f"sec_{cid}", "type": "root", "name": "infra3-root"}
            state["clients"].append(rec)
            return 200, {}, {"result": {"data": {"json": rec}}}
        if url.endswith("/manage/projects"):
            return 200, {}, {"data": list(state["projects"])}
        parsed = urllib.parse.urlsplit(url)
        if parsed.path == "/manage/clients" and method == "GET":
            return 200, {}, {"data": list(state["clients"])}
        if parsed.path == "/manage/clients" and method == "POST":
            cid = next_id(payload["type"])
            rec = {
                "id": cid,
                "secret": f"sec_{cid}",
                "type": payload["type"],
                "name": payload["name"],
            }
            state["clients"].append(rec)
            return 200, {}, {"data": rec}
        if parsed.path.startswith("/manage/clients/") and method == "DELETE":
            cid = parsed.path.rsplit("/", 1)[1]
            state["clients"] = [c for c in state["clients"] if c["id"] != cid]
            return 200, {}, {"success": True}
        if parsed.path == "/export/events":
            return 200, {}, {"data": []}
        raise AssertionError(f"unexpected call: {method} {url}")

    env = {"BAO_ADDR": "http://bao", "BAO_TOKEN": "tok", "OPENPANEL_URL": "http://op:3000"}

    def run_once():
        r_fd, w_fd = os.pipe()
        try:
            rc = ae.ensure_analytics_clients(
                "canary",
                "staging",
                manifest,
                apply=True,
                credentials_fd=w_fd,
                settings=env,
                say=lambda _s: None,
                call_fn=fake_http,
                provision_main=prov_exit_3,
            )
        finally:
            os.close(w_fd)
        with os.fdopen(r_fd, "r", encoding="utf-8") as reader:
            raw = reader.read().strip()
        return rc, (json.loads(raw) if raw else {})

    # When provision.py wrote our OpenPanel fields and returned 3 for unrelated external vars:
    # exit 0 and delete the default onboarding placeholder write client.
    rc, emitted = run_once()
    assert rc == 0 and emitted["root_client_secret"].startswith("sec_root-")
    assert all(c["name"] != "canary-staging Client" for c in state["clients"])

    # When provision.py returned 3 WITHOUT updating OpenBao: exit 3, AND still flush emitted.
    kv.clear()
    state["projects"].clear()
    state["clients"].clear()
    mode["write_kv"] = False
    rc2, emitted2 = run_once()
    assert rc2 == 3 and emitted2["root_client_secret"].startswith("sec_root-")
