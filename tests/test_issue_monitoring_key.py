"""The monitoring read key is issued once, kept while it works, and never printed (#241)."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "issue_monitoring_key", ROOT / "stacks/15-secrets/issue_monitoring_key.py"
)
issuer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(issuer)

PATH = "kv/data/ci/production/monitoring"
INPUTS = "kv/data/ci/production/*"
SETTINGS = {
    "SIGNOZ_URL": "http://signoz",
    "SIGNOZ_ADMIN_KEY": "admin-secret",
    "BAO_ADDR": "http://bao",
    "BAO_TOKEN": "writer-secret",
    "CI_BAO_TOKEN": "pipeline-secret",
}


class Stores:
    """Just enough of the monitoring server and OpenBao."""

    def __init__(self, entry=None, good=(), policies=("default", "ci-production"), status=None):
        self.entry, self.good, self.policies, self.status = entry, set(good), policies, status
        self.rules = 'path "sys/mounts" {\n  capabilities = ["read"]\n}\n'
        self.writes = []

    def call(self, method, url, headers, body=None):
        if url == "http://signoz/api/v1/rules":
            return (200 if headers["SIGNOZ-API-KEY"] in self.good else 401), {}
        if url == "http://signoz/api/v1/pats":
            assert headers["SIGNOZ-API-KEY"] == "admin-secret" and body["role"] == "VIEWER"
            self.writes.append("key")
            self.good.add("viewer-secret")
            return 201, {"data": {"token": "viewer-secret"}}
        if url == f"http://bao/v1/{PATH}" and method == "GET":
            if self.status:
                return self.status, {}
            if self.entry is None:
                return 404, {}
            return 200, {"data": {"data": self.entry, "metadata": {"version": 4}}}
        if url == f"http://bao/v1/{PATH}":
            self.writes.append(("entry", body))
            self.entry = body["data"]
            return 200, {}
        if url.endswith("/sys/capabilities-self"):
            can = "read" if f'path "{INPUTS}"' in self.rules else "deny"
            return 200, {"data": {PATH: [can]}}
        if url.endswith("/auth/token/lookup-self"):
            return 200, {"data": {"policies": list(self.policies)}}
        if url.endswith("/sys/policies/acl/ci-production"):
            if method == "PUT":
                self.writes.append("policy")
                self.rules = body["policy"]
                return 204, {}
            return 200, {"data": {"policy": self.rules}}
        raise AssertionError(f"unexpected call {method} {url}")


def run(monkeypatch, capsys, stores, *argv):
    monkeypatch.setattr(issuer, "call", stores.call)
    code = issuer.main(list(argv), dict(SETTINGS))
    out = capsys.readouterr()
    assert "secret" not in out.out + out.err
    return code, out


def test_first_run_creates_the_key_and_the_read_access_and_a_second_run_changes_nothing(
    monkeypatch, capsys
):
    stores = Stores()
    assert run(monkeypatch, capsys, stores, "--apply")[0] == 0
    assert stores.entry == {"signoz_api_key": "viewer-secret"}
    assert stores.writes[1][1]["options"] == {"cas": 0}
    assert stores.rules.startswith('path "sys/mounts"')
    assert stores.rules.count(f'path "{INPUTS}"') == 1
    stores.writes.clear()
    assert run(monkeypatch, capsys, stores, "--apply")[0] == 0
    assert stores.writes == []


def test_without_apply_nothing_is_written(monkeypatch, capsys):
    stores = Stores()
    code, out = run(monkeypatch, capsys, stores)
    assert code == 0 and stores.writes == []
    assert "would create" in out.out and "would add" in out.out


def test_a_refused_key_is_replaced_and_the_other_fields_stay(monkeypatch, capsys):
    stores = Stores(entry={"signoz_api_key": "old-secret", "note": "kept"})
    assert run(monkeypatch, capsys, stores, "--apply")[0] == 0
    assert stores.entry == {"signoz_api_key": "viewer-secret", "note": "kept"}
    assert stores.writes[1][1]["options"] == {"cas": 4}


@pytest.mark.parametrize(
    "stores",
    [
        Stores(status=500),
        Stores(policies=("default", "a", "b"), good={"k"}, entry={"signoz_api_key": "k"}),
    ],
)
def test_what_cannot_be_read_is_not_a_pass_and_writes_nothing(monkeypatch, capsys, stores):
    code, out = run(monkeypatch, capsys, stores, "--apply")
    assert code == 3 and stores.writes == []
    assert "cannot tell" in out.err
