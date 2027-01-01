"""The key of an app, made in a throwaway RustFS: its own bucket and nothing else (#579)."""

import json
import subprocess
from types import SimpleNamespace

import pytest

from tests.test_design_values import design_value
from tests.test_provision import STORE, STORE_ROOT, Bao, provision

Account = provision.Account
ROOT_KEY = tuple(STORE_ROOT.values())
CANARY = "canary-string-that-no-output-may-hold"
KEYS = ("S3_ACCESS_KEY", "S3_SECRET_KEY")
OTHER = ("other-staging", "other-key-secret")


def http(url: str, key: tuple[str, str], method: str = "GET", body: str | None = None) -> int:
    """The status of one signed request, by a client that the code under test does not use."""
    sent = ["--data-binary", body] if body else []
    config = f'user = "{key[0]}:{key[1]}"\n'
    command = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-K", "-"]
    command += ["--head"] if method == "HEAD" else ["-X", method]
    command += ["--aws-sigv4", "aws:amz:us-east-1:s3", *sent, url]
    return int(subprocess.run(command, input=config, capture_output=True, text=True).stdout)


def stopped(*_):
    raise provision.CannotTell("object store: stopped")


@pytest.fixture(scope="module")
def address(own_containers):
    image = Account("http://unused", ROOT_KEY, "", "").image
    given = [part for name, value in STORE_ROOT.items() for part in ("-e", f"{name}={value}")]
    start = ["docker", "run", "-d", "--rm", "-p", "127.0.0.1::9000", *given, image, "/data"]
    container = subprocess.check_output(start, text=True).strip()
    try:
        port = subprocess.check_output(["docker", "port", container, "9000/tcp"], text=True)
        url = f"http://{port.split()[0]}"
        ready = ["curl", "-fsS", "--retry", "30", "--retry-delay", "1", "--retry-all-errors"]
        subprocess.run([*ready, f"{url}/health/ready"], check=True, capture_output=True)
        yield url
    finally:
        subprocess.run(["docker", "rm", "-fv", container], capture_output=True)


@pytest.fixture
def run(monkeypatch, capfd, tmp_path, address):
    """One run for a new app. No secret may be in what it prints or in a command it starts."""
    monkeypatch.setattr(provision, "Account", Account)
    monkeypatch.setattr(provision.secrets, "token_hex", lambda size: f"{CANARY}-{size}")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"fields": [{"env": n, "source": "service"} for n in KEYS]}))
    commands, plain = [], subprocess.run

    def watched(command, **options):
        commands.append(command)
        return plain(command, **options)

    def call(bao, *argv, store=address):
        monkeypatch.setattr(provision, "call", bao.call)
        args = ["--app", "canary", "--env", "staging", "--manifest", str(manifest), *argv]
        settings = {"BAO_ADDR": "http://bao", "BAO_TOKEN": "writer-secret", "STORE_ADDR": store}
        with monkeypatch.context() as patch:
            patch.setattr(subprocess, "run", watched)
            code = provision.main(args, settings)
        out = capfd.readouterr()
        shown = out.out + out.err + json.dumps(commands)
        for secret in (CANARY, *ROOT_KEY, "writer-secret", *STORE.values()):
            assert len(secret) < 8 or secret not in shown
        return SimpleNamespace(code=code, said=out.out + out.err, commands=len(commands))

    return call


def test_a_new_app_gets_a_key_for_its_own_bucket_only(run, address, monkeypatch):
    other = Account(address, ROOT_KEY, OTHER[0], "other-bucket")
    other.make(other.look(None)[0], OTHER[1])
    bao = Bao()

    planned = run(bao)
    assert planned.code == 1 and "to make: bucket, policy, account" in planned.said
    assert not bao.versions and http(f"{address}/canary-todo", ROOT_KEY) == 404

    # A run that stops between the two stores: the next one makes the account of the stored key.
    with monkeypatch.context() as patch:
        patch.setattr(Account, "make", stopped)
        assert run(bao, "--apply").code == 3
    stored = dict(bao.data)
    first = run(bao, "--apply")
    assert bao.data == stored
    by_hand = [name for name in KEYS if not bao.data.get(name)]
    assert len(by_hand) == design_value("storage_keys_made_by_hand_for_a_new_app")
    assert first.code == 0, first.said
    key = tuple(bao.data[name] for name in KEYS)
    own, others = f"{address}/canary-todo", f"{address}/other-bucket"
    assert http(f"{own}/file", key, "PUT", "text") == 200
    assert http(f"{own}/file", key) == http(own, key) == http(own, key, "HEAD") == 200
    assert http(f"{others}/file", OTHER, "PUT", "text") == 200
    assert http(f"{others}/file", key) == http(others, key) == 403
    assert http(f"{others}/file", key, "PUT", "text") == 403
    assert http(f"{others}/file", key, "DELETE") == http(own, key, "DELETE") == 403
    assert http(f"{address}/new-bucket", key, "PUT") == 403
    assert http(f"{own}/file", OTHER) == 403

    writes, meta = bao.writes, dict(bao.meta)
    second = run(bao, "--apply")
    assert second.code == 0 and "nothing to change" in second.said
    assert (bao.writes, bao.meta) == (writes, meta) and http(f"{own}/file", key) == 200
    assert run(bao).code == 0

    # The entry lost its key, or holds another one: the account in the store is not replaced.
    for entry in (Bao(), Bao({**bao.data, "S3_SECRET_KEY": "typed-by-hand-secret"})):
        refused = run(entry, "--apply")
        assert refused.code == 1 and "not replaced" in refused.said and entry.writes == 0
    assert http(f"{own}/file", key) == 200

    # An account that someone gave more rights is named.
    other.rc("admin", "policy", "attach", "store", "readwrite", "--user", key[0])
    wider = run(bao)
    assert wider.code == 1 and "has other rights than its policy" in wider.said


def test_a_store_that_cannot_be_asked_is_not_a_pass_and_nothing_is_stored(run):
    bao = Bao()
    failed = run(bao, "--apply", store="http://127.0.0.1:9")
    assert failed.code == 3 and "cannot tell: object store" in failed.said and not bao.versions


def test_a_key_that_a_person_made_is_kept_and_the_store_is_not_asked(run):
    bao = Bao(STORE)
    assert run(bao, "--apply").commands == 0
    assert all(bao.data[name] == STORE[name] for name in KEYS)
