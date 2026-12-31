"""One run fills an app's entry from one source per variable and prints no value (#241)."""

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("provision", ROOT / "stacks/15-secrets/provision.py")
provision = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(provision)

DATA = "http://bao/v1/kv/data/canary/staging/app"
META = "http://bao/v1/kv/metadata/canary/staging/app"
STORE = {
    "POSTGRES_USER": "todo",
    "POSTGRES_DB": "todo",
    "POSTGRES_PASSWORD": "pg-secret",
    "DATABASE_URL": "postgresql://todo:pg-secret@canary-postgres:5432/todo",
    "REDIS_PASSWORD": "redis-secret",
    "REDIS_URL": "redis://:redis-secret@canary-redis:6379/0",
    "S3_ACCESS_KEY": "s3-id-secret",
    "S3_SECRET_KEY": "s3-key-secret",
    "LLM_API_KEY": "llm-secret",
    "NOTIFY_URLS": "mailto://mail-secret",
}


class Bao:
    """One KV v2 entry with its versions and custom metadata."""

    def __init__(self, data=None, cas_fails=False):
        self.versions = [dict(data)] if data else []
        self.meta, self.cas_fails, self.writes = {}, cas_fails, 0
        self.gone = set()

    def call(self, method, url, headers, body=None):
        base, _, query = url.partition("?version=")
        if base == DATA and method == "GET":
            number = int(query)
            if number in self.gone:
                return 404, {}
            return 200, {"data": {"data": dict(self.versions[number - 1])}}
        if base == DATA:
            if self.cas_fails or body["options"]["cas"] != len(self.versions):
                return 400, {}
            self.writes += 1
            self.versions.append(body["data"])
            return 200, {"data": {"version": len(self.versions)}}
        if base == META and method == "GET":
            if not self.versions:
                return 404, {}
            current = len(self.versions)
            return 200, {"data": {"current_version": current, "custom_metadata": self.meta or None}}
        if base == META:
            self.meta = body["custom_metadata"]
            return 204, {}
        raise AssertionError(f"unexpected call {method} {url}")

    def hand_edit(self, **values):
        self.versions.append({**self.versions[-1], **values})

    @property
    def data(self):
        return self.versions[-1]


@pytest.fixture
def run(monkeypatch, capsys, tmp_path):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "fields": [
                    {"env": "DATABASE_URL", "required": True},
                    {"env": "LLM_API_KEY", "source": "external", "required_in": ["staging"]},
                    {"env": "MAIL_KEY", "source": "external", "required": False},
                    {"env": "AUTH_TOKEN_SECRET", "source": "generated"},
                    {"env": "APP_PUBLIC_URL", "source": "platform"},
                ]
            }
        )
    )

    def call(bao, *argv, **external):
        monkeypatch.setattr(provision, "call", bao.call)
        settings = {"BAO_ADDR": "http://bao", "BAO_TOKEN": "writer-secret"}
        settings.update({f"EXTERNAL_{name}": value for name, value in external.items()})
        args = ["--app", "canary", "--env", "staging", "--manifest", str(manifest), *argv]
        code = provision.main(args, settings)
        out = capsys.readouterr()
        said = out.out + out.err
        held = [value for version in bao.versions for value in version.values()]
        for value in [*held, *external.values(), settings["BAO_TOKEN"]]:
            # Short values ("todo") are plain words of the report.
            assert len(value) < 8 or value not in said
        return code, said

    return call


def test_an_empty_store_is_filled_and_a_second_run_changes_nothing(run):
    bao = Bao()
    code, said = run(bao, "--apply", LLM_API_KEY="llm-secret")
    # The object store account is not made by code yet, so the run names it.
    assert code == 1 and "missing: S3_ACCESS_KEY, S3_SECRET_KEY" in said
    made = bao.data
    assert made["DATABASE_URL"] == (
        f"postgresql://todo:{made['POSTGRES_PASSWORD']}@postgres:5432/todo"
    )
    assert made["REDIS_URL"] == f"redis://:{made['REDIS_PASSWORD']}@redis:6379/0"
    assert made["APP_PUBLIC_URL"].startswith("https://") and len(made["AUTH_TOKEN_SECRET"]) == 64
    assert "S3_ACCESS_KEY" not in made
    run(bao, "--apply", LLM_API_KEY="llm-secret")
    assert bao.writes == 1


def test_adopting_a_hand_filled_store_replaces_no_value(run):
    bao = Bao(STORE)
    code, said = run(bao)
    assert code == 1 and bao.writes == 0 and "not yet adopted" in said
    assert run(bao, "--apply")[0] == 0
    assert all(bao.data[name] == value for name, value in STORE.items())
    assert bao.meta == {"synced_version": str(len(bao.versions)), "from_outside": "LLM_API_KEY"}
    code, said = run(bao)
    assert code == 0 and "nothing to do" in said
    assert "no declared source, kept: NOTIFY_URLS" in said


def test_a_new_value_at_the_source_is_copied(run):
    bao = Bao(STORE)
    run(bao, "--apply", LLM_API_KEY="llm-secret")
    code, said = run(bao, "--apply", LLM_API_KEY="next-llm-secret")
    assert code == 0 and "update: LLM_API_KEY" in said
    assert bao.data["LLM_API_KEY"] == "next-llm-secret"


@pytest.mark.parametrize(
    "decision, kept",
    [("--accept-hand-edits", "hand-secret"), ("--revert-hand-edits", "redis-secret")],
)
def test_a_change_by_hand_is_named_and_waits_for_a_person(run, decision, kept):
    bao = Bao(STORE)
    run(bao, "--apply")
    bao.hand_edit(
        REDIS_PASSWORD="hand-secret", REDIS_URL="redis://:hand-secret@canary-redis:6379/0"
    )
    writes = bao.writes
    code, said = run(bao)
    assert code == 1 and "changed by hand since the last run: REDIS_PASSWORD, REDIS_URL" in said
    code, said = run(bao, "--apply")
    assert code == 1 and "refused" in said and bao.writes == writes
    assert run(bao, "--apply", decision)[0] == 0
    assert bao.data["REDIS_PASSWORD"] == kept
    assert run(bao)[0] == 0


def test_a_hand_change_of_a_sourced_value_is_not_accepted_over_its_source(run):
    bao = Bao(STORE)
    run(bao, "--apply", LLM_API_KEY="llm-secret")
    bao.hand_edit(LLM_API_KEY="hand-secret")
    code, said = run(bao, "--apply", "--accept-hand-edits", LLM_API_KEY="llm-secret")
    assert code == 1 and "conflict" in said and bao.data["LLM_API_KEY"] == "hand-secret"
    assert run(bao, "--apply", "--revert-hand-edits", LLM_API_KEY="llm-secret")[0] == 0
    assert bao.data["LLM_API_KEY"] == "llm-secret"


def test_a_first_run_does_not_replace_a_stored_value_unless_it_is_named(run):
    bao = Bao(STORE)
    code, said = run(bao, "--apply", LLM_API_KEY="other-secret")
    assert code == 1 and "conflict" in said and bao.writes == 0
    assert run(bao, "--apply", "--overwrite", "LLM_API_KEY", LLM_API_KEY="other-secret")[0] == 0
    assert bao.data["LLM_API_KEY"] == "other-secret"


def test_the_password_inside_a_url_is_kept_and_a_differing_url_is_a_conflict(run):
    without_password = {k: v for k, v in STORE.items() if k != "POSTGRES_PASSWORD"}
    bao = Bao(without_password)
    assert run(bao, "--apply")[0] == 0
    assert bao.data["POSTGRES_PASSWORD"] == "pg-secret"
    bao = Bao({**STORE, "DATABASE_URL": "postgresql://todo:stale-secret@postgres:5432/todo"})
    code, said = run(bao, "--apply")
    assert code == 1 and "DATABASE_URL" in said and bao.writes == 0


def test_a_required_outside_value_that_is_absent_is_named(run):
    bao = Bao({k: v for k, v in STORE.items() if k != "LLM_API_KEY"})
    code, said = run(bao, "--apply")
    assert code == 1
    assert "missing: LLM_API_KEY" in said and "missing, optional: MAIL_KEY" in said


@pytest.mark.parametrize(
    "bao, external",
    [
        (Bao(cas_fails=True), {}),
        (Bao(STORE), {"LLM_API_KEY": "has'quote-secret"}),
        (Bao(STORE), {"POSTGRES_PASSWORD": "typed-secret"}),
    ],
)
def test_what_cannot_be_done_is_not_a_pass(run, bao, external):
    code, said = run(bao, "--apply", **external)
    assert code == 3 and "cannot tell" in said and bao.writes == 0


def test_the_released_manifest_of_the_canary_leads_to_every_store_password(monkeypatch, capsys):
    bao = Bao()
    monkeypatch.setattr(provision, "call", bao.call)
    settings = {"BAO_ADDR": "http://bao", "BAO_TOKEN": "t"}
    assert provision.main(["--app", "canary", "--env", "staging", "--apply"], settings) == 1
    assert {"POSTGRES_PASSWORD", "DATABASE_URL", "REDIS_PASSWORD", "REDIS_URL"} <= set(bao.data)


def test_replacing_the_password_of_a_url_keeps_its_host_and_database(run):
    stale = "postgresql://todo:stale-secret@canary-postgres:5432/todo?sslmode=disable"
    bao = Bao({**STORE, "DATABASE_URL": stale, "POSTGRES_PASSWORD": "a@b:c/d-secret"})
    assert run(bao, "--apply", "--overwrite", "DATABASE_URL")[0] == 0
    assert bao.data["DATABASE_URL"] == (
        "postgresql://todo:a%40b%3Ac%2Fd-secret@canary-postgres:5432/todo?sslmode=disable"
    )
    assert run(bao)[0] == 0


def test_a_hand_change_of_a_copied_value_needs_its_source_to_be_accepted(run):
    bao = Bao(STORE)
    run(bao, "--apply", LLM_API_KEY="llm-secret")
    bao.hand_edit(LLM_API_KEY="urgent-secret")
    code, said = run(bao, "--apply", "--accept-hand-edits")
    assert code == 1 and "change LLM_API_KEY at its source" in said
    assert run(bao, "--apply", "--accept-hand-edits", LLM_API_KEY="urgent-secret")[0] == 0
    assert run(bao, "--apply", LLM_API_KEY="urgent-secret")[0] == 0
    assert bao.data["LLM_API_KEY"] == "urgent-secret"


def test_a_lost_last_written_version_or_a_deleted_latest_one_is_not_passed_over(run):
    bao = Bao(STORE)
    run(bao, "--apply")
    synced = len(bao.versions)
    bao.hand_edit(REDIS_PASSWORD="hand-secret", REDIS_URL="redis://:hand-secret@redis:6379/0")
    bao.gone = {synced}
    writes = bao.writes
    code, said = run(bao, "--apply")
    assert code == 1 and "is gone" in said and bao.writes == writes
    assert run(bao, "--apply", "--accept-hand-edits")[0] == 0
    bao.gone = {len(bao.versions)}
    code, said = run(bao, "--apply")
    assert code == 3 and "is deleted" in said and bao.writes == writes
