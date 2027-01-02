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
STORE_ENTRY = "http://bao/v1/kv/{}/rustfs/staging/app"
STORE_ROOT = {"RUSTFS_ACCESS_KEY": "root-id-secret", "RUSTFS_SECRET_KEY": "root-key-secret"}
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
    """One KV v2 entry with its versions and custom metadata, with OpenBao's metadata limits."""

    def __init__(self, data=None, cas_fails=False):
        self.versions = [dict(data)] if data else []
        self.meta, self.cas_fails, self.writes = None, cas_fails, 0
        self.gone, self.meta_fails, self.meta_writes = set(), set(), 0

    def call(self, method, url, headers, body=None):
        base, _, query = url.partition("?version=")
        if (method, base) == ("GET", STORE_ENTRY.format("metadata")):
            return 200, {"data": {"current_version": 1}}
        if (method, base) == ("GET", STORE_ENTRY.format("data")):
            return 200, {"data": {"data": STORE_ROOT}}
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
            if not self.versions and self.meta is None:
                return 404, {}
            current = len(self.versions)
            return 200, {"data": {"current_version": current, "custom_metadata": self.meta}}
        if base == META:
            self.meta_writes += 1
            if self.meta_writes in self.meta_fails:
                return 503, {}
            custom = body["custom_metadata"]
            if len(custom) > 64 or not all(1 <= len(v.encode()) <= 512 for v in custom.values()):
                return 400, {}
            self.meta = custom
            return 204, {}
        raise AssertionError(f"unexpected call {method} {url}")

    def hand_edit(self, **values):
        self.versions.append({**self.versions[-1], **values})

    @property
    def data(self):
        return self.versions[-1]


class FakeAccount:
    """The account in the object store; `test_object_store.py` tries the real one."""

    def __init__(self, _address, _admin, name, _bucket):
        self.name = name

    def look(self, _secret):
        return [] if self.name in FakeAccount.made else ["account"], []

    def make(self, _missing, secret):
        FakeAccount.made[self.name] = secret


@pytest.fixture(autouse=True)
def object_store(monkeypatch):
    monkeypatch.setattr(FakeAccount, "made", {}, raising=False)
    monkeypatch.setattr(provision, "Account", FakeAccount)
    return FakeAccount.made


@pytest.fixture
def run(monkeypatch, capsys, tmp_path):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "fields": [
                    {"env": "DATABASE_URL", "source": "generated", "required": True},
                    {"env": "LLM_API_KEY", "source": "external", "required_in": ["staging"]},
                    {"env": "MAIL_KEY", "source": "external", "required": False},
                    {"env": "AUTH_TOKEN_SECRET", "source": "generated"},
                    {"env": "APP_PUBLIC_URL", "source": "platform"},
                ]
            }
        )
    )

    def call(bao, *argv, **external):
        """A run with the model key supplied; None leaves a value out."""
        monkeypatch.setattr(provision, "call", bao.call)
        external = {"LLM_API_KEY": "llm-secret", **external}
        external = {name: value for name, value in external.items() if value is not None}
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


def test_an_empty_store_is_filled_and_a_second_run_changes_nothing(run, object_store):
    bao = Bao()
    assert run(bao)[0] == 1 and not bao.versions and not object_store
    assert run(bao, "--apply")[0] == 0
    made = bao.data
    assert made["DATABASE_URL"] == (
        f"postgresql://todo:{made['POSTGRES_PASSWORD']}@postgres:5432/todo"
    )
    assert made["REDIS_URL"] == f"redis://:{made['REDIS_PASSWORD']}@redis:6379/0"
    assert made["APP_PUBLIC_URL"].startswith("https://") and len(made["AUTH_TOKEN_SECRET"]) == 64
    assert object_store == {made["S3_ACCESS_KEY"]: made["S3_SECRET_KEY"]}
    assert run(bao, "--apply")[0] == 0
    assert bao.writes == 1


@pytest.mark.parametrize("kept", ["S3_ACCESS_KEY", "S3_SECRET_KEY"])
def test_a_key_that_a_person_made_or_began_is_left_to_them(run, object_store, kept):
    [other] = {"S3_ACCESS_KEY", "S3_SECRET_KEY"} - {kept}
    bao = Bao({name: value for name, value in STORE.items() if name != other})
    code, said = run(bao, "--apply")
    assert code == 1 and f"missing: {other}" in said
    assert other not in bao.data and bao.data[kept] == STORE[kept] and not object_store
    assert run(Bao(STORE), "--apply")[0] == 0 and not object_store


def test_adopting_a_hand_filled_store_replaces_no_value(run):
    bao = Bao(STORE)
    code, said = run(bao)
    assert code == 1 and bao.writes == 0 and "not yet adopted" in said
    assert run(bao, "--apply")[0] == 0
    assert all(bao.data[name] == value for name, value in STORE.items())
    assert bao.meta == {
        "synced_version": str(len(bao.versions)),
        "source1": "APP_PUBLIC_URL,LLM_API_KEY",
        "outside1": "LLM_API_KEY",
    }
    code, said = run(bao)
    assert code == 0 and "nothing to do" in said
    assert "no declared source, kept: NOTIFY_URLS" in said


def test_a_new_value_at_the_source_is_copied(run):
    bao = Bao(STORE)
    run(bao, "--apply")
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
    run(bao, "--apply")
    bao.hand_edit(LLM_API_KEY="hand-secret")
    code, said = run(bao, "--apply", "--accept-hand-edits")
    assert code == 1 and "conflict" in said and bao.data["LLM_API_KEY"] == "hand-secret"
    assert run(bao, "--apply", "--revert-hand-edits")[0] == 0
    assert bao.data["LLM_API_KEY"] == "llm-secret"


def test_an_accepted_rotation_by_hand_is_not_undone_by_the_old_source(run):
    bao = Bao(STORE)
    run(bao, "--apply")
    bao.hand_edit(LLM_API_KEY="urgent-secret")
    code, said = run(bao, "--apply", "--accept-hand-edits", LLM_API_KEY=None)
    assert code == 3 and "not compared, its source was not supplied: LLM_API_KEY" in said
    code, said = run(bao, "--apply")
    assert code == 1 and "conflict" in said and bao.data["LLM_API_KEY"] == "urgent-secret"
    assert run(bao, "--apply", LLM_API_KEY="urgent-secret")[0] == 0


def test_a_value_never_seen_equal_to_its_source_is_not_replaced(run):
    bao = Bao(STORE)
    assert run(bao, "--apply", LLM_API_KEY=None)[0] == 3
    code, said = run(bao, "--apply", LLM_API_KEY="stale-secret")
    assert code == 1 and "conflict" in said and bao.data["LLM_API_KEY"] == "llm-secret"


def test_a_copied_value_whose_source_is_absent_is_not_called_in_sync(run):
    bao = Bao(STORE)
    run(bao, "--apply")
    code, said = run(bao, LLM_API_KEY=None)
    assert code == 3 and "cannot tell" in said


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


def test_replacing_the_password_of_a_url_keeps_its_host_and_database(run):
    stale = "postgresql://todo:stale-secret@canary-postgres:5432/todo?sslmode=disable"
    bao = Bao({**STORE, "DATABASE_URL": stale, "POSTGRES_PASSWORD": "a@b:c/d-secret"})
    assert run(bao, "--apply", "--overwrite", "DATABASE_URL")[0] == 0
    assert bao.data["DATABASE_URL"] == (
        "postgresql://todo:a%40b%3Ac%2Fd-secret@canary-postgres:5432/todo?sslmode=disable"
    )
    assert run(bao)[0] == 0


def test_a_required_outside_value_that_is_absent_is_named(run):
    bao = Bao({k: v for k, v in STORE.items() if k != "LLM_API_KEY"})
    code, said = run(bao, "--apply", LLM_API_KEY=None)
    assert code == 1
    assert "missing: LLM_API_KEY" in said and "missing, optional: MAIL_KEY" in said


@pytest.mark.parametrize(
    "bao, external",
    [
        (Bao(cas_fails=True), {}),
        (Bao(STORE), {"LLM_API_KEY": "has'quote-secret"}),
        (Bao(STORE), {"LLM_API_KEY": "has\x00nul-secret"}),
        (Bao(STORE), {"POSTGRES_PASSWORD": "typed-secret"}),
        (Bao(STORE), {"LLM_APIKEY": "typo-secret"}),
        (Bao(STORE), {"LLM_API_KEY": ""}),
    ],
)
def test_what_cannot_be_done_is_not_a_pass(run, bao, external):
    code, said = run(bao, "--apply", **external)
    assert code == 3 and "cannot tell" in said and bao.writes == 0


def test_a_stored_url_that_cannot_be_parsed_is_not_quoted(run):
    bao = Bao({**STORE, "DATABASE_URL": "postgresql://todo:S3CRET\uff1fPASS@postgres:5432/todo"})
    code, said = run(bao, "--apply")
    assert code == 3 and "S3CRET" not in said and bao.writes == 0


def test_a_record_that_fails_after_the_write_is_picked_up_by_the_next_run(run):
    bao = Bao(STORE)
    run(bao, "--apply")
    bao.meta_fails = {bao.meta_writes + 2}  # the intent lands, the record after the write fails
    code, said = run(bao, "--apply", LLM_API_KEY="next-llm-secret")
    assert code == 3 and "is written" in said and bao.data["LLM_API_KEY"] == "next-llm-secret"
    bao.hand_edit(NOTIFY_URLS="mailto://hand-secret")
    code, said = run(bao, LLM_API_KEY="next-llm-secret")
    assert "changed by hand since the last run: NOTIFY_URLS\n" in said
    assert run(bao, "--apply", "--accept-hand-edits", LLM_API_KEY="next-llm-secret")[0] == 0
    code, said = run(bao, "--apply", LLM_API_KEY="third-llm-secret")
    assert code == 0 and bao.data["LLM_API_KEY"] == "third-llm-secret"


@pytest.mark.parametrize("failure", ["the intent", "the data"])
def test_a_write_that_does_not_happen_leaves_no_false_hand_change(run, failure):
    bao = Bao(STORE)
    run(bao, "--apply")
    writes = bao.writes
    if failure == "the intent":
        bao.meta_fails = {bao.meta_writes + 1}
    else:
        bao.cas_fails = True
    assert run(bao, "--apply", LLM_API_KEY="next-llm-secret")[0] == 3
    assert bao.writes == writes
    bao.cas_fails = False
    bao.hand_edit(NOTIFY_URLS="mailto://hand-secret")  # takes the version number meant for us
    code, said = run(bao, LLM_API_KEY="next-llm-secret")
    assert "changed by hand since the last run: NOTIFY_URLS\n" in said


def test_many_copied_names_fit_the_metadata_limits(run):
    many = {f"PROVIDER_API_TOKEN_NUMBER_{n:02d}": f"token-value-{n:02d}" for n in range(40)}
    bao = Bao({**STORE, **many})
    assert run(bao, "--apply", **many)[0] == 0
    assert {"source1", "source2"} <= set(bao.meta)
    assert run(bao, **many)[0] == 0


def test_the_released_manifest_of_the_canary_leads_to_every_store_password(monkeypatch, capsys):
    bao = Bao()
    monkeypatch.setattr(provision, "call", bao.call)
    settings = {"BAO_ADDR": "http://bao", "BAO_TOKEN": "t"}
    assert provision.main(["--app", "canary", "--env", "staging", "--apply"], settings) == 0
    assert {"POSTGRES_PASSWORD", "DATABASE_URL", "REDIS_PASSWORD", "REDIS_URL"} <= set(bao.data)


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


def test_an_accepted_change_by_hand_does_not_make_the_source_forgotten(run):
    bao = Bao(STORE)
    run(bao, "--apply", NOTIFY_URLS="mailto://mail-secret")  # no manifest field declares it
    bao.hand_edit(NOTIFY_URLS="mailto://hand-secret")
    assert run(bao, "--apply", "--accept-hand-edits")[0] == 3
    code, said = run(bao)
    assert code == 3 and "not compared, its source was not supplied: NOTIFY_URLS" in said


def test_a_name_that_only_the_compose_file_reads_can_be_supplied(run):
    bao = Bao()
    run(bao, "--apply", OPENPANEL_CLIENT_ID="client-id-secret")
    assert bao.data["OPENPANEL_CLIENT_ID"] == "client-id-secret"


def test_an_empty_stored_value_with_no_source_is_missing_and_not_uncomparable(run):
    bao = Bao({**STORE, "MAIL_KEY": ""})
    code, said = run(bao, "--apply")
    assert code == 0 and "missing, optional: MAIL_KEY" in said and "not compared" not in said


def test_a_service_issued_value_stays_synced_without_external_input(monkeypatch, capsys, tmp_path):
    manifest = tmp_path / "service-manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "fields": [
                    {"env": "DATABASE_URL", "source": "generated", "required": True},
                    {"env": "OPENPANEL_CLIENT_SECRET", "source": "service"},
                ]
            }
        )
    )
    bao = Bao(STORE)
    monkeypatch.setattr(provision, "call", bao.call)

    def invoke(*args, **external):
        settings = {"BAO_ADDR": "http://bao", "BAO_TOKEN": "tok"}
        settings |= {f"EXTERNAL_{k}": v for k, v in external.items()}
        argv = ["--app", "canary", "--env", "staging", "--manifest", str(manifest), *args]
        code = provision.main(argv, settings)
        return code, capsys.readouterr().out

    assert invoke("--apply", OPENPANEL_CLIENT_SECRET="sec_1")[0] == 0
    assert bao.data["OPENPANEL_CLIENT_SECRET"] == "sec_1"
    code, said = invoke()
    assert code == 0 and "nothing to do" in said and "not compared" not in said
    default_manifest = tmp_path / "default-manifest.json"
    default_manifest.write_text(json.dumps({"fields": [{"env": "DATABASE_URL", "required": True}]}))
    code = provision.main(
        ["--app", "canary", "--env", "staging", "--manifest", str(default_manifest)],
        {"BAO_ADDR": "http://bao", "BAO_TOKEN": "tok"},
    )
    said = capsys.readouterr().out
    assert code == 0 and "nothing to do" in said and "not compared" not in said
    code, said = invoke("--apply", OPENPANEL_CLIENT_SECRET="sec_2")
    assert code == 0 and bao.data["OPENPANEL_CLIENT_SECRET"] == "sec_2"
    bao.hand_edit(OPENPANEL_CLIENT_SECRET="hand_secret")
    code, said = invoke("--apply", OPENPANEL_CLIENT_SECRET="sec_3")
    assert code == 1 and "changed by hand" in said


class _PathBao(Bao):
    def __init__(self, path: str, data=None):
        super().__init__(data)
        self.data_url = f"http://bao/v1/kv/data/{path}"
        self.meta_url = f"http://bao/v1/kv/metadata/{path}"

    def call(self, method, url, headers, body=None):
        return super().call(
            method,
            url.replace(self.data_url, DATA).replace(self.meta_url, META),
            headers,
            body,
        )


def _kv_mock(stores):
    def call(method, url, headers, body=None):
        if "/v1/kv/data/" in url:
            path = url.split("/v1/kv/data/", 1)[1].split("?version=", 1)[0]
            bao = stores.setdefault(path, _PathBao(path))
            return bao.call(method, url, headers, body)
        if "/v1/kv/metadata/" in url:
            path = url.split("/v1/kv/metadata/", 1)[1]
            bao = stores.setdefault(path, _PathBao(path))
            return bao.call(method, url, headers, body)
        raise AssertionError(f"unexpected call {method} {url}")

    return call


def test_portal_production_generates_missing_and_preserves_fallbacks(monkeypatch, capsys):
    stores = {}
    monkeypatch.setattr(provision, "call", _kv_mock(stores))

    def invoke(*args, **external):
        settings = {"BAO_ADDR": "http://bao", "BAO_TOKEN": "tok-secret"}
        settings |= {f"EXTERNAL_{k}": v for k, v in external.items()}
        code = provision.main(["--app", "portal", "--env", "production", *args], settings)
        out = capsys.readouterr()
        return code, out.out + out.err

    # Empty store without external GH_ADMIN_RO_TOKEN: generates reader + platform keys, exits 1.
    code, said = invoke("--apply")
    assert code == 1 and "missing: GH_ADMIN_RO_TOKEN" in said
    data = stores["portal/production/app"].data
    assert data["OTLP_CLICKHOUSE_READER_PASSWORD"] and data["SIGNOZ_JWT_SECRET"]
    assert data["OTLP_CLICKHOUSE_PASSWORD"] and data["ANALYTICS_PG_PASSWORD"]
    assert data["ANALYTICS_PG_PASSWORD"] not in said

    # Supplying GH_ADMIN_RO_TOKEN completes it; a second run changes nothing.
    assert invoke("--apply", GH_ADMIN_RO_TOKEN="ghp-fake-token")[0] == 0
    writes = stores["portal/production/app"].writes
    code, said = invoke(GH_ADMIN_RO_TOKEN="ghp-fake-token")
    assert code == 0 and "nothing to do" in said
    assert stores["portal/production/app"].writes == writes

    # Fallback keys already present in production are preserved without adding primary duplicates.
    fb_stores = {
        "portal/production/app": _PathBao(
            "portal/production/app",
            {
                "OTLP_CLICKHOUSE_READER_PASSWORD": "existing-reader-pw",
                "GH_ADMIN_RO_TOKEN": "ghp-fake-token",
                "SIGNOZ_JWT_SECRET": "existing-jwt-secret",
                "CLICKHOUSE_PASSWORD": "existing-ch-password",
                "POSTGRES_PASSWORD": "existing-pg-password",
                "REDIS_PASSWORD": "existing-rd-password",
                "COOKIE_SECRET": "existing-cookie-secret",
                "FEISHU_APP_SECRET": "existing-feishu-secret",
            },
        )
    }
    monkeypatch.setattr(provision, "call", _kv_mock(fb_stores))
    code, said = invoke("--apply", GH_ADMIN_RO_TOKEN="ghp-fake-token")
    assert code == 0
    assert "OTLP_CLICKHOUSE_PASSWORD" not in fb_stores["portal/production/app"].data
    assert "ANALYTICS_PG_PASSWORD" not in fb_stores["portal/production/app"].data
    code, said = invoke(GH_ADMIN_RO_TOKEN="ghp-fake-token")
    assert code == 0 and "nothing to do" in said


def test_backup_host_dokploy00_imports_external_keys_and_names_missing(monkeypatch, capsys):
    stores = {}
    monkeypatch.setattr(provision, "call", _kv_mock(stores))
    all_ext = {
        "BACKUP_AGE_PUBKEY": "age1examplepubkey",
        "OWNER_R2_ACCESS_KEY": "r2-ak-secret",
        "OWNER_R2_SECRET_KEY": "r2-sk-secret",
        "OWNER_R2_BUCKET": "infra3-cold-backups",
        "OWNER_R2_S3_ENDPOINT": "https://example.r2.cloudflarestorage.com",
    }

    def invoke(*args, **external):
        settings = {"BAO_ADDR": "http://bao", "BAO_TOKEN": "tok-secret"}
        settings |= {f"EXTERNAL_{k}": v for k, v in external.items()}
        code = provision.main(["--backup-host", "dokploy00", *args], settings)
        out = capsys.readouterr()
        return code, out.out + out.err

    # Missing external values fail non-zero and name every missing key.
    code, said = invoke("--apply", BACKUP_AGE_PUBKEY="age1examplepubkey")
    assert code == 1 and "missing:" in said and "OWNER_R2_SECRET_KEY" in said
    assert "age1examplepubkey" not in said

    # Full set writes cleanly; second dry-run reports nothing to do.
    assert invoke("--apply", **all_ext)[0] == 0
    assert set(stores["backup/production/dokploy00"].data) == set(all_ext)
    code, said = invoke(**all_ext)
    assert code == 0 and "nothing to do" in said


def test_approle_host_dokploy00_creates_0600_and_is_idempotent(monkeypatch, capsys, tmp_path):
    roles = {
        "infra3-openbao-snapshot": ("rid-snap-0001", "sid-snap-0001"),
        "infra3-backup-production-dokploy00": ("rid-bkp-0001", "sid-bkp-0001"),
        "infra3-snapshot-trigger": ("rid-trig-0001", "sid-trig-0001"),
    }
    issued = []

    def fake_call(method, url, headers, body=None):
        if method == "GET" and url.endswith("/role-id"):
            role = url.split("/role/")[1].split("/")[0]
            return 200, {"data": {"role_id": roles[role][0]}}
        if method == "POST" and url.endswith("/secret-id"):
            role = url.split("/role/")[1].split("/")[0]
            issued.append(role)
            return 200, {"data": {"secret_id": roles[role][1]}}
        if method == "POST" and url.endswith("/v1/auth/approle/login"):
            ok = (body["role_id"], body["secret_id"]) in roles.values()
            return (200, {"auth": {"client_token": "tok"}}) if ok else (400, {})
        raise AssertionError(f"unexpected call {method} {url}")

    monkeypatch.setattr(provision, "call", fake_call)
    adir = tmp_path / "approle"
    settings = {"BAO_ADDR": "http://bao", "BAO_TOKEN": "tok-secret"}
    argv = ["--approle-host", "dokploy00", "--approle-dir", str(adir)]

    code = provision.main(argv, settings)
    out = capsys.readouterr().out
    assert code == 1 and "snapshot-role_id" in out and "rid-snap-0001" not in out

    code = provision.main([*argv, "--apply"], settings)
    out = capsys.readouterr().out
    assert code == 0 and len(issued) == 3 and "sid-snap-0001" not in out
    for name in (
        "snapshot-role_id",
        "snapshot-secret_id",
        "backup-env-role_id",
        "backup-env-secret_id",
        "trigger-role_id",
        "trigger-secret_id",
    ):
        p = adir / name
        assert p.is_file() and (p.stat().st_mode & 0o777) == 0o600

    # Second run validates via login and rotates nothing.
    assert provision.main([*argv, "--apply"], settings) == 0
    assert len(issued) == 3
    assert "nothing to do" in capsys.readouterr().out


def test_multiline_external_value_syncs_and_second_run_without_service_vars_exits_zero(
    tmp_path, monkeypatch, capsys
):
    manifest = tmp_path / "multiline-manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "fields": [
                    {"env": "DATABASE_URL", "source": "generated", "required": True},
                    {"env": "NOTIFY_URLS", "source": "external", "required": True},
                    {"env": "LLM_API_KEY", "source": "external", "required": True},
                    {"env": "OPENPANEL_CLIENT_SECRET", "source": "service"},
                ]
            }
        )
    )
    notify = "reminder=mailtos://a-secret\nmail=mailtos://b-secret"
    bao = Bao({**STORE, "NOTIFY_URLS": notify})
    monkeypatch.setattr(provision, "call", bao.call)

    def invoke(*args, **external):
        settings = {"BAO_ADDR": "http://bao", "BAO_TOKEN": "tok"}
        settings |= {f"EXTERNAL_{k}": v for k, v in external.items()}
        argv = ["--app", "canary", "--env", "staging", "--manifest", str(manifest), *args]
        code = provision.main(argv, settings)
        captured = capsys.readouterr()
        said = captured.out + captured.err
        assert "a-secret" not in said and "b-secret" not in said
        return code, said

    assert (
        invoke(
            "--apply",
            NOTIFY_URLS=notify,
            LLM_API_KEY="llm-secret",
            OPENPANEL_CLIENT_SECRET="sec-1",
        )[0]
        == 0
    )
    assert bao.data["NOTIFY_URLS"] == notify
    code, said = invoke(NOTIFY_URLS=notify, LLM_API_KEY="llm-secret")
    assert code == 0 and "nothing to do" in said and "not compared" not in said


@pytest.mark.parametrize(
    "missing_field",
    [
        {"env": "API_TOKEN", "sensitive": True},
        {"env": "REQUIRED_FLAG", "required": True},
        {"env": "STAGING_FLAG", "required_in": ["staging"]},
    ],
)
def test_source_annotated_manifest_refuses_unsourced_sensitive_or_required_fields(
    tmp_path, monkeypatch, capsys, missing_field
):
    manifest = tmp_path / "unsourced.json"
    manifest.write_text(
        json.dumps(
            {
                "fields": [
                    {"env": "DATABASE_URL", "source": "generated", "required": True},
                    {"env": "REMINDER_SWEEP_CRON", "required": False, "sensitive": False},
                    missing_field,
                ]
            }
        )
    )
    bao = Bao()
    monkeypatch.setattr(provision, "call", bao.call)
    code = provision.main(
        ["--app", "canary", "--env", "staging", "--manifest", str(manifest), "--apply"],
        {"BAO_ADDR": "http://bao", "BAO_TOKEN": "tok"},
    )
    said = capsys.readouterr().err
    assert code == 3 and "no source declared in manifest for:" in said
    assert missing_field["env"] in said and bao.writes == 0


def test_source_annotated_manifest_allows_optional_unsourced_field(tmp_path, monkeypatch, capsys):
    manifest = tmp_path / "opt-unsourced.json"
    manifest.write_text(
        json.dumps(
            {
                "fields": [
                    {"env": "DATABASE_URL", "source": "generated", "required": True},
                    {"env": "REMINDER_SWEEP_CRON", "required": False, "sensitive": False},
                ]
            }
        )
    )
    bao = Bao(STORE)
    monkeypatch.setattr(provision, "call", bao.call)
    code = provision.main(
        ["--app", "canary", "--env", "staging", "--manifest", str(manifest), "--apply"],
        {"BAO_ADDR": "http://bao", "BAO_TOKEN": "tok"},
    )
    assert code == 0 and "no source declared" not in capsys.readouterr().err


def test_app_public_url_and_platform_fields_follow_manifest_source(tmp_path, monkeypatch, capsys):
    manifest = tmp_path / "platform.json"
    manifest.write_text(
        json.dumps(
            {
                "fields": [
                    {"env": "DATABASE_URL", "source": "generated", "required": True},
                    {"env": "APP_PUBLIC_URL", "source": "external", "required": True},
                    {"env": "PORT", "source": "platform"},
                ]
            }
        )
    )
    bao = Bao(STORE)
    monkeypatch.setattr(provision, "call", bao.call)

    def invoke(*args, **external):
        settings = {"BAO_ADDR": "http://bao", "BAO_TOKEN": "tok"}
        settings |= {f"EXTERNAL_{k}": v for k, v in external.items()}
        code = provision.main(
            ["--app", "canary", "--env", "staging", "--manifest", str(manifest), *args],
            settings,
        )
        out = capsys.readouterr()
        return code, out.out + out.err

    # External APP_PUBLIC_URL follows EXTERNAL_APP_PUBLIC_URL instead of names.encode.
    code, said = invoke("--apply", APP_PUBLIC_URL="https://custom.example.test")
    assert code == 0 and bao.data["APP_PUBLIC_URL"] == "https://custom.example.test"
    # Platform-owned fields cannot be supplied via EXTERNAL_*.
    code, said = invoke("--apply", APP_PUBLIC_URL="https://custom.example.test", PORT="9000")
    assert code == 3 and "PORT is made by this script" in said


def test_real_canary_manifest_populates_platform_and_app_settings_without_identity(
    monkeypatch, capsys
):
    bao = Bao()
    monkeypatch.setattr(provision, "call", bao.call)
    settings = {
        "BAO_ADDR": "http://bao",
        "BAO_TOKEN": "tok",
        "EXTERNAL_LLM_API_KEY": "llm-test-secret",
        "EXTERNAL_NOTIFY_URLS": "mailto://notify-test-secret",
    }
    code = provision.main(["--app", "canary", "--env", "staging", "--apply"], settings)
    out = capsys.readouterr()
    said = out.out + out.err
    assert code == 0 and "missing: " not in said
    assert "llm-test-secret" not in said and "notify-test-secret" not in said
    expected = {
        "APP_PUBLIC_URL": "https://infra3-staging.xiaozai.win",
        "S3_ENDPOINT": "http://s3-staging.in.zitian.party:9000",
        "S3_BUCKET": "canary-todo",
        "S3_REGION": "us-east-1",
        "OTEL_EXPORTER_OTLP_ENDPOINT": "http://otlp.in.zitian.party:4318",
        "OTEL_SERVICE_NAME": "infra3-canary-staging",
        "OPENPANEL_API_URL": "http://analytics.in.zitian.party:3000",
        "OPENPANEL_SCRIPT_URL": "https://events.xiaozai.win/op1.js",
        "PREFECT_API_URL": "http://prefect:4200/api",
        "JOBS_QUEUE": "canary-staging",
        "FORWARDED_ALLOW_IPS": "dokploy-traefik,gateway00.in.zitian.party",
        "GITHUB_ACTIONS": "false",
        "LLM_BASE_URL": "https://api.z.ai/api/coding/paas/v4",
        "LLM_PROVIDER": "zai",
        "LLM_SMALL_MODEL": "glm-5.3-flash",
        "CANARY_DOMAIN": "infra3-staging.xiaozai.win",
        "CANARY_SERVICE_NAME": "canary-staging",
        "REDIS_KEY_PREFIX": "canary:staging:",
        "S3_KEY_PREFIX": "canary/staging/",
    }
    for key, val in expected.items():
        assert bao.data[key] == val, key
    for identity_key in (
        "PORT",
        "ENVIRONMENT",
        "SERVICE_VERSION",
        "GIT_COMMIT_SHA",
        "IMAGE_DIGEST",
        "CONFIGURATION_SHA256",
        "RELEASE_ID",
        "INFRA_SERVICE_ID",
    ):
        assert identity_key not in bao.data, identity_key
    writes = bao.writes
    code2 = provision.main(["--app", "canary", "--env", "staging"], settings)
    out2 = capsys.readouterr()
    assert code2 == 0 and "nothing to do" in out2.out
    assert "add:" not in out2.out and "update:" not in out2.out
    assert bao.writes == writes


def test_bao_call_adds_cf_access_headers_when_set(monkeypatch):
    import io
    import urllib.request

    spec = importlib.util.spec_from_file_location("bao", ROOT / "stacks/15-secrets/bao.py")
    bao_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bao_mod)
    seen = {}

    def fake_open(req, timeout=30):
        seen.update({k.lower(): v for k, v in req.header_items()})

        class Resp(io.BytesIO):
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        return Resp(b"{}")

    monkeypatch.setattr(urllib.request, "urlopen", fake_open)
    monkeypatch.delenv("CF_ACCESS_CLIENT_ID", raising=False)
    monkeypatch.delenv("CF_ACCESS_CLIENT_SECRET", raising=False)
    bao_mod.call("GET", "https://bao.example/v1/sys/health", {"X-Vault-Token": "tok"})
    assert "cf-access-client-id" not in seen and "cf-access-client-secret" not in seen

    monkeypatch.setenv("CF_ACCESS_CLIENT_ID", "id-val")
    monkeypatch.setenv("CF_ACCESS_CLIENT_SECRET", "sec-val")
    bao_mod.call("GET", "https://bao.example/v1/sys/health", {"X-Vault-Token": "tok"})
    assert seen["cf-access-client-id"] == "id-val"
    assert seen["cf-access-client-secret"] == "sec-val"
    assert seen["user-agent"] == "infra3-bao/1"
