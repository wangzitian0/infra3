"""The GitHub environment secrets: filled from sources, hand changes named, no value printed."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "stacks" / "15-secrets"))

import pipeline_secrets  # noqa: E402

WANTED = {
    "staging": {"DEPLOY_KEY", "STAGING_CANARY_ROLE_ID", "STAGING_CANARY_SECRET_ID"},
    "production-plan": {"DEPLOY_KEY", "STAGING_CANARY_SECRET_ID"},
}
VALUE = "hunter2-secret-value"


class FakeGitHub:
    def __init__(self) -> None:
        self.secrets: dict[str, dict[str, tuple[str, str]]] = {}
        self.variables: dict[str, str] = {}
        self.clock = 0
        self.writes = 0
        self.fail_on: str | None = None

    def set(self, environment: str, name: str, value: str) -> None:
        self.clock += 1
        self.secrets.setdefault(environment, {})[name] = (value, f"t{self.clock}")

    def __call__(self, *args: str, stdin: str | None = None) -> str:
        if args[0] == "api":
            path, query = args[1].split("?")
            _, _, _, _, environment, kind = path.split("/")
            page = int(query.split("&page=")[1])
            if kind == "secrets":
                items = [
                    {"name": n, "updated_at": at}
                    for n, (_, at) in self.secrets.get(environment, {}).items()
                ]
            else:
                items = [
                    {"name": pipeline_secrets.RECORD, "value": value}
                    for env, value in self.variables.items()
                    if env == environment
                ]
            # GitHub gives 30 to a page.
            return json.dumps({"total_count": len(items), kind: items[30 * (page - 1) : 30 * page]})
        environment = args[args.index("--env") + 1]
        if args[:2] == ("secret", "set"):
            assert stdin is not None and stdin not in args
            if args[2] == self.fail_on:
                raise pipeline_secrets.CannotTell("gh secret set returned 1")
            self.writes += 1
            self.set(environment, args[2], stdin)
        else:
            assert args[:2] == ("variable", "set")
            self.variables[environment] = args[args.index("--body") + 1]
        return ""


@pytest.fixture()
def github(monkeypatch: pytest.MonkeyPatch) -> FakeGitHub:
    fake = FakeGitHub()
    monkeypatch.setattr(pipeline_secrets, "gh", fake)
    monkeypatch.setattr(pipeline_secrets, "needed", lambda _: WANTED)
    return fake


def _run(argv: list[str], settings: dict[str, str] | None = None) -> tuple[int, str]:
    lines: list[str] = []
    code = pipeline_secrets.main(argv, settings or {}, lines.append)
    return code, "\n".join(lines)


def _sources(environment: str = "staging", /, **values: str) -> dict[str, str]:
    return {"SYNC_ENV": environment} | {f"SRC_{name}": value for name, value in values.items()}


def test_the_workflows_say_what_each_environment_needs() -> None:
    wanted = pipeline_secrets.needed(ROOT / ".github" / "workflows")
    assert "OPENBAO_TOKEN" in wanted["production-plan"]
    assert not any("GITHUB_TOKEN" in names for names in wanted.values())
    assert not any(name.startswith("PROD_") for name in wanted["staging"])


def test_a_check_names_what_is_missing_unused_and_never_written(github: FakeGitHub) -> None:
    github.set("staging", "DEPLOY_KEY", VALUE)
    github.set("staging", "LEFT_OVER", VALUE)
    code, out = _run(["--env", "staging"])
    assert code == 1
    assert "missing: STAGING_CANARY_ROLE_ID, STAGING_CANARY_SECRET_ID" in out
    assert "held, but no job uses it: LEFT_OVER" in out
    assert "no record yet, so a change by hand would not show: DEPLOY_KEY" in out
    assert github.writes == 0 and not github.variables and VALUE not in out


def test_a_hand_change_after_a_sync_is_named(github: FakeGitHub) -> None:
    sources = _sources(**{name: VALUE for name in WANTED["staging"]})
    code, out = _run(["--env", "staging", "--apply"], sources)
    assert code == 0, out
    assert {n: v for n, (v, _) in github.secrets["staging"].items()} == {
        name: VALUE for name in WANTED["staging"]
    }
    assert VALUE not in out + github.variables["staging"]
    assert _run(["--env", "staging"]) == (
        0,
        "environment: staging\nno source supplied: DEPLOY_KEY, STAGING_CANARY_ROLE_ID, "
        "STAGING_CANARY_SECRET_ID\nnothing to do",
    )

    github.set("staging", "DEPLOY_KEY", "changed-in-the-web-page")
    code, out = _run(["--env", "staging"])
    assert code == 1
    assert "changed by hand since the last record: DEPLOY_KEY" in out


def test_only_a_supplied_value_is_written_and_the_rest_is_reported(github: FakeGitHub) -> None:
    code, out = _run(["--env", "staging", "--apply"], _sources(DEPLOY_KEY=VALUE))
    assert code == 1, out
    assert list(github.secrets["staging"]) == ["DEPLOY_KEY"]


def test_a_run_that_stops_half_way_records_what_it_wrote(github: FakeGitHub) -> None:
    github.fail_on = "STAGING_CANARY_ROLE_ID"
    sources = _sources(**{name: VALUE for name in WANTED["staging"]})
    code, _ = _run(["--env", "staging", "--apply"], sources)
    assert code == 3
    assert list(json.loads(github.variables["staging"])) == ["DEPLOY_KEY"]


@pytest.mark.parametrize(
    ("argv", "settings"),
    [
        (["--env", "staging", "--apply"], {"SYNC_ENV": "staging"}),
        (["--env", "staging", "--apply"], {"SYNC_ENV": "staging", "SRC_DEPLOY_KEY": ""}),
        # gh drops trailing line ends, which would leave an empty secret.
        (["--env", "staging", "--apply"], {"SYNC_ENV": "staging", "SRC_DEPLOY_KEY": "\r\n"}),
        (["--env", "staging", "--apply"], {"SYNC_ENV": "staging", "SRC_DEPLOY_KYE": VALUE}),
        # A source file must say which environment it is for, and it must be this one.
        (["--env", "staging", "--apply"], {"SRC_DEPLOY_KEY": VALUE}),
        (["--env", "staging", "--apply"], {"SYNC_ENV": "production", "SRC_DEPLOY_KEY": VALUE}),
        (["--env", "staging", "--overwrite", "DEPLOY_KEY"], {}),
        (["--env", "nowhere"], {}),
        (["--issue", "NOT_A_PAIR", "--apply"], {}),
        (["--issue", "STAGING_CANARY", "--apply"], {}),
    ],
)
def test_what_it_cannot_tell_writes_nothing(
    github: FakeGitHub, argv: list[str], settings: dict[str, str]
) -> None:
    code, out = _run(argv, settings)
    assert code == 3 and github.writes == 0 and VALUE not in out


def test_a_value_the_script_did_not_write_is_replaced_only_by_name(github: FakeGitHub) -> None:
    github.set("staging", "DEPLOY_KEY", "placed-by-hand")
    sources = _sources(DEPLOY_KEY=VALUE, STAGING_CANARY_ROLE_ID="role")
    code, out = _run(["--env", "staging", "--apply"], sources)
    assert code == 1 and "refused" in out and "DEPLOY_KEY" in out
    assert github.writes == 0, "a refused run writes nothing at all"

    _run(["--env", "staging", "--apply", "--overwrite", "DEPLOY_KEY"], sources)
    assert github.secrets["staging"]["DEPLOY_KEY"][0] == VALUE

    # What the script wrote and nobody touched follows its source without being named.
    rotated = _sources(DEPLOY_KEY="rotated")
    _run(["--env", "staging", "--apply"], rotated)
    assert github.secrets["staging"]["DEPLOY_KEY"][0] == "rotated"
    assert set(json.loads(github.variables["staging"])) == {"DEPLOY_KEY", "STAGING_CANARY_ROLE_ID"}

    github.set("staging", "DEPLOY_KEY", "changed-in-the-web-page")
    code, out = _run(["--env", "staging", "--apply"], rotated)
    assert code == 1 and "refused" in out
    assert github.secrets["staging"]["DEPLOY_KEY"][0] == "changed-in-the-web-page"


def test_adopting_writes_no_secret_and_shows_later_hand_changes(github: FakeGitHub) -> None:
    for name in WANTED["staging"]:
        github.set("staging", name, "placed-by-hand")
    code, out = _run(["--env", "staging", "--adopt"])
    assert code == 0, out
    assert github.writes == 0 and "placed-by-hand" not in out + github.variables["staging"]
    assert _run(["--env", "staging"])[0] == 0

    github.set("staging", "DEPLOY_KEY", "changed-in-the-web-page")
    code, out = _run(["--env", "staging"])
    assert code == 1 and "changed by hand since the last record: DEPLOY_KEY" in out
    # A time that was only seen gives no right to replace the value.
    code, out = _run(["--env", "staging", "--apply"], _sources(STAGING_CANARY_ROLE_ID=VALUE))
    assert code == 1 and "refused" in out and github.writes == 0


def test_every_page_of_an_environment_is_read(github: FakeGitHub) -> None:
    for number in range(31):
        github.set("staging", f"NAME_{number}", VALUE)
    assert len(pipeline_secrets.present("staging")) == 31


@pytest.mark.parametrize("record", [f"not json {VALUE}", "[]", "null", '{"DEPLOY_KEY": 1}'])
def test_a_record_that_cannot_be_read_stops_an_issue_before_any_write(
    github: FakeGitHub, monkeypatch: pytest.MonkeyPatch, record: str
) -> None:
    github.variables["staging"] = record
    monkeypatch.setattr(pipeline_secrets, "call", lambda *a, **k: pytest.fail("store called"))
    settings = {"BAO_ADDR": "http://bao", "BAO_TOKEN": "t"}
    assert _run(["--issue", "STAGING_CANARY", "--apply"], settings)[0] == 3
    assert github.writes == 0


def test_an_unexpected_error_prints_its_type_only(
    github: FakeGitHub, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:

    def broken(environment: str) -> dict:
        raise RuntimeError(VALUE)

    monkeypatch.setattr(pipeline_secrets, "present", broken)
    code, out = _run(["--env", "staging"])
    captured = capsys.readouterr()
    assert code == 3 and "RuntimeError" in captured.err
    assert VALUE not in out + captured.out + captured.err


def test_a_pair_name_says_which_role() -> None:
    assert pipeline_secrets.role_of("PROD_CANARY") == "infra3-production-canary"
    assert pipeline_secrets.role_of("STAGING_RUSTFS") == "infra3-staging-rustfs"
    assert pipeline_secrets.role_of("VAULT") == "infra3-ci-nonprod"


def test_every_way_of_naming_a_secret_is_read(tmp_path: Path) -> None:
    (tmp_path / "a.yaml").write_text(
        "env:\n  SHARED: ${{ secrets.SHARED }}\n"
        "jobs:\n  one:\n    environment: {name: staging}\n"
        "    env:\n      A: ${{ secrets['Mixed_Case'] }}\n      B: ${{ secrets.GITHUB_TOKEN }}\n",
        encoding="utf-8",
    )
    assert pipeline_secrets.needed(tmp_path) == {"staging": {"SHARED", "MIXED_CASE"}}
    # Plain text that only looks like a secret, and the word inside a string, name none.
    (tmp_path / "a.yaml").write_text(
        "jobs:\n  one:\n    environment: staging\n    steps:\n"
        "      - run: ls stacks/15-secrets.tf docs/secrets.md\n"
        "      - run: echo ${{ hashFiles('stacks/15-secrets/**', 'secrets.md') }}\n"
        "      - run: echo ${{ steps.x.outputs.secrets-changed }}\n",
        encoding="utf-8",
    )
    assert pipeline_secrets.needed(tmp_path) == {"staging": set()}
    # A string that holds "}}" does not end the expression.
    (tmp_path / "a.yaml").write_text(
        "jobs:\n  one:\n    environment: staging\n    steps:\n"
        "      - run: echo ${{ format('{{0}}', secrets.AFTER_BRACES) }}\n",
        encoding="utf-8",
    )
    assert pipeline_secrets.needed(tmp_path) == {"staging": {"AFTER_BRACES"}}
    for job in (
        "environment: staging\n    env:\n      A: ${{ secrets[format('{0}_X', 'A')] }}\n",
        "environment: ${{ inputs.environment }}\n",
        "environment: staging\n    env:\n      A: ${{ toJSON(secrets) }}\n",
    ):
        (tmp_path / "a.yaml").write_text(f"jobs:\n  one:\n    {job}", encoding="utf-8")
        with pytest.raises(pipeline_secrets.CannotTell):
            pipeline_secrets.needed(tmp_path)


def test_gh_gets_no_source_value_and_no_other_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = tmp_path / "gh"
    fake.write_text(f'#!/bin/sh\nenv > "{tmp_path}/env"\n', encoding="utf-8")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    for name in ("SRC_DEPLOY_KEY", "BAO_TOKEN", "GH_REPO"):
        monkeypatch.setenv(name, VALUE)
    pipeline_secrets.gh("api", "x")
    assert VALUE not in (tmp_path / "env").read_text(encoding="utf-8")


def test_a_pair_the_script_did_not_write_is_reissued_only_by_name(
    github: FakeGitHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    github.set("production-plan", "STAGING_CANARY_SECRET_ID", "placed-by-hand")

    def store(method: str, url: str, headers: dict, body: dict | None = None):
        return 200, {"data": {"role_id": "role-1", "secret_id": VALUE}}

    monkeypatch.setattr(pipeline_secrets, "call", store)
    settings = {"BAO_ADDR": "http://bao", "BAO_TOKEN": "t"}
    argv = ["--issue", "STAGING_CANARY", "--apply"]
    code, out = _run(argv, settings)
    assert code == 1 and "production-plan holds: STAGING_CANARY_SECRET_ID" in out
    assert github.writes == 0, "neither environment gets half a pair"

    code, out = _run([*argv, "--overwrite", "STAGING_CANARY_SECRET_ID"], settings)
    assert code == 0, out
    assert github.secrets["production-plan"]["STAGING_CANARY_SECRET_ID"][0] == VALUE


def test_a_write_is_named_even_when_its_record_fails(
    github: FakeGitHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(environment: str, entries: dict) -> None:
        raise pipeline_secrets.CannotTell("gh variable set returned 1")

    monkeypatch.setattr(pipeline_secrets, "keep", refuse)
    code, out = _run(["--env", "staging", "--apply"], _sources(DEPLOY_KEY=VALUE))
    assert code == 3 and "staging: written: DEPLOY_KEY" in out


def test_an_issued_pair_reaches_every_environment_that_uses_it(
    github: FakeGitHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[str, str]] = []

    def store(method: str, url: str, headers: dict, body: dict | None = None):
        calls.append((method, url.split("/v1/")[1]))
        data = {"role_id": "role-1"} if url.endswith("/role-id") else {"secret_id": VALUE}
        return 200, {"data": data}

    monkeypatch.setattr(pipeline_secrets, "call", store)
    code, out = _run(["--issue", "STAGING_CANARY"])
    assert code == 1 and not calls and github.writes == 0
    assert "go to production-plan, staging" in out

    settings = {"BAO_ADDR": "http://bao", "BAO_TOKEN": "t"}
    code, out = _run(["--issue", "STAGING_CANARY", "--apply"], settings)
    assert code == 0, out
    assert [path for _, path in calls] == [
        "auth/approle/role/infra3-staging-canary/role-id",
        "auth/approle/role/infra3-staging-canary/secret-id",
    ]
    assert github.secrets["staging"]["STAGING_CANARY_SECRET_ID"][0] == VALUE
    assert github.secrets["production-plan"]["STAGING_CANARY_SECRET_ID"][0] == VALUE
    assert "STAGING_CANARY_ROLE_ID" not in github.secrets["production-plan"]
    assert VALUE not in out


def test_a_failing_gh_names_no_value(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = tmp_path / "gh"
    fake.write_text('#!/bin/sh\ncat >&2\necho "$@" >&2\nexit 1\n', encoding="utf-8")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    with pytest.raises(pipeline_secrets.CannotTell) as failure:
        pipeline_secrets.gh("secret", "set", "DEPLOY_KEY", "--env", "staging", stdin=VALUE)
    assert VALUE not in str(failure.value)
