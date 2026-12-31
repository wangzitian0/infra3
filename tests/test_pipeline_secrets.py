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
            _, _, _, _, environment, kind = args[1].split("?")[0].split("/")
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
            return json.dumps({"total_count": len(items), kind: items})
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


def _sources(**values: str) -> dict[str, str]:
    return {f"SRC_{name}": value for name, value in values.items()}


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
    assert "never written by this script: DEPLOY_KEY" in out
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
    assert "changed by hand since the last sync: DEPLOY_KEY" in out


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
        (["--env", "staging", "--apply"], {}),
        (["--env", "staging", "--apply"], {"SRC_DEPLOY_KEY": ""}),
        (["--env", "staging", "--apply"], {"SRC_DEPLOY_KYE": VALUE}),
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
