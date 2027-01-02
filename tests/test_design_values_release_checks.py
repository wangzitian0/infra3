"""A release checks the settings and the schema before it stops the old version, and the identity
that an application reports: both read from what OpenTofu makes of `modules/stack`."""

from __future__ import annotations

import functools
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import hcl2
import pytest
import yaml

from tests.design_fakes import ROOT
from tests.test_design_values import design_value

CLIENTS = "/usr/local/bin:/usr/bin:/bin"
INPUTS = {
    "server_ids": '{data00="d",prod00="p"}',
    "approle_credentials": '{canary={role_id="role",secret_id="%s"}}',
}
# The environment of Dokploy itself. It is cleared for the first command of a chain only, and
# Compose lets it win over the .env file.

HOSTILE = {
    "PORT": "3000",
    "ENVIRONMENT": "hostile",
    "DATABASE_URL": "postgres://hostile",
    "VAULT_SECRET_ID": "hostile",
    "COMPOSE_FILE": "/nowhere.yml",
    "COMPOSE_PROFILES": "release-check",
}
# The fake of docker: Compose itself reads the files, and what it would start is written down. A
# one-shot run does what the compose file says, and `up` stops the old version. `config` is all that
# runs of the real client, and the address it gets names no daemon (#466).
DOCKER = """#!/bin/sh
export DOCKER_HOST=unix:///nonexistent/no-containers-in-tests
case "$*" in
  "compose --profile release-check config --output release.yml") exec {docker} "$@" ;;
  "compose -f release.yml run --rm -T release-check")
    {docker} compose -f release.yml config --format json > run.json || exit 8
    exec /bin/sh {check} ;;
  "compose -f release.yml up -d --build --remove-orphans --pull always")
    {docker} compose -f release.yml config --format json > up.json || exit 8
    echo stop >> {log} ;;
  *) echo "unknown: $*" >> {log}; exit 9 ;;
esac
"""
# The fake of the image. `start-schema` only compares for a revision that the image does not know,
# and the read-only setting is what holds it to that.
PYTHON = """#!/bin/sh
case "$*" in
  "-m alembic -c /app/alembic.ini current") [ "{newer}" != yes ]; exit ;;
  "-m infra2_sdk.config assert /app/env.manifest.json --deployed") step=settings ;;
  "-m infra2_sdk.delivery check-schema --manifest /app/runtime-hooks.manifest.json")
    step=schema; [ "{newer}" != yes ] || step="refuses every rollback" ;;
  "-m infra2_sdk.delivery start-schema --manifest /app/runtime-hooks.manifest.json")
    step=schema
    [ "$PGOPTIONS" = "-c default_transaction_read_only=on" ] || step="migrates before the stop" ;;
  *) step="unknown: $*" ;;
esac
echo "$step" >> {log}
[ "$step" != "{refused}" ]
"""


def handed_over(name: str, key: str) -> str:
    """The expression that the resource of Dokploy's compose gives to an argument, for one app."""
    main = hcl2.loads((ROOT / "modules/stack/main.tf").read_text("utf-8"))
    [stack] = [
        found['"stack"'] if '"stack"' in found else found["stack"]
        for block in main["resource"]
        for kind, found in block.items()
        if kind.strip('"') == "dokploy_compose"
    ]
    value = stack["raw"][0]["compose_file"] if name == "compose" else stack[name]
    text = value.removeprefix("${").removesuffix("}")
    return text.replace("each.value", f"local.all_compose_stacks[{key}]").replace("each.key", key)


@functools.cache
def deployed(
    env: str, secret_id: str = "one", bucket: str = "", memory: str = ""
) -> dict[str, Any]:
    """What the module hands to Dokploy for the To Do app: compose file, command and variables."""
    if shutil.which("tofu") is None:
        pytest.skip("cannot tell: OpenTofu is not installed")
    with tempfile.TemporaryDirectory() as made:
        root = Path(made)
        stack = root / "modules/stack"
        stack.mkdir(parents=True)
        shutil.copytree(ROOT / "services", root / "services")
        shutil.copy2(ROOT / "production.json", root)
        names = json.loads((ROOT / "names.json").read_text("utf-8"))
        if bucket:
            slot = names["instances"][f"canary:{env}"]
            slot["s3_target"] = slot["s3_target"].split("/")[0] + "/" + bucket
        (root / "names.json").write_text(json.dumps(names), encoding="utf-8")
        if memory:
            compose = root / "services/canary/compose.yaml"
            compose.write_text(compose.read_text("utf-8").replace("384m", memory), "utf-8")
        for name in ("apps.tf", "variables.tf"):
            shutil.copy2(ROOT / "modules/stack" / name, stack)
        # The locals alone: the resources would ask for the providers.
        main = (ROOT / "modules/stack/main.tf").read_text("utf-8")
        (stack / "main.tf").write_text(main[: main.index('\nresource "')], encoding="utf-8")
        key = json.dumps(f"canary_{env}")
        wanted = ", ".join(f"{n} = {handed_over(n, key)}" for n in ("env", "command", "compose"))
        asked = f"nonsensitive(jsonencode({{{wanted}}}))"
        values = {**INPUTS, "app_environment": env}
        values["approle_credentials"] %= secret_id
        done = subprocess.run(
            ["tofu", "console", *(f"-var={k}={v}" for k, v in values.items())],
            cwd=stack,
            input=asked + "\n",
            capture_output=True,
            text=True,
            check=False,
        )
        assert done.returncode == 0, done.stderr
        return json.loads(json.loads(done.stdout))


def release(at: Path, env: str, refused: str = "", newer: bool = False) -> tuple[int, list[str]]:
    """Run the command as Dokploy v0.32.0 does, and tell what happened in which order."""
    if (docker := shutil.which("docker", path=CLIENTS)) is None:
        pytest.skip("cannot tell: docker is not installed")
    given = deployed(env)
    check = yaml.safe_load(given["compose"])["services"]["release-check"]
    log, secrets, script = at / "log", at / "app.env", at / "check.sh"
    log.write_text("", encoding="utf-8")
    secrets.write_text("", encoding="utf-8")
    script.write_text(check["command"][2].replace("/secrets/app.env", str(secrets)), "utf-8")
    (at / "docker-compose.yml").write_text(given["compose"], encoding="utf-8")
    lines = [f'{k}="{v}"' for k, v in {"COMPOSE_PROJECT_NAME": "todo", **given["env"]}.items()]
    (at / ".env").write_text("\n".join(lines), encoding="utf-8")
    words = {"docker": docker, "log": log, "check": script, "refused": refused}
    for name, body in (("docker", DOCKER), ("python", PYTHON)):
        for word, value in {**words, "newer": "yes" if newer else "no"}.items():
            body = body.replace(f"{{{word}}}", str(value))
        (at / name).write_text(body, encoding="utf-8")
        (at / name).chmod(0o755)
    clean = 'env -i PATH="$PATH" HOME="$HOME"'
    done = subprocess.run(
        ["/bin/sh", "-c", f"{clean} docker {given['command']} 2>&1 || {{ exit 1; }}"],
        cwd=at,
        env={**HOSTILE, "PATH": f"{at}:/usr/bin:/bin", "HOME": str(at)},
        check=False,
    )
    return done.returncode, log.read_text("utf-8").splitlines()


@pytest.mark.parametrize("env", ["staging", "production"])
def test_the_steps_of_a_release(env: str, tmp_path: Path) -> None:
    code, steps = release(tmp_path, env)

    assert code == 0 and len(steps) == 3
    assert steps.index("settings") + 1 == design_value("release_step_that_checks_the_settings")
    assert steps.index("schema") + 1 == design_value("release_step_that_checks_the_schema")
    assert steps.index("stop") + 1 == design_value("release_step_that_stops_the_old_version")


@pytest.mark.parametrize("env", ["staging", "production"])
def test_a_refused_check_leaves_the_old_version_running(env: str, tmp_path: Path) -> None:
    code, steps = release(tmp_path, env, refused="settings")
    stopped_there = code != 0 and steps == ["settings"]
    assert stopped_there is design_value("the_settings_check_stops_on_a_missing_setting")

    code, steps = release(tmp_path, env, refused="schema")
    assert code != 0 and steps == ["settings", "schema"]


@pytest.mark.parametrize("env", ["staging", "production"])
def test_no_variable_of_the_platform_reaches_a_container(env: str, tmp_path: Path) -> None:
    assert release(tmp_path, env)[0] == 0
    sent = deployed(env)["env"]

    for seen in ("run.json", "up.json"):
        started = json.loads((tmp_path / seen).read_text("utf-8"))
        assert started["name"] == "todo"
        for service in ("app", "release-check"):
            got = started["services"][service]["environment"]
            assert {k: got[k] for k in sent if k in got} == {k: sent[k] for k in sent if k in got}
            assert "DATABASE_URL" not in got and got["PORT"] == "8000"
        assert started["services"]["vault-agent"]["environment"]["VAULT_SECRET_ID"] == "one"


def test_an_older_image_is_judged_by_what_its_start_accepts(tmp_path: Path) -> None:
    """A rollback: the database holds a revision that the image does not know."""
    assert release(tmp_path, "staging", newer=True) == (0, ["settings", "schema", "stop"])

    code, steps = release(tmp_path, "staging", refused="schema", newer=True)
    assert code != 0 and steps == ["settings", "schema"]


def test_the_check_sees_the_settings_of_the_application_and_no_other_network() -> None:
    services = yaml.safe_load(deployed("production")["compose"])["services"]
    check, app = services["release-check"], services["app"]

    assert (check["image"], check["environment"]) == (app["image"], app["environment"])
    assert check["networks"] == ["backend"] and check["volumes"] == ["secrets:/secrets:ro"]
    assert check["profiles"], "without a profile `up` would start the check by itself"


def test_the_application_reports_the_commit_of_its_image() -> None:
    """Nothing that the platform sends names a commit, so the one of the image stands."""
    sent = [
        (env, name)
        for env in ("staging", "production")
        for name in (
            *deployed(env)["env"],
            *yaml.safe_load(deployed(env)["compose"])["services"]["app"]["environment"],
        )
        if name == "GIT_COMMIT_SHA"
    ]

    assert (not sent) is design_value("the_commit_reported_is_the_one_in_the_image")


def test_the_settings_hash_follows_the_settings() -> None:
    def told(**change: str) -> str:
        return deployed("production", **change)["env"]["CONFIGURATION_SHA256"]

    services = yaml.safe_load(deployed("production")["compose"])["services"]
    received = services["app"]["environment"]["CONFIGURATION_SHA256"]
    others = {told(), told(bucket="another"), told(memory="385m")}
    follows = len(others) == 3 and "CONFIGURATION_SHA256" in received
    assert follows is design_value("the_settings_hash_is_made_from_what_is_deployed")
    assert len(told()) == 64 and told() == told(secret_id="two"), "a rotated login is no setting"
