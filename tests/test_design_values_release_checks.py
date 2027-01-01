"""A release checks the settings and the schema before it stops the old version, and the identity
that an application reports: both read from what OpenTofu makes of `modules/stack`."""

from __future__ import annotations

import functools
import json
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.design_fakes import ROOT
from tests.test_design_values import design_value

INPUTS = {
    "server_ids": '{data00="d",prod00="p"}',
    "approle_credentials": '{canary={role_id="role",secret_id="%s"}}',
}
# The fake of docker: a one-shot run does what the compose file says, `up` stops the old version.
DOCKER = """#!/bin/sh
case "$*" in
  "compose run --rm -T release-check") exec /bin/sh -c "$CHECK" ;;
  "compose up -d "*) echo stop >> "$LOG" ;;
  *) echo "unknown: $*" >> "$LOG"; exit 9 ;;
esac
"""
PYTHON = """#!/bin/sh
case "$*" in
  "-m infra2_sdk.config assert /app/env.manifest.json --deployed") step=settings ;;
  "-m infra2_sdk.delivery check-schema --manifest /app/runtime-hooks.manifest.json") step=schema ;;
  *) step="unknown: $*" ;;
esac
echo "$step" >> "$LOG"
[ "$step" != "$REFUSED" ]
"""


@functools.cache
def deployed(env: str, secret_id: str = "one", bucket: str = "") -> dict[str, Any]:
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
        for name in ("apps.tf", "variables.tf"):
            shutil.copy2(ROOT / "modules/stack" / name, stack)
        # The locals alone: the resources would ask for the providers.
        main = (ROOT / "modules/stack/main.tf").read_text("utf-8")
        (stack / "main.tf").write_text(main[: main.index('\nresource "')], encoding="utf-8")
        key = f'["canary_{env}"]'
        asked = (
            f"nonsensitive(jsonencode({{env=local.rendered_env{key},"
            f"command=local.all_compose_stacks{key}.command,compose=local.rendered_compose{key}}}))"
        )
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


def release(tmp_path: Path, env: str, refused: str = "") -> tuple[int, list[str]]:
    """Run the command as Dokploy does, and tell what happened in which order."""
    given = deployed(env)
    check = yaml.safe_load(given["compose"])["services"]["release-check"]
    log, secrets = tmp_path / "log", tmp_path / "app.env"
    log.write_text("", encoding="utf-8")
    secrets.write_text("", encoding="utf-8")
    for name, body in (("docker", DOCKER), ("python", PYTHON)):
        (tmp_path / name).write_text(body, encoding="utf-8")
        (tmp_path / name).chmod(0o755)
    line = f"docker {given['command']} 2>&1 || {{ exit 1; }}"
    script = check["command"][2].replace("/secrets/app.env", shlex.quote(str(secrets)))
    done = subprocess.run(
        ["/bin/sh", "-c", line],
        env={"PATH": str(tmp_path), "LOG": str(log), "REFUSED": refused, "CHECK": script},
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
    follows = told() != told(bucket="another") and "CONFIGURATION_SHA256" in received
    assert follows is design_value("the_settings_hash_is_made_from_what_is_deployed")
    assert len(told()) == 64 and told() == told(secret_id="two"), "a rotated login is no setting"
