"""Who changes production at Cloudflare (R-001): the release workflow as built."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

from tests.design_fakes import ROOT
from tests.test_design_values import design_value
from tests.test_release_train import JOBS, _ancestors, _holds, _step

PLAN = "Plan stacks/10-base and compare it with the release PR"
APPROVAL = "Refuse a write to Cloudflare that would not wait for the owner"
RELEASE = ("cloudflare_plan", "cloudflare_apply", "production", "production-accept")


def _run_jobs(event: str, *, action: str = "", stack: str = "", **outcome: str) -> set[str]:
    """The jobs that a release or a dispatch runs, under GitHub's rules for `needs`."""
    changed = outcome.pop("changed", "true")
    results = {"validate": "success"} | dict.fromkeys(RELEASE, "")
    values = {f"needs.{job}.result": "" for job in RELEASE} | {
        "github.ref": "refs/heads/main",
        "github.event_name": event,
        "inputs.environment": "production",
        "inputs.action": action,
        "inputs.stack": stack,
        "needs.validate.outputs.prod_pin_changed": str(event == "push").lower(),
        "needs.cloudflare_plan.outputs.changed": "",
    }
    for job in ("release_checks", *RELEASE):
        condition = str(JOBS[job]["if"])
        ready = "cancelled()" in condition or all(results[n] == "success" for n in _ancestors(job))
        runs = ready and _holds(condition, values)
        results[job] = outcome.get(job, "success") if runs else "skipped"
        values[f"needs.{job}.result"] = results[job]
        if results["cloudflare_plan"] == "success":
            values["needs.cloudflare_plan.outputs.changed"] = changed
    return {job for job in RELEASE if results[job] != "skipped"}


DISPATCH = "workflow_dispatch"
OF_10_BASE = {"action": "apply", "stack": "stacks/10-base"}
OTHER = {"action": "apply", "stack": "stacks/20-platform"}


@pytest.mark.parametrize(
    ("event", "options", "ran"),
    [
        ("push", {}, set(RELEASE)),
        ("push", {"changed": "false"}, set(RELEASE) - {"cloudflare_apply"}),
        ("push", {"release_checks": "failure"}, set()),
        ("push", {"cloudflare_plan": "failure"}, {"cloudflare_plan"}),
        (
            "push",
            {"cloudflare_apply": "failure"},
            {"cloudflare_plan", "cloudflare_apply"},
        ),  # or refused
        (DISPATCH, {**OF_10_BASE, "release_checks": "failure"}, set()),
        (DISPATCH, OF_10_BASE, set(RELEASE) - {"production"}),
        (DISPATCH, {**OF_10_BASE, "changed": "false"}, {"cloudflare_plan"}),
        (DISPATCH, {**OF_10_BASE, "action": "plan-summary"}, {"cloudflare_plan"}),
        (DISPATCH, OTHER, {"production", "production-accept"}),
        (DISPATCH, {**OTHER, "action": "plan-summary"}, {"production"}),
    ],
)
def test_the_rest_of_a_release_waits_for_its_cloudflare_part(
    event: str, options: dict, ran: set
) -> None:
    assert _run_jobs(event, **options) == ran


def _run(tmp_path: Path, step: dict, tools: dict[str, str], **env: str):
    for name, script in tools.items():
        (tmp_path / name).write_text(f"#!/bin/bash\n{script}\n", encoding="utf-8")
        (tmp_path / name).chmod(0o755)
    base = {name: "dummy" for name in step["env"]} | {
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "REPO": "wangzitian0/infra3",
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_OUTPUT": str(tmp_path / "output"),
    }
    return subprocess.run(
        ["bash", "-c", step["run"]], env=base | env, capture_output=True, text=True
    )


def _approval_passes(
    tmp_path: Path, environment: dict | None, branches: tuple[str, ...] = ("branch main",)
) -> bool:
    """Whether the step lets the job go on when GitHub describes the environment like this."""
    policies = [dict(zip(("type", "name"), b.split(), strict=True)) for b in branches]
    answers = {"": environment, "/deployment-branch-policies": {"branch_policies": policies}}
    gh = ""
    for index, (path, answer) in enumerate(answers.items()):
        (tmp_path / f"{index}.json").write_text(json.dumps(answer), encoding="utf-8")
        gh += f'[ "$2" != repos/wangzitian0/infra3/environments/production-cloudflare{path} ] || '
        gh += "exit 1\n" if answer is None else f'exec jq -r "$4" "{tmp_path}/{index}.json"\n'
    done = _run(tmp_path, _step("cloudflare_plan", APPROVAL), {"gh": gh + "exit 9"})
    return done.returncode == 0


def _reviewed_by(*logins: str, custom: bool = True) -> dict:
    reviewers = [{"type": "User", "reviewer": {"login": login}} for login in logins]
    rule = {"type": "required_reviewers", "reviewers": reviewers}
    policy = {"protected_branches": not custom, "custom_branch_policies": custom}
    return {
        "protection_rules": [{"type": "branch_policy"}, rule],
        "deployment_branch_policy": policy,
    }


def test_a_change_at_cloudflare_waits_for_the_owner_once_more(tmp_path: Path) -> None:
    holders = {
        (path.name, name): job["environment"]
        for path in (ROOT / ".github/workflows").glob("*.yml")
        for name, job in yaml.safe_load(path.read_text("utf-8"))["jobs"].items()
        if "secrets.CLOUDFLARE_API_TOKEN" in json.dumps(job)
    }
    # The environment of the plans holds a key that reads; what holds it must never apply.
    planners = [key for key, environment in holders.items() if environment == "production-plan"]
    for file, name in planners:
        job = yaml.safe_load((ROOT / ".github/workflows" / file).read_text("utf-8"))["jobs"][name]
        assert not [s for s in job["steps"] if " apply stacks/" in str(s.get("run", ""))]
    writers = {key: environment for key, environment in holders.items() if key not in planners}
    assert writers == {("iac.yml", "cloudflare_apply"): "production-cloudflare"}

    # Both the job before it and the job itself refuse an environment that would not wait.
    assert JOBS["cloudflare_apply"]["steps"][0] == _step("cloudflare_plan", APPROVAL)
    assert JOBS["cloudflare_apply"]["needs"] == ["release_checks", "cloudflare_plan"]
    waits = not any(
        _approval_passes(tmp_path, environment)
        for environment in (
            None,
            {"protection_rules": []},
            {"protection_rules": [{"type": "branch_policy"}]},
            _reviewed_by(),
            _reviewed_by("wangzitian-ai"),
            _reviewed_by("wangzitian0", "wangzitian-ai"),
            _reviewed_by("wangzitian0", custom=False),
            _reviewed_by("wangzitian0") | {"deployment_branch_policy": None},
        )
    )
    assert _approval_passes(tmp_path, _reviewed_by("wangzitian0"))
    for branches in ((), ("branch main", "branch x"), ("branch *",), ("tag main",)):
        assert not _approval_passes(tmp_path, _reviewed_by("wangzitian0"), branches)
    assert int(waits) == design_value("approvals_a_cloudflare_change_waits_for_on_top")


def test_a_rollback_to_the_train_in_production_gets_every_variable_it_needs() -> None:
    pin = json.loads((ROOT / "production.json").read_text("utf-8"))["iac"]
    show = ["git", "-C", str(ROOT), "show", f"{pin}:stacks/10-base/variables.tf"]
    old = subprocess.run(show, capture_output=True, text=True)
    needed = {
        "gateway00_tunnel_id",
        "ci_staging_service_token_id",
        "ci_production_service_token_id",
    }
    if old.returncode == 0:
        blocks = re.findall(r'^variable "(\w+)" \{\n(.*?)^\}', old.stdout, re.M | re.S)
        needed = {name for name, body in blocks if not re.search(r"^  default\s*=", body, re.M)}
    assert needed
    for job, step in (("cloudflare_plan", PLAN), ("cloudflare_apply", "Run stacks/10-base")):
        given = {n.removeprefix("TF_VAR_") for n in _step(job, step)["env"]}
        assert needed <= given, job


def _change(*actions: str, **more: object) -> dict:
    return {"resource_changes": [{"address": "a", **more, "change": {"actions": list(actions)}}]}


@pytest.mark.parametrize("match", ["1", "0"])
@pytest.mark.parametrize(
    ("plan", "fails_at", "changed"),
    [
        (_change("no-op") | {"output_changes": {"o": {"actions": ["no-op"]}}}, "", "false"),
        (_change("read"), "", "false"),
        (_change("update"), "", "true"),
        (_change("delete", "create"), "", "true"),
        (_change("no-op", previous_address="b"), "", "true"),
        ({"output_changes": {"o": {"actions": ["delete"]}}}, "", "true"),
        ({"format_version": ""}, "", None),  # not a plan: it cannot tell
        ({}, "pr-plan", None),
        ({}, "verify-pr-changeset", None),  # the plan is not the one of the release PR
    ],
)
def test_only_a_checked_plan_says_that_nothing_changes(
    tmp_path: Path, match: str, plan: dict, fails_at: str, changed: str | None
) -> None:
    (tmp_path / "run_iac_stack.sh").write_text(f'[ "$1" != "{fails_at}" ]\n', encoding="utf-8")
    (tmp_path / "plan.json").write_text(json.dumps({"format_version": "1.2"} | plan), "utf-8")
    step = _step("cloudflare_plan", PLAN)
    tofu = f"cat '{tmp_path}/plan.json'"
    done = _run(tmp_path, step, {"tofu": tofu}, REQUIRE_PR_CHANGESET_MATCH=match)
    if match == "0" and fails_at == "verify-pr-changeset":
        changed = "false"  # a dispatched plan belongs to no release PR
    assert (done.returncode == 0) is (changed is not None), done.stderr
    written = tmp_path / "output"
    said = written.read_text(encoding="utf-8") if written.exists() else None
    assert said == (changed and f"changed={changed}\n")
    asks = step["env"]["REQUIRE_PR_CHANGESET_MATCH"]
    assert "github.event_name == 'push' || inputs.action == 'apply'" in asks
