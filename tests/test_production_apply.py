"""A manual production apply runs only the change set that the release PR recorded (R-018).

The step scripts of the jobs that apply run for real; only the stack wrapper is a stub.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
STACKS = (
    "stacks/10-base",
    "stacks/15-secrets/prod",
    "stacks/10-base/nodes",
    "stacks/20-platform",
    "stacks/30-apps/production",
)
RELEASE_SHA = "a" * 40
SEEN = (
    "REQUIRE_PR_CHANGESET_MATCH",
    "GITHUB_COMMIT_SHA",
    "EXPECTED_PLAN_SHA256",
    "CONFIRM_DESTROY_TARGETS",
)

STUB = """import json, os, sys
record = {"args": sys.argv[1:], "env": {key: os.environ.get(key, "") for key in %r}}
with open(os.environ["STUB_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps(record) + "\\n")
if sys.argv[1] == "plan-summary" and len(sys.argv) > 3:
    os.makedirs(os.path.dirname(sys.argv[3]), exist_ok=True)
    with open(sys.argv[3], "w", encoding="utf-8") as plan:
        plan.write("planned in this job")
""" % (SEEN,)


def _production_steps() -> list[dict]:
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "iac.yml").read_text(encoding="utf-8")
    )
    jobs = workflow["jobs"]
    names = ("release_checks", "production", "cloudflare_apply")
    return [step for name in names for step in jobs[name]["steps"]]


def _run_step(tmp_path: Path, stack: str, event: str, action: str) -> list[dict]:
    (step,) = [
        s for s in _production_steps() if str(s.get("name", "")).startswith(f"Run {stack} (")
    ]
    recorder = tmp_path / "recorder.py"
    recorder.write_text(STUB, encoding="utf-8")
    # The steps call the wrapper with bash.
    (tmp_path / "run_iac_stack.sh").write_text(
        f'exec "{sys.executable}" "{recorder}" "$@"\n', encoding="utf-8"
    )
    log = tmp_path / "calls.jsonl"
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path)}
    env.update({name: "dummy" for name in step["env"]})
    env.update(
        RUNNER_TEMP=str(tmp_path),
        STUB_LOG=str(log),
        EVENT_NAME=event,
        TARGET_ACTION=action,
        TARGET_STACK=stack if event == "workflow_dispatch" else "",
        SHA=RELEASE_SHA,
        REPO="owner/repo",
        CONFIRM_DESTROY_TARGETS="vault_mount.kv" if event == "workflow_dispatch" else "",
    )
    done = subprocess.run(
        ["bash", "-c", step["run"]], cwd=ROOT, env=env, capture_output=True, text=True
    )
    assert done.returncode == 0, done.stderr
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


@pytest.mark.parametrize("stack", STACKS)
@pytest.mark.parametrize("event, action", [("push", ""), ("workflow_dispatch", "apply")])
def test_every_production_apply_plans_in_the_job_and_checks_the_release_change_set(
    tmp_path: Path, stack: str, event: str, action: str
) -> None:
    plan, apply = _run_step(tmp_path, stack, event, action)

    assert plan["args"][:2] == ["plan-summary", stack]
    assert apply["args"] == ["apply", stack, plan["args"][2]]
    assert apply["env"]["REQUIRE_PR_CHANGESET_MATCH"] == "1"
    assert apply["env"]["GITHUB_COMMIT_SHA"] == RELEASE_SHA
    assert (
        apply["env"]["EXPECTED_PLAN_SHA256"] == hashlib.sha256(b"planned in this job").hexdigest()
    )
    assert apply["env"]["CONFIRM_DESTROY_TARGETS"] == (
        "vault_mount.kv" if event == "workflow_dispatch" else ""
    )


@pytest.mark.parametrize("stack", STACKS[1:])  # stacks/10-base: tests/test_design_values_r001.py
def test_manual_plan_summary_applies_nothing(tmp_path: Path, stack: str) -> None:
    calls = _run_step(tmp_path, stack, "workflow_dispatch", "plan-summary")

    assert [call["args"][0] for call in calls] == ["plan-summary"]


def test_production_takes_no_plan_file_from_another_run() -> None:
    for step in _production_steps():
        assert "download-artifact" not in str(step.get("uses", ""))
        assert "gh run download" not in str(step.get("run", ""))


def _git(repo: Path, *args: str) -> str:
    identity = ["-c", "user.name=test", "-c", "user.email=test@users.noreply.github.com"]
    command = ["git", "-C", str(repo), *identity, *args]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


def _release(repo: Path, pinned: str, marker: str) -> str:
    pin = {"iac": pinned, "train": marker}
    (repo / "production.json").write_text(json.dumps(pin), encoding="utf-8")
    _git(repo, "add", "production.json")
    _git(repo, "commit", "-q", "-m", f"release {marker}")
    return _git(repo, "rev-parse", "HEAD")


def _run_pin_step(tmp_path: Path, event: str, action: str, *, superseded: bool):
    """The run's checkout holds one release; main may have moved on since it was made."""
    main = tmp_path / "main"
    main.mkdir()
    _git(main, "init", "-q", "-b", "main")
    _git(main, "commit", "-q", "--allow-empty", "-m", "code")
    pinned = _git(main, "rev-parse", "HEAD")
    release = _release(main, pinned, "train-1")
    _git(main, "commit", "-q", "--allow-empty", "-m", "unrelated work")
    head = _git(main, "rev-parse", "HEAD")
    checkout = tmp_path / "checkout"
    _git(tmp_path, "clone", "-q", str(main), str(checkout))
    if superseded:
        _release(main, pinned, "train-2")
    else:
        _git(main, "commit", "-q", "--allow-empty", "-m", "more unrelated work")

    (step,) = [s for s in _production_steps() if s.get("id") == "pin"]
    # Asked before the release is checked, and again by each job that applies.
    latest, *again = [s for s in _production_steps() if "main has replaced" in s.get("run", "")]
    assert again == [latest, latest]
    assert latest["if"] == "github.event_name == 'push' || inputs.action == 'apply'"
    script = step["run"]
    if event == "push" or action == "apply":
        script = latest["run"] + script
    output = tmp_path / "output"
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "EVENT_NAME": event}
    env.update(TARGET_ACTION=action, TARGET_SHA=pinned, GITHUB_SHA=head)
    env["GITHUB_OUTPUT"] = str(output)
    done = subprocess.run(
        ["bash", "-c", script], cwd=checkout, env=env, capture_output=True, text=True
    )
    written = output.read_text(encoding="utf-8") if output.exists() else ""
    return done, dict(line.split("=", 1) for line in written.split()), release, head


@pytest.mark.parametrize("event, action", [("push", ""), ("workflow_dispatch", "apply")])
def test_the_release_that_is_checked_is_the_one_main_pins(
    tmp_path: Path, event: str, action: str
) -> None:
    done, written, release, head = _run_pin_step(tmp_path, event, action, superseded=False)

    assert done.returncode == 0, done.stderr
    # A push is the release itself; a manual run has to find it again.
    assert written["approval_sha"] == (head if event == "push" else release)


@pytest.mark.parametrize("event, action", [("push", ""), ("workflow_dispatch", "apply")])
def test_a_re_run_cannot_apply_a_release_that_main_has_replaced(
    tmp_path: Path, event: str, action: str
) -> None:
    done, written, _, _ = _run_pin_step(tmp_path, event, action, superseded=True)

    assert done.returncode != 0
    assert "main has replaced the release of this run" in done.stderr
    assert "approval_sha" not in written


def test_a_plan_of_a_replaced_release_is_still_allowed(tmp_path: Path) -> None:
    done, _, _, _ = _run_pin_step(tmp_path, "workflow_dispatch", "plan-summary", superseded=True)

    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize("stack", STACKS)
def test_each_stack_step_is_wired_to_the_release_it_checks(stack: str) -> None:
    (step,) = [
        s for s in _production_steps() if str(s.get("name", "")).startswith(f"Run {stack} (")
    ]
    env = step["env"]

    assert env["SHA"] == "${{ needs.release_checks.outputs.approval_sha }}"
    assert env["CONFIRM_DESTROY_TARGETS"] == (
        "${{ github.event_name == 'workflow_dispatch' && inputs.confirm_destroy_targets || '' }}"
    )
    # The wrapper skips the release PR when it is handed an expected value.
    assert not [name for name in env if name.startswith("EXPECTED_")]
