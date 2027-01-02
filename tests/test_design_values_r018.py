"""What reaches production, and only that (R-018): the workflow and the host wrapper as built."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import yaml

from tests.design_fakes import ROOT
from tests.test_design_values import design_value
from tests.test_release_train import (
    ACCEPTED,
    APPS,
    JOBS,
    NEW_APPS,
    Remote,
    _ancestors,
    _git,
    _holds,
    _issued,
    _run_record,
    _simulate,
    _step,
)

WRAPPER = ROOT / "scripts" / "ansible_pull_run.sh"


def _production_job_runs(tmp_path: Path, path: str) -> bool:
    """Whether a push to main that changes `path` runs the job that deploys production."""
    _git(tmp_path, "init", "-q", "-b", "main")
    _git(tmp_path, "commit", "-q", "--allow-empty", "-m", "base")
    before = _git(tmp_path, "rev-parse", "HEAD")
    (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / path).write_text("x", encoding="utf-8")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "change")
    output = tmp_path / "output"
    subprocess.run(
        ["bash", "-c", _step("validate", "Detect stack changes")["run"]],
        cwd=tmp_path,
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": str(tmp_path),
            "EVENT_NAME": "push",
            "BEFORE_SHA": before,
            "GITHUB_OUTPUT": str(output),
        },
        check=True,
        capture_output=True,
    )
    outputs = dict(line.split("=", 1) for line in output.read_text("utf-8").splitlines())
    # The job before every job that touches production; the others run only after it.
    assert "release_checks" in _ancestors("production")
    return _holds(
        JOBS["release_checks"]["if"],
        {
            "github.ref": "refs/heads/main",
            "github.event_name": "push",
            "inputs.environment": "",
            "needs.validate.outputs.prod_pin_changed": outputs["prod_pin_changed"],
        },
    )


def _jobs_with_production_access() -> set[str]:
    """Every job of every workflow that takes the `production` environment and its secrets."""
    return {
        name
        for path in (ROOT / ".github/workflows").glob("*.yml")
        for name, job in yaml.safe_load(path.read_text("utf-8"))["jobs"].items()
        if job.get("environment") == "production"
    }


def test_a_merge_without_a_release_runs_no_production_deployment(tmp_path: Path) -> None:
    paths = ("facts.yaml", "services/x/compose.yaml", "stacks/20-platform/main.tf", "lib/ssot.py")
    deployed = [
        _production_job_runs(tmp_path / str(index), path)
        for index, path in enumerate(paths)
        if (tmp_path / str(index)).mkdir() is None
    ]

    another_job = _jobs_with_production_access() - {"production", "production-accept"}
    assert (any(deployed) or bool(another_job)) is design_value(
        "merge_without_a_release_deploys_production"
    ), another_job
    (tmp_path / "release").mkdir()
    assert _production_job_runs(tmp_path / "release", "production.json")


def test_a_production_host_follows_only_the_pinned_commit(tmp_path: Path) -> None:
    pin = "1234567890abcdef1234567890abcdef12345678"
    shutil.copy2(ROOT / "facts.yaml", tmp_path / "facts.yaml")
    (tmp_path / "production.json").write_text(json.dumps({"iac": pin}), encoding="utf-8")

    followed = {}
    for host in ("gateway00", "dokploy00", "data00", "prod00", "vps00"):
        done = subprocess.run(
            ["bash", str(WRAPPER), "--resolve-only", "--source-dir", str(tmp_path), "--host", host],
            capture_output=True,
            text=True,
            check=True,
        )
        followed[host] = done.stdout.strip()

    unreleased = any(pin not in ref for ref in followed.values())
    assert unreleased is design_value("production_hosts_follow_an_unreleased_commit"), followed


def test_the_release_file_names_the_owner_as_reviewer() -> None:
    owners = {
        line.split()[0]: line.split()[1:]
        for line in (ROOT / ".github/CODEOWNERS").read_text("utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    }

    named = "@wangzitian0" in owners.get("/production.json", [])
    assert named is design_value("release_file_needs_owner_review")


def test_only_a_preview_that_passed_issues_a_train() -> None:
    issued_after_red = "train" in _simulate("push", red=True)
    writers = [name for name, job in JOBS.items() if "train.py issue" in json.dumps(job)]

    only_green = (
        not issued_after_red and writers == ["train"] and JOBS["train"]["needs"] == ["preview"]
    )
    assert only_green is design_value("only_a_green_preview_issues_a_train")


def test_a_release_that_differs_from_its_train_is_refused(tmp_path: Path) -> None:
    remote, release = _issued(tmp_path)
    changed = {**release, "apps": NEW_APPS}

    refused = remote.verify(changed).returncode != 0

    assert refused is design_value("release_must_equal_its_train")


def test_a_release_that_staging_did_not_verify_is_refused(tmp_path: Path) -> None:
    remote, release = _issued(tmp_path)

    done = remote.verify(release)

    refused = done.returncode != 0 and "staging has not verified" in done.stderr
    assert refused is design_value("release_not_verified_by_staging_is_refused")


def test_a_train_that_was_made_by_hand(tmp_path: Path) -> None:
    """The tag carries the manifest of its commit's files, and staging verified that commit."""
    remote = Remote(tmp_path)
    commit = remote.commit("verified")
    release = {"train": "train-0.0.9", "iac": commit, "apps": APPS}
    _git(remote.work, "tag", "-a", "-m", json.dumps(release), "train-0.0.9")
    _git(remote.work, "push", "-q", "origin", "train-0.0.9")
    remote.actions([_run_record(commit)], {"1": ACCEPTED})

    refused = remote.verify(release).returncode != 0

    assert refused is design_value("a_train_made_by_hand_is_refused")
