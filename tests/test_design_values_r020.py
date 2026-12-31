"""The release train and the To Do walk of R-020, as the workflows and scripts run them."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import yaml

from tests.design_fakes import ROOT
from tests.test_design_values import design_value
from tests.test_iac_plan_and_preview import (
    CANARY_IMAGE,
    _image,
    _manifest,
    _run_preview,
    pin_canary_to_production,
)
from tests.test_release_train import Remote, _simulate, _step

ACCEPT = "./.github/actions/accept"


def test_a_version_that_preview_rejects_gets_no_train() -> None:
    stopped = _simulate("push", red=True) == set()

    assert stopped is design_value("version_that_preview_rejects_gets_no_train")


def test_staging_deploys_only_the_train_of_its_commit(tmp_path: Path) -> None:
    remote = Remote(tmp_path)
    issued = remote.commit("issued")
    remote.issue(issued)
    later = remote.commit("never previewed")

    done, _, _ = remote.run(_step("staging", "Check out the release train"), later)

    assert (done.returncode != 0) is design_value("staging_deploys_only_the_train_of_its_commit")


def test_one_red_app_and_the_train_of_the_others(tmp_path: Path) -> None:
    """A second app is fine, the candidate of the first fails and its production pin boots."""
    repo = tmp_path / "repo"
    shutil.copytree(ROOT / "services", repo / "services")
    shutil.copy2(ROOT / "production.json", repo / "production.json")
    prod_version, _ = pin_canary_to_production(repo)
    shutil.copytree(repo / "services" / "canary", repo / "services" / "finance_report")
    facts = {
        "apps": {name: {"repo": "x", "envs": ["staging"]} for name in ("canary", "finance_report")}
    }
    (repo / "facts.yaml").write_text(json.dumps(facts), encoding="utf-8")
    pin = json.loads((repo / "production.json").read_text("utf-8"))
    pin["apps"]["finance_report"] = pin["apps"]["canary"]
    (repo / "production.json").write_text(json.dumps(pin), encoding="utf-8")
    compose = repo / "services" / "canary" / "compose.yaml"
    ahead = "infra2-canary-todo:v9.9.9@sha256:" + "b" * 64
    compose.write_text(re.sub(CANARY_IMAGE, ahead, compose.read_text("utf-8")), encoding="utf-8")
    broken = _image("FAIL journey summary: HTTP 503\n", 1)
    images = {":v9.9.9@": broken, f":{prod_version}@": _image(), "*": _image()}

    done, _ = _run_preview(tmp_path, images, repo)

    manifest = _manifest(tmp_path)
    held = done.returncode != 0 and manifest is None
    said = done.stdout + done.stderr
    assert "preview candidate failed for canary" in said or not held, said
    assert held is design_value("red_app_holds_back_the_others"), said
    shipped = (manifest or {}).get("apps", {}).get("canary", {}).get("version")
    last_good = design_value("train_holds_the_last_good_version_of_a_red_app")
    assert (shipped == prod_version) is last_good, said


def _walking_jobs() -> list[tuple[dict, dict]]:
    """(the triggers of a workflow, one of its jobs that walks the To Do app)."""
    found = []
    for path in sorted((ROOT / ".github/workflows").glob("*.yml")):
        workflow = yaml.safe_load(path.read_text("utf-8"))
        triggers = workflow.get("on", workflow.get(True))
        for job in workflow["jobs"].values():
            if any(step.get("uses") == ACCEPT for step in job.get("steps") or []):
                found.append((triggers, job))
    return found


def _runs_by_itself(job: dict) -> bool:
    """A job that no earlier job and no condition keeps from running."""
    return not job.get("needs") and "if" not in job and "run_iac_stack" not in json.dumps(job)


def _daily(cron: str) -> bool:
    return cron.split()[2:] == ["*", "*", "*"]


def test_the_walk_cannot_be_started_without_a_deployment() -> None:
    alone = any(
        "workflow_dispatch" in triggers and _runs_by_itself(job)
        for triggers, job in _walking_jobs()
    )

    assert _walking_jobs()
    assert alone is design_value("todo_walk_can_be_started_on_its_own")


def test_the_walk_runs_on_no_daily_schedule() -> None:
    daily = any(
        _runs_by_itself(job) and any(_daily(at["cron"]) for at in triggers.get("schedule") or [])
        for triggers, job in _walking_jobs()
    )

    assert daily is design_value("todo_walk_runs_daily")
