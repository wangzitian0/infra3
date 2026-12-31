"""The conftest policies of the two stacks/30-apps plans (issue 496), against the older check."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from formal.engine.verify import verify_stack_plan

ROOT = Path(__file__).resolve().parents[1]
WRAPPER = ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh"
POLICY = WRAPPER.parent / "policy"
ENVS = ("production", "staging")
TEXTS = (
    "/srv/infra3-prod/x",
    "/srv/rustfs/data",
    "/srv/rustfs-staging",
    "/secret/production/db",
    "/secret/staging/db",
    "production",
    "staging",
)


@pytest.fixture(autouse=True, scope="module")
def _tools() -> None:
    missing = [tool for tool in ("conftest", "yamllint") if shutil.which(tool) is None]
    if missing and not os.environ.get("CI"):
        pytest.skip(f"not installed: {', '.join(missing)}")
    assert not missing, f"cannot tell without {missing}"


def _plan(env: str, compose: str, variables: dict[str, Any], key: str = "canary") -> dict[str, Any]:
    resource = {
        "address": f'module.{env}_apps.dokploy_compose.stack["{key}_{env}"]',
        "type": "dokploy_compose",
        "name": "stack",
        "values": {"env": variables, "raw": {"compose_file": compose}},
    }
    return {"planned_values": {"root_module": {"child_modules": [{"resources": [resource]}]}}}


def _wrapper(env: str, plan: dict[str, Any], tmp_path: Path) -> subprocess.CompletedProcess[str]:
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), "utf-8")
    return subprocess.run(
        ["bash", str(WRAPPER), "verify-formal-plan", f"stacks/30-apps/{env}", str(path)],
        env={**os.environ}, capture_output=True, text=True, check=False,
    )  # fmt: skip


def _accepted(env: str, plans: list[dict[str, Any]], facts: Path, tmp_path: Path) -> list[bool]:
    """Whether the policies of the stack accept each plan."""
    paths = [tmp_path / f"plan{index:03}.json" for index in range(len(plans))]
    for path, plan in zip(paths, plans, strict=True):
        path.write_text(json.dumps(plan), "utf-8")
    done = subprocess.run(
        ["conftest", "test", "--no-color", "--parser", "json", "--output", "json",
         "--policy", str(POLICY / "lib"), "--policy", str(POLICY / "stack" / f"30-apps_{env}"),
         "--data", str(facts), *map(str, paths)],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode in (0, 1), done.stderr
    verdicts = {r["filename"]: not r.get("failures") for r in json.loads(done.stdout)}
    return [verdicts[str(path)] for path in paths]


@pytest.mark.parametrize("env", ENVS)
def test_the_wrapper_runs_the_policies_on_the_compose_files_of_the_apps(
    env: str, tmp_path: Path
) -> None:
    for service in ("canary", "rustfs"):
        compose = (ROOT / "services" / service / "compose.yaml").read_text("utf-8")
        plan = _plan(env, compose, {"DATA_ROOT": f"/srv/infra3-{env}/{service}"}, service)
        done = _wrapper(env, plan, tmp_path)
        assert done.returncode == 0, done.stdout + done.stderr
        assert "POLICY_PLAN_CHECK: NOT_PORTED" not in done.stdout
    other = "production" if env == "staging" else "staging"
    done = _wrapper(env, _plan(env, "services: {}\n", {"A": f"/x/{other}/y"}), tmp_path)
    assert done.returncode != 0, done.stdout
    assert f"plan policy check failed for stacks/30-apps/{env}" in done.stderr


@pytest.mark.parametrize("env", ENVS)
def test_both_checks_give_one_verdict_on_each_text_in_each_place(env: str, tmp_path: Path) -> None:
    plans = []
    for text in TEXTS:
        compose = yaml.safe_dump({"services": {"app": {"image": "alpine", "labels": [text]}}})
        plans += [
            _plan(env, compose, {}),
            _plan(env, "services: {}\n", {"A": text}),
            _plan(env, "services: {}\n", {text: None}),
        ]
    older = [verify_stack_plan(f"stacks/30-apps/{env}", plan).status == "PASS" for plan in plans]
    assert set(older) == {True, False}
    assert _accepted(env, plans, ROOT / "facts.yaml", tmp_path) == older


@pytest.mark.parametrize("declared", [None, "home.example.net", "  "])
def test_the_home_domain_is_read_from_the_inventory(declared: str | None, tmp_path: Path) -> None:
    facts = yaml.safe_load((ROOT / "facts.yaml").read_text("utf-8"))
    if declared is not None:
        facts["internal_domain"] = declared
    path = tmp_path / "facts.yaml"
    path.write_text(yaml.safe_dump(facts), "utf-8")
    plans = [
        _plan("production", "services: {}\n", {"URL": f"http://bao.{host}"}, "vps00_canary")
        for host in (f"in.{facts['domain']}", "home.example.net")
    ]
    older = [
        verify_stack_plan("stacks/30-apps/production", plan, facts=facts).status == "PASS"
        for plan in plans
    ]
    assert _accepted("production", plans, path, tmp_path) == older
