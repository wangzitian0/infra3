"""Scheduled drift check: exit codes, the issue it files, and the plan job it shares."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WRAPPER = ROOT / ".github/actions/iac/run_iac_stack.sh"
REPORT = ROOT / ".github/actions/iac/drift_report.sh"
TITLE = "drift: a stack differs from what the repository declares or could not be checked"
# Text a real plan or diagnostic could carry. None of it may reach the log or the issue.
LEAK = "hunter2-attribute-value"

FAKE_TOFU = f"""#!/bin/bash
printf '%s\\n' "$*" >>"$FAKE_LOG"
case " $* " in
  *" init "*) exit "${{FAKE_INIT_RC:-0}}" ;;
  *" plan "*)
    echo "  ~ password = {LEAK}"
    printf 'Error: provider failed\\n  on main.tf line 1\\n   1: value = "{LEAK}"\\n' >&2
    case " $* " in
      *"$FAKE_DIFFER"*) exit 2 ;;
      *"$FAKE_BROKEN"*) exit 1 ;;
    esac
    exit 0 ;;
esac
exit 64
"""

FAKE_GH = """#!/bin/bash
case "$1" in
  api)
    printf '%s\n' "$*" >>"$FAKE_API_LOG"
    [ -z "${FAKE_API_FAILS:-}" ] || exit 1
    while [ "$#" -gt 1 ] && [ "$1" != "--jq" ]; do shift; done
    jq -r "$2" "$FAKE_ISSUES" ;;
  issue) printf '%s\\0' "$@" >>"$FAKE_GH_LOG" ;;
  *) exit 64 ;;
esac
"""


def _workflow(name: str) -> dict:
    return yaml.safe_load((ROOT / ".github/workflows" / name).read_text(encoding="utf-8"))


DRIFT = _workflow("drift.yml")
STACKS = DRIFT["env"]["DRIFT_STACKS"].split()
CALL = "./.github/workflows/iac-plan.yml"
PLAN = _workflow("iac-plan.yml")
PLAN_STEPS = PLAN["jobs"]["plan"]["steps"]


@pytest.fixture()
def fake(tmp_path: Path) -> dict[str, str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("tofu", FAKE_TOFU), ("gh", FAKE_GH)):
        (bin_dir / name).write_text(body, encoding="utf-8")
        (bin_dir / name).chmod(0o755)
    (tmp_path / "issues.json").write_text("[]", encoding="utf-8")
    # Built from nothing, so no credential of the machine that runs the tests is passed on.
    return {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "STATE_ENCRYPTION_KEY": "test-only-passphrase-0123456789",
        "FAKE_LOG": str(tmp_path / "tofu.log"),
        "FAKE_DIFFER": "no-stack-differs",
        "FAKE_BROKEN": "no-stack-is-broken",
        "FAKE_ISSUES": str(tmp_path / "issues.json"),
        "FAKE_GH_LOG": str(tmp_path / "gh.log"),
        "FAKE_API_LOG": str(tmp_path / "gh-api.log"),
        "DRIFT_RESULTS_FILE": str(tmp_path / "results"),
        "DRIFT_STACKS": " ".join(STACKS),
        "GITHUB_REPOSITORY": "owner/repo",
    }


def _plan(env: dict[str, str], stack: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(WRAPPER), "drift-plan", stack],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _report(env: dict[str, str], results: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(REPORT)],
        env={**env, "DRIFT_RESULTS": results},
        capture_output=True,
        text=True,
        check=False,
    )


def _results(env: dict[str, str]) -> str:
    path = Path(env["DRIFT_RESULTS_FILE"])
    return " ".join(path.read_text(encoding="utf-8").split()) if path.exists() else ""


def _gh_calls(env: dict[str, str]) -> list[str]:
    path = Path(env["FAKE_GH_LOG"])
    return path.read_text(encoding="utf-8").split("\0")[:-1] if path.exists() else []


def _all_pass(**overrides: str) -> str:
    codes = {stack: "0" for stack in STACKS} | overrides
    return " ".join(f"{stack}={code}" for stack, code in codes.items())


@pytest.mark.parametrize(
    ("differ", "broken", "code"),
    [("none", "none", 0), ("secrets", "none", 2), ("none", "secrets", 1)],
)
def test_drift_plan_keeps_the_exit_code_and_prints_no_plan(
    fake: dict[str, str], differ: str, broken: str, code: int
) -> None:
    proc = _plan({**fake, "FAKE_DIFFER": differ, "FAKE_BROKEN": broken}, "stacks/15-secrets/prod")
    assert proc.returncode == code, proc.stderr
    assert _results(fake) == f"stacks/15-secrets/prod={code}"
    assert LEAK not in proc.stdout + proc.stderr
    # A failure still says where it failed; a difference says nothing but the code.
    assert ("Error: provider failed" in proc.stderr) is (code == 1)

    calls = Path(fake["FAKE_LOG"]).read_text(encoding="utf-8").splitlines()
    plan = next(c for c in calls if " plan " in c)
    assert "-lock=false" in plan and "-detailed-exitcode" in plan and "-out" not in plan
    assert [c.split()[1] for c in calls] == ["init", "plan"]


@pytest.mark.parametrize("broken_env", [{"FAKE_INIT_RC": "2"}, {"STATE_ENCRYPTION_KEY": "short"}])
def test_exit_2_before_the_plan_is_not_read_as_a_difference(
    fake: dict[str, str], broken_env: dict[str, str]
) -> None:
    assert _plan({**fake, **broken_env}, "stacks/15-secrets/prod").returncode == 2
    assert _results(fake) == ""
    proc = _report(fake, _results(fake))
    assert proc.returncode == 1
    assert "- `stacks/15-secrets/prod`: exit 1" in proc.stdout


def test_all_stacks_matching_files_nothing(fake: dict[str, str]) -> None:
    proc = _report(fake, _all_pass())
    assert proc.returncode == 0, proc.stderr
    assert _gh_calls(fake) == []


def test_a_difference_and_a_failure_open_one_issue_with_only_names_and_codes(
    fake: dict[str, str],
) -> None:
    env = {**fake, "FAKE_DIFFER": "stacks/10-base ", "FAKE_BROKEN": "stacks/20-platform "}
    # The fake matches on the -chdir argument, which ends with the stack path and a space.
    codes = {stack: _plan(env, stack).returncode for stack in STACKS}
    assert codes == {s: 0 for s in STACKS} | {"stacks/10-base": 2, "stacks/20-platform": 1}

    proc = _report(env, _results(env))
    assert proc.returncode == 1
    body = (
        "Exit 2: the stack differs from its declared state (production.json, or for staging the "
        "commit it was last applied from)."
        "\nAny other code: it could not be checked."
        "\n\n- `stacks/10-base`: exit 2\n- `stacks/20-platform`: exit 1"
    )
    assert _gh_calls(env) == [
        "issue",
        "create",
        "--repo",
        "owner/repo",
        "--title",
        TITLE,
        "--body",
        body,
    ]
    assert LEAK not in proc.stdout + proc.stderr


def test_a_repeated_finding_updates_the_issue_this_workflow_opened(
    fake: dict[str, str],
) -> None:
    bot = {"login": "github-actions[bot]"}
    Path(fake["FAKE_ISSUES"]).write_text(
        json.dumps(
            [
                {"number": 3, "title": "some other report", "user": bot},
                {"number": 5, "title": TITLE, "user": bot, "pull_request": {}},
                {"number": 7, "title": TITLE, "user": bot},
            ]
        ),
        encoding="utf-8",
    )
    proc = _report(fake, _all_pass(**{"stacks/10-base": "2"}))
    assert proc.returncode == 1, proc.stderr
    assert _gh_calls(fake)[:5] == ["issue", "comment", "7", "--repo", "owner/repo"]
    assert "create" not in _gh_calls(fake)
    # Anyone can open an issue with this title in a public repository.
    query = Path(fake["FAKE_API_LOG"]).read_text(encoding="utf-8")
    assert "state=open&creator=github-actions%5Bbot%5D" in query


@pytest.mark.parametrize("results", ["", "garbage", "stacks/10-base=", "stacks/10-base=x"])
def test_a_stack_without_a_result_is_never_a_pass(fake: dict[str, str], results: str) -> None:
    proc = _report(fake, results)
    assert proc.returncode == 1
    assert [f"- `{stack}`: exit 1" in proc.stdout for stack in STACKS] == [True] * len(STACKS)


def test_a_stack_list_over_several_lines_is_read_whole(fake: dict[str, str]) -> None:
    proc = _report({**fake, "DRIFT_STACKS": "\n".join(STACKS)}, _all_pass(**{STACKS[-1]: "2"}))
    assert proc.returncode == 1
    assert proc.stdout.splitlines() == [f"- `{STACKS[-1]}`: exit 2"]


def test_a_later_pass_does_not_hide_a_difference(fake: dict[str, str]) -> None:
    proc = _report(fake, f"stacks/10-base=2 {_all_pass()}")
    assert proc.returncode == 1
    assert proc.stdout.splitlines() == ["- `stacks/10-base`: exit 2"]


def test_an_issue_api_failure_is_loud(fake: dict[str, str]) -> None:
    proc = _report({**fake, "FAKE_API_FAILS": "1"}, _all_pass(**{"stacks/10-base": "2"}))
    assert proc.returncode != 0
    assert _gh_calls(fake) == []


def test_drift_runs_only_main_with_no_dispatch_input_and_its_own_queue() -> None:
    triggers = DRIFT[True]  # YAML 1.1 reads the key `on` as true
    assert set(triggers) == {"schedule", "workflow_dispatch"}
    assert not triggers["workflow_dispatch"]
    assert DRIFT["concurrency"]["group"] != _workflow("iac.yml")["concurrency"]["group"]
    assert DRIFT["permissions"] == {"contents": "read"}
    plan, report = DRIFT["jobs"]["drift_plan"], DRIFT["jobs"]["drift_report"]
    assert plan["if"] == "github.ref == 'refs/heads/main'"
    assert plan["uses"] == CALL and plan["with"] == {"drift": True}
    assert "permissions" not in plan
    assert report["if"] == "always() && github.ref == 'refs/heads/main'"
    assert report["permissions"]["issues"] == "write"
    assert "environment" not in report
    assert "run_iac_stack" not in "\n".join(s.get("run", "") for s in report["steps"])


def test_the_staging_stack_is_planned_where_staging_is_and_never_applied() -> None:
    job = DRIFT["jobs"]["drift_staging"]
    assert job["if"] == "github.ref == 'refs/heads/main'" and job["environment"] == "staging"
    assert job["permissions"] == {"contents": "read", "actions": "read"}
    runs = "\n".join(step.get("run", "") for step in job["steps"])
    assert re.findall(r'run_iac_stack\.sh"? ([\w-]+)', runs) == ["drift-plan"]
    # It plans the files that staging was applied from, with the wrapper of main.
    assert runs.index("train.py staging-holds") < runs.index("git checkout --quiet --detach")
    assert 'bash "$RUNNER_TEMP/run_iac_stack.sh" drift-plan' in runs
    assert not re.search(r"\bapply\b", runs)
    # No production secret: the staging environment holds none, and none is named here.
    assert not re.findall(r"secrets\.PROD_\w+|secrets\.OPENBAO_TOKEN", str(job))
    report = DRIFT["jobs"]["drift_report"]
    assert report["needs"] == ["drift_plan", "drift_staging"]
    [step] = [s for s in report["steps"] if "DRIFT_RESULTS" in s.get("env", {})]
    assert "needs.drift_staging.outputs.results" in step["env"]["DRIFT_RESULTS"]


def test_the_staging_drift_plan_takes_what_the_staging_apply_takes() -> None:
    def taken(workflow: str, job: str, step_name: str) -> tuple[set, set]:
        steps = _workflow(workflow)["jobs"][job]["steps"]
        [step] = [s for s in steps if s.get("name") == step_name]
        text = str(step)
        return (
            set(re.findall(r"secrets\.([A-Z0-9_]+)", text)),
            set(re.findall(r"TF_VAR_\w+|DOKPLOY_TCP_HOSTNAME", text)),
        )

    applied = taken("iac.yml", "staging", "Run staging app stacks (stacks/30-apps/staging)")
    drifted = taken("drift.yml", "drift_staging", "Plan stacks/30-apps/staging")
    assert applied == drifted and applied[0]


def test_a_staging_plan_that_did_not_run_is_not_a_pass(fake: dict[str, str]) -> None:
    production_only = " ".join(f"{s}=0" for s in STACKS if s != "stacks/30-apps/staging")
    proc = _report(fake, production_only)
    assert proc.returncode == 1
    assert proc.stdout.splitlines() == ["- `stacks/30-apps/staging`: exit 1"]


def test_the_shared_plan_job_has_no_way_to_apply() -> None:
    job = PLAN["jobs"]["plan"]
    assert set(PLAN[True]) == {"workflow_call"}  # nothing starts it but a caller
    assert set(PLAN["jobs"]) == {"plan"} and job["environment"] == "production-plan"
    assert "permissions" not in PLAN and "permissions" not in job  # the caller's grant holds
    assert job["env"]["PLAN_CMD"] == "${{ inputs.drift && 'drift-plan' || 'pr-plan' }}"
    runs = "\n".join(s.get("run", "") for s in job["steps"])
    commands = re.findall(r'run_iac_stack\.sh" (\S+)', runs)
    assert set(commands) == {'"$PLAN_CMD"', "print-tf-encryption"}
    assert not re.search(r"\bapply\b", runs)


def test_drift_and_the_pr_plan_call_one_job_that_plans_every_drift_stack() -> None:
    caller = _workflow("iac.yml")["jobs"]["plan_production_pr"]
    assert caller["uses"] == CALL and "drift" not in caller["with"]
    planned = {
        stack: step
        for step in PLAN_STEPS
        for stack in re.findall(r'"\$PLAN_CMD" (stacks/\S+)', step.get("run", ""))
    }
    assert sorted(STACKS) == sorted([*planned, "stacks/30-apps/staging"])

    # In a drift run a stack step goes on after an earlier one, but never off the pin, and its
    # own failure leaves the job green so that the exit codes reach the report.
    carries_on = [*planned.values(), *(s for s in PLAN_STEPS if s.get("id") == "nodes")]
    for step in carries_on:
        assert step["if"] == "${{ success() || (!cancelled() && steps.pin.outcome == 'success') }}"
        assert step["continue-on-error"] == "${{ inputs.drift }}"
    # No other step may: a failed pin or setup step fails the job.
    assert [s for s in PLAN_STEPS if "continue-on-error" in s] == [
        s for s in PLAN_STEPS if s in carries_on
    ]
    conditions = {s["name"]: s.get("if") for s in PLAN_STEPS if s not in carries_on}
    assert {n: c for n, c in conditions.items() if c} == {
        "Set up formal plan verifier environment": "${{ !inputs.drift }}",
        "Snapshot formal verifier from PR head": "${{ !inputs.drift }}",
        "Resolve target commit and tfcmt environment": "${{ !inputs.drift }}",
        "Check out the pinned production.json .iac commit while keeping main wrapper": (
            "${{ inputs.drift }}"
        ),
        "Publish exit codes": "${{ always() && inputs.drift }}",
    }


def test_drift_checks_out_the_pinned_commit_and_keeps_the_wrapper_from_main(
    tmp_path: Path,
) -> None:
    repo, runner_temp = tmp_path / "repo", tmp_path / "temp"
    runner_temp.mkdir()
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "RUNNER_TEMP": str(runner_temp),
        "GITHUB_ENV": str(tmp_path / "github_env"),
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "test-identity",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "test-identity",
    }
    wrapper = repo / ".github/actions/iac/run_iac_stack.sh"
    wrapper.parent.mkdir(parents=True)

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(repo), *args], env=env, capture_output=True, text=True, check=True
        ).stdout.strip()

    def commit(stack: str, pin: str) -> str:
        (repo / "stack.tf").write_text(stack, encoding="utf-8")
        wrapper.write_text(stack, encoding="utf-8")
        (repo / "production.json").write_text(json.dumps({"iac": pin}), encoding="utf-8")
        git("add", "-A")
        git("commit", "-qm", stack)
        return git("rev-parse", "HEAD")

    git("init", "-q", "-b", "main")
    pinned = commit("pinned", "0" * 40)
    step = next(s for s in PLAN_STEPS if s.get("id") == "pin")

    def check_out() -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", "-c", step["run"]],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    commit("main-is-ahead", pinned)
    proc = check_out()
    assert proc.returncode == 0, proc.stderr
    assert git("rev-parse", "HEAD") == pinned
    assert (repo / "stack.tf").read_text(encoding="utf-8") == "pinned"
    assert json.loads((repo / "production.json").read_text(encoding="utf-8"))["iac"] == pinned
    assert (runner_temp / "run_iac_stack.sh").read_text(encoding="utf-8") == "main-is-ahead"

    git("checkout", "-qf", "main")
    git("checkout", "-qb", "side")
    stray = commit("not-on-main", pinned)
    git("checkout", "-q", "main")
    commit("points-off-main", stray)
    proc = check_out()
    assert proc.returncode != 0
    assert "is not an ancestor" in proc.stderr
