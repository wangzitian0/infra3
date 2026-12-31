"""Conftest plan policies (issue 496): every stack directory is found here, none is listed."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from formal.engine.verify import COVERED_PLAN_STACKS, verify_stack_plan

ROOT = Path(__file__).resolve().parents[1]
WRAPPER = ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh"
POLICY = WRAPPER.parent / "policy"
DIRS = sorted(path for path in (POLICY / "stack").iterdir() if path.is_dir())
STACKS = [path.name for path in DIRS if not (path / "NOT_PORTED").exists()]
CODE = re.compile(r"^\[([a-z-]+)\]")
RULE = re.compile(r"^[a-z_]+(\([^)]*\))?( contains [^\n]+)? if \{$", re.M)


SETUP = WRAPPER.parent / "setup-tools" / "action.yml"


@pytest.fixture(autouse=True, scope="module")
def _tools() -> None:
    missing = [tool for tool in ("conftest", "yamllint") if shutil.which(tool) is None]
    if missing and not os.environ.get("CI"):
        pytest.skip(f"not installed: {', '.join(missing)}")
    assert not missing, f"cannot tell without {missing}"


def _stack_dir(name: str) -> str:
    return "stacks/" + name.replace("_", "/")


def _fixtures(name: str) -> list[Path]:
    return sorted((POLICY / "stack" / name / "fixtures").glob("*.json"))


def _denials(policy: Path, name: str) -> dict[str, set[str]]:
    """The codes that deny each fixture of a stack."""
    fixtures = _fixtures(name)
    done = subprocess.run(
        ["conftest", "test", "--no-color", "--parser", "json", "--output", "json",
         "--policy", str(policy / "lib"), "--policy", str(policy / "stack" / name),
         "--data", str(ROOT / "facts.yaml"), *map(str, fixtures)],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode in (0, 1), done.stderr
    out: dict[str, set[str]] = {}
    for result in json.loads(done.stdout):
        codes = set()
        for failure in result.get("failures") or ():
            match = CODE.match(failure["msg"])
            assert match, failure["msg"]
            codes.add(match[1])
        out[Path(result["filename"]).stem] = codes
    assert sorted(out) == [path.stem for path in fixtures]
    return out


def _run_check(stack: str, plan: Path, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(WRAPPER), "verify-formal-plan", stack, str(plan)],
        env={**os.environ, **env}, capture_output=True, text=True, check=False,
    )  # fmt: skip


def test_every_covered_stack_has_a_directory() -> None:
    assert [_stack_dir(path.name) for path in DIRS] == sorted(COVERED_PLAN_STACKS)
    assert "20-platform" in STACKS
    for path in DIRS:
        if path.name not in STACKS:
            assert [p.name for p in path.iterdir()] == ["NOT_PORTED"], path.name


def test_a_stack_without_a_directory_fails_and_an_unported_one_says_so(tmp_path: Path) -> None:
    policy = tmp_path / "policy"
    shutil.copytree(POLICY, policy)
    plan = POLICY / "stack" / "20-platform" / "fixtures" / "pass-compose.json"
    env = {"INFRA3_POLICY_ROOT": str(policy)}

    shutil.rmtree(policy / "stack" / "20-platform")
    done = _run_check("stacks/20-platform", plan, **env)
    assert done.returncode != 0, done.stdout
    assert "no plan policy directory" in done.stderr

    done = _run_check("stacks/99-unknown", plan, **env)
    assert done.returncode == 0, done.stderr
    assert "POLICY_PLAN_CHECK: NOT_COVERED (stacks/99-unknown)" in done.stdout

    (policy / "stack" / "20-platform").mkdir()
    (policy / "stack" / "20-platform" / "NOT_PORTED").write_text("", "utf-8")
    done = _run_check("stacks/20-platform", plan, **env)
    assert done.returncode == 0, done.stderr
    assert "POLICY_PLAN_CHECK: NOT_PORTED (stacks/20-platform)" in done.stdout

    (policy / "stack" / "20-platform" / "a.rego").write_text("package main\n", "utf-8")
    done = _run_check("stacks/20-platform", plan, **env)
    assert done.returncode != 0, done.stdout


def test_a_copy_of_the_wrapper_alone_does_not_read_the_policies_of_the_tree(
    tmp_path: Path,
) -> None:
    copied = tmp_path / "run_iac_stack.sh"
    shutil.copy2(WRAPPER, copied)
    plan = POLICY / "stack" / "20-platform" / "fixtures" / "pass-compose.json"
    done = subprocess.run(
        ["bash", str(copied), "verify-formal-plan", "stacks/20-platform", str(plan)],
        env={**os.environ, "REPO_ROOT": str(ROOT)}, capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode != 0, done.stdout
    assert "plan policies missing" in done.stderr


def _fake(directory: Path, name: str, body: str) -> None:
    (directory / name).write_text(f"#!/bin/bash\n{body}\n", "utf-8")
    (directory / name).chmod(0o755)


@pytest.mark.parametrize("tool", ["conftest", "yamllint"])
def test_a_policy_tool_sees_no_secret_of_the_job(tool: str, tmp_path: Path) -> None:
    real = shutil.which(tool)
    _fake(tmp_path, tool, f'env >> "$HOME/seen"\nexec "{real}" "$@"')
    plan = POLICY / "stack" / "20-platform" / "fixtures" / "pass-compose.json"
    done = _run_check(
        "stacks/20-platform", plan,
        PATH=f"{tmp_path}:{os.environ['PATH']}", HOME=str(tmp_path),
        STATE_ENCRYPTION_KEY="canary-secret", TF_ENCRYPTION="canary-secret",
    )  # fmt: skip
    assert done.returncode == 0, done.stdout + done.stderr
    seen = (tmp_path / "seen").read_text("utf-8")
    assert "PATH=" in seen
    assert "canary-secret" not in seen


@pytest.mark.parametrize("version, passes", [("1.38.0", True), ("1.35.1", False)])
def test_the_install_step_refuses_another_yamllint(
    version: str, passes: bool, tmp_path: Path
) -> None:
    (step,) = yaml.safe_load(SETUP.read_text("utf-8"))["runs"]["steps"]
    for name in ("curl", "sha256sum", "tar", "sudo", "rm"):
        _fake(tmp_path, name, "exit 0")
    # A venv whose pip installs `version`, while the runner's own yamllint is on PATH.
    _fake(tmp_path, "yamllint", "echo yamllint 1.38.0")
    _fake(
        tmp_path,
        "python3",
        'mkdir -p "$3/bin"\nprintf "#!/bin/bash\\nexit 0\\n" > "$3/bin/pip"\n'
        f'printf "#!/bin/bash\\necho yamllint {version}\\n" > "$3/bin/yamllint"\n'
        'chmod 755 "$3/bin/pip" "$3/bin/yamllint"',
    )
    added = tmp_path / "github_path"
    env = {
        "PATH": f"{tmp_path}:{os.environ['PATH']}", "RUNNER_TEMP": str(tmp_path),
        "GITHUB_PATH": str(added),
        "INSTALL_CF": "false", "INSTALL_TFCMT": "false", "INSTALL_CONFTEST": "true",
    }  # fmt: skip
    done = subprocess.run(
        ["bash", "-c", step["run"]], env=env, capture_output=True, text=True, check=False
    )
    assert (done.returncode == 0) is passes, done.stderr
    assert added.read_text("utf-8").strip() == str(tmp_path / "yamllint-bin")


@pytest.mark.parametrize("workflow, job", [("iac.yml", "production"), ("iac-plan.yml", "plan")])
def test_a_job_that_plans_another_commit_keeps_the_policies_of_this_one(
    workflow: str, job: str
) -> None:
    text = (ROOT / ".github" / "workflows" / workflow).read_text("utf-8")
    steps = [str(step.get("run", "")) for step in yaml.safe_load(text)["jobs"][job]["steps"]]
    kept = 'cp -R .github/actions/iac/policy "$RUNNER_TEMP/policy"'
    (step,) = [run for run in steps if kept in run]
    assert step.index(kept) < step.index("git checkout --detach")


@pytest.mark.parametrize("name", STACKS)
def test_each_fixture_gets_the_verdict_its_name_says(name: str) -> None:
    assert (ROOT / _stack_dir(name)).is_dir(), "the directory names no stack"
    denials = _denials(POLICY, name)
    assert any(stem.startswith("pass-") for stem in denials)
    assert any(stem.startswith("fail-") for stem in denials)
    for stem, codes in denials.items():
        if stem.startswith("pass-"):
            assert not codes, stem
        else:
            assert codes == {stem.removeprefix("fail-").split("--")[0]}, stem


@pytest.mark.parametrize("name", STACKS)
def test_the_older_check_agrees(name: str) -> None:
    """Deleted with the older check. Until then a port may not accept what it rejects."""
    for path in _fixtures(name):
        result = verify_stack_plan(_stack_dir(name), json.loads(path.read_text("utf-8")))
        expected = "PASS" if path.stem.startswith("pass-") else "FAIL"
        assert result.status == expected, f"{path.stem}: {result.errors}"


@pytest.mark.parametrize("name", STACKS)
def test_every_rule_of_a_stack_is_needed_by_a_fixture(name: str, tmp_path: Path) -> None:
    """Switch off one rule at a time; some fixture must then get another verdict.

    A rule of `lib/` is judged only where the stack reads it.
    """
    baseline = _denials(POLICY, name)
    stack_text = "".join(p.read_text("utf-8") for p in (POLICY / "stack" / name).glob("*.rego"))
    survivors = []
    files = [*(POLICY / "lib").glob("*.rego"), *(POLICY / "stack" / name).glob("*.rego")]
    for source in files:
        text = source.read_text("utf-8")
        for index, rule in enumerate(RULE.finditer(text)):
            head = rule.group(0).split()[0].split("(")[0]
            if source.parent.name == "lib" and not _reads(stack_text, head):
                continue
            mutant = tmp_path / f"{source.stem}-{index}"
            shutil.copytree(POLICY, mutant)
            (mutant / source.relative_to(POLICY)).write_text(
                text[: rule.end()] + "\n\tfalse" + text[rule.end() :], encoding="utf-8"
            )
            if _denials(mutant, name) == baseline:
                survivors.append(f"{source.name}:{rule.group(0)}")
    assert not survivors, survivors


def _reads(stack_text: str, head: str) -> bool:
    """Whether the stack reaches a rule of lib/, directly or through another rule of lib/."""
    lib = "\n".join(p.read_text("utf-8") for p in (POLICY / "lib").glob("*.rego"))
    blocks = [b for b in re.split(r"\n\n+", lib) if b.strip()]
    reached = set(re.findall(r"\b(?:dokploy|plan)\.([a-z_]+)", stack_text))
    grown = True
    while grown:
        before = len(reached)
        for block in blocks:
            defined = re.search(r"^([a-z_]+)", block, re.M)
            if defined and defined[1] in reached:
                reached |= set(re.findall(r"\b[a-z_]+\b", block))
        grown = len(reached) > before
    return head in reached


def test_the_wrapper_rejects_a_broken_plan_and_accepts_a_good_one() -> None:
    fixtures = POLICY / "stack" / "20-platform" / "fixtures"
    good = _run_check("stacks/20-platform", fixtures / "pass-compose.json")
    assert good.returncode == 0, good.stdout + good.stderr
    bad = _run_check("stacks/20-platform", fixtures / "fail-legacy-env--env-map.json")
    assert bad.returncode != 0
    assert "plan policy check failed for stacks/20-platform" in bad.stderr


def test_a_policy_alone_can_stop_the_wrapper(tmp_path: Path) -> None:
    """The older check accepts this plan, so only the policy can refuse it."""
    policy = tmp_path / "policy"
    shutil.copytree(POLICY, policy)
    (policy / "stack" / "20-platform" / "extra.rego").write_text(
        'package main\n\ndeny contains "[extra] refused" if input.planned_values\n', "utf-8"
    )
    good = POLICY / "stack" / "20-platform" / "fixtures" / "pass-compose.json"
    done = _run_check("stacks/20-platform", good, INFRA3_POLICY_ROOT=str(policy))
    assert done.returncode != 0
    assert "[extra] refused" in done.stdout


@pytest.mark.parametrize("break_it", ["no policy root", "no deny rule"])
def test_the_wrapper_does_not_pass_what_it_could_not_check(break_it: str, tmp_path: Path) -> None:
    policy = tmp_path / "policy"
    if break_it == "no deny rule":
        shutil.copytree(POLICY / "lib", policy / "lib")
        (policy / "stack" / "20-platform").mkdir(parents=True)
        (policy / "stack" / "20-platform" / "none.rego").write_text("package main\n", "utf-8")
    good = POLICY / "stack" / "20-platform" / "fixtures" / "pass-compose.json"
    done = _run_check("stacks/20-platform", good, INFRA3_POLICY_ROOT=str(policy))
    assert done.returncode != 0, done.stdout


def test_a_duplicate_compose_key_stops_the_wrapper(tmp_path: Path) -> None:
    fixture = POLICY / "stack" / "20-platform" / "fixtures" / "pass-compose.json"
    plan = json.loads(fixture.read_text("utf-8"))
    (res,) = plan["planned_values"]["root_module"]["child_modules"][0]["child_modules"][0][
        "resources"
    ]
    res["values"]["raw"]["compose_file"] = (
        "services:\n  a:\n    environment:\n      SIGNOZ_JWT_SECRET: x\n    environment: {}\n"
    )
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), "utf-8")
    assert verify_stack_plan("stacks/20-platform", plan).status == "FAIL"
    done = _run_check("stacks/20-platform", path)
    assert done.returncode != 0
    assert "duplicate key" in done.stderr


@pytest.mark.parametrize("service", ["otlp", "analytics", "homer"])
def test_the_compose_files_of_the_platform_pass(service: str, tmp_path: Path) -> None:
    fixture = POLICY / "stack" / "20-platform" / "fixtures" / "pass-compose.json"
    plan = json.loads(fixture.read_text("utf-8"))
    (res,) = plan["planned_values"]["root_module"]["child_modules"][0]["child_modules"][0][
        "resources"
    ]
    compose = ROOT / "services" / service / "compose.yaml"
    res["values"]["raw"]["compose_file"] = compose.read_text("utf-8")
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), "utf-8")
    done = _run_check("stacks/20-platform", path)
    assert done.returncode == 0, done.stdout + done.stderr
