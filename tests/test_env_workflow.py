"""Env-var graph B3: TF_VAR_* a workflow job provides against the stack variables it plans."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest
import z3

from formal.engine.paths import REPO_ROOT, load_facts
from formal.engine.registry import RepoIR
from formal.engine.verify import bind_ir_assertions
from formal.model.extractors.env_graph import build_env_graph, extract_env_graph
from formal.model.world import build_world

TODAY = date(2026, 12, 29)


def _write(root: Path, rel: str, text: str) -> None:
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_text(text, encoding="utf-8")


def _tree(tmp_path: Path, *, live: dict[str, list[str]], workflow: str, stack_tf: str = "") -> Path:
    _write(tmp_path, ".github/workflows/iac.yml", workflow)
    _write(
        tmp_path,
        "formal/pinned/live_env_keys.json",
        json.dumps(
            {
                "schema_version": 1,
                "observed_on": TODAY.isoformat(),
                "source": "unit-test",
                "github_environment_secrets": live,
            }
        ),
    )
    empty_contract = "schema_version: 1\nallow: []\n"
    _write(tmp_path, "formal/pinned/env_contract.yaml", empty_contract)
    if stack_tf:
        _write(tmp_path, "stacks/10-base/variables.tf", stack_tf)
    return tmp_path


def _unsat_core(root: Path, clause: str = "i1") -> tuple[z3.CheckSatResult, list[str]]:
    ir = RepoIR(facts={}, priors={})
    extract_env_graph(ir, root)
    w = build_world("t_", facts=load_facts(), env_universe=(ir.env_boundaries, ir.env_vars))
    b = z3.Const("b", w.env.prod.domain(0))
    v = z3.Const("v", w.env.prod.domain(1))
    s = z3.Solver()
    for label, expr in bind_ir_assertions(w, ir):
        if label.startswith(("env_", "no_env_edges")):
            s.assert_and_track(expr, label)
    s.assert_and_track(z3.ForAll([b, v], z3.Implies(w.env.req(b, v), w.env.prod(b, v))), clause)
    return s.check(), [str(c) for c in s.unsat_core()]


def _job(*runs: str) -> str:
    """A workflow with one job `j` and one step per script."""
    steps = "".join(
        "      - run: |\n" + "".join(f"          {line}\n" for line in run.splitlines())
        for run in runs
    )
    return "jobs:\n  j:\n    steps:\n" + steps


_TF_A = 'variable "a" {\n}\n'
_BASE = "B3.iac/j/stacks/10-base"


def test_stack_variable_without_default_needs_a_tf_var_in_the_calling_job(tmp_path: Path) -> None:
    tf = (
        'variable "token" {\n  type = string\n}\n'
        'variable "region" {\n  default = "eu"\n}\n'
        'variable "addr" {\n  type = string\n}\n'
    )
    wf = (
        "jobs:\n  apply:\n    environment: prod\n    steps:\n"
        "      - name: plan\n        env:\n          TF_VAR_token: ${{ secrets.T }}\n"
        "          TF_VAR_unused: x\n        run: |\n"
        '          export TF_VAR_addr="https://x/${domain}"\n'
        '          bash "$RUNNER_TEMP/run_iac_stack.sh" pr-plan stacks/10-base\n'
    )
    root = _tree(tmp_path, live={"prod": ["T"]}, workflow=wf, stack_tf=tf)
    g = build_env_graph(root, as_of=TODAY)
    b = "B3.iac/apply/stacks/10-base"
    assert sorted(k[1] for k in g.edges["env_req"] if k[0] == b) == ["TF_VAR_addr", "TF_VAR_token"]
    assert sorted(k[1] for k in g.edges["env_prod"] if k[0] == b) == [
        "TF_VAR_addr",
        "TF_VAR_token",
        "TF_VAR_unused",
    ]
    # A shell variable that is not exported never reaches tofu; Z3 names both sides.
    _write(root, ".github/workflows/iac.yml", wf.replace("export TF_VAR_addr", "TF_VAR_addr"))
    status, core = _unsat_core(root)
    assert status == z3.unsat
    assert any(c.startswith(f"env_req[{b}|TF_VAR_addr]") for c in core)


def test_each_step_has_its_own_boundary_and_only_tofu_commands_count(tmp_path: Path) -> None:
    wf = _job(
        "export TF_VAR_a=1\nbash run_iac_stack.sh plan \\\n  ./stacks/10-base",
        '# TF_VAR_a=1\nbash "$RUNNER_TEMP/run_iac_stack.sh" "$ACTION" stacks/10-base',
        "cp a/run_iac_stack.sh \"$RUNNER_TEMP/run_iac_stack.sh\"\n"
        "bash run_iac_stack.sh fmt-check\n"
        'X="$(bash run_iac_stack.sh print-tf-encryption stacks/10-base)"',
    )
    root = _tree(tmp_path, live={}, workflow=wf, stack_tf=_TF_A)
    g = build_env_graph(root, as_of=TODAY)
    assert g.errors == []
    assert {b for b in g.boundaries if b.startswith("B3.")} == {f"{_BASE}#0", f"{_BASE}#1"}
    assert [k for k in g.edges["env_prod"]] == [(f"{_BASE}#0", "TF_VAR_a")]
    assert (f"{_BASE}#1", "TF_VAR_a") in g.edges["env_req"]


@pytest.mark.parametrize("command", ["plan-summary", "apply", "destroy"])
def test_a_command_that_runs_tofu_needs_the_stack_variables(tmp_path: Path, command: str) -> None:
    wf = _job(f"bash run_iac_stack.sh {command} stacks/10-base p")
    g = build_env_graph(_tree(tmp_path, live={}, workflow=wf, stack_tf=_TF_A), as_of=TODAY)
    assert (_BASE, "TF_VAR_a") in g.edges["env_req"]
    assert (_BASE, "TF_VAR_a") not in g.edges["env_prod"]


@pytest.mark.parametrize(
    "run", ['bash run_iac_stack.sh pr-plan "$STACK"', 'bash run_iac_stack.sh "$ACTION" "$STACK"']
)
def test_a_call_without_a_literal_stack_is_an_error(tmp_path: Path, run: str) -> None:
    root = _tree(tmp_path, live={}, workflow=_job(run), stack_tf=_TF_A)
    errs = [m for _l, _g, m in build_env_graph(root, as_of=TODAY).errors]
    assert [e.rsplit(":", 1)[0] for e in errs] == [
        "B3:iac.yml:j:wrapper_call_without_literal_stack"
    ]


def test_missing_stack_broken_yaml_and_wrapper_in_an_action_fail_closed(tmp_path: Path) -> None:
    root = _tree(tmp_path, live={}, workflow=_job("bash run_iac_stack.sh plan stacks/ghost"))
    _write(
        root,
        ".github/actions/x/action.yml",
        "runs:\n  using: composite\n  steps:\n    - run: ./run_iac_stack.sh apply stacks/a\n",
    )
    errs = [m for _l, _g, m in build_env_graph(root, as_of=TODAY).errors]
    assert "B3:stack_missing:stacks/ghost" in errs
    assert "B3:composite_action_not_modelled:.github/actions/x/action.yml" in errs
    called = "jobs:\n  j:\n    uses: o/r/.github/workflows/x.yml@main\n"
    reused = build_env_graph(_tree(tmp_path / "r", live={}, workflow=called), as_of=TODAY)
    assert any("reusable_workflow_job_not_modelled" in m for _l, _g, m in reused.errors)
    bad = _tree(tmp_path / "y", live={}, workflow="jobs: [unclosed\n")
    assert any(m.endswith("yaml_error") for _l, _g, m in build_env_graph(bad).errors)


@pytest.mark.parametrize(
    ("called", "modelled"),
    [
        ("on: workflow_call\njobs: {}\n", False),  # the trigger must be a mapping key
        ("on:\n  push:\njobs: {}\n", False),
        (None, False),
        ("on:\n  workflow_call:\njobs:\n  n:\n    uses: ./.github/workflows/x.yml\n", False),
        # A nested call after a job that has steps is still refused.
        ("on:\n  workflow_call:\njobs:\n  m:\n    steps:\n      - run: echo\n"
         "  n:\n    uses: ./.github/workflows/x.yml\n", False),
        ("on:\n  workflow_call:\njobs:\n  n:\n    steps:\n"
         "      - run: bash run_iac_stack.sh plan stacks/10-base\n", True),
    ],
)  # fmt: skip
def test_only_a_call_of_a_local_called_workflow_is_modelled(
    tmp_path: Path, called: str | None, modelled: bool
) -> None:
    caller = "jobs:\n  j:\n    uses: ./.github/workflows/x.yml\n"
    root = _tree(tmp_path, live={}, workflow=caller, stack_tf=_TF_A)
    if called is not None:
        _write(root, ".github/workflows/x.yml", called)
    g = build_env_graph(root, as_of=TODAY)
    assert (g.errors == []) is modelled, g.errors
    # What the called job runs is bound under the file that holds it.
    assert ("B3.x/n/stacks/10-base" in g.boundaries) is modelled


def test_this_repository_binds_every_wrapper_call() -> None:
    """A workflow edit that hides a call from the search drops its boundary without an error."""
    stacks = ("10-base", "10-base/nodes", "15-secrets/prod", "20-platform", "30-apps/production")
    jobs = ("iac-plan/plan", "iac/production")
    expected = {f"B3.{job}/stacks/{s}" for job in jobs for s in stacks}
    expected.add("B3.iac/staging/stacks/30-apps/staging")
    # The daily check names the staging stack; it plans the production ones from a list.
    expected.add("B3.drift/drift_staging/stacks/30-apps/staging")
    g = build_env_graph(REPO_ROOT)
    assert {b for b in g.boundaries if b.startswith("B3.")} == expected
