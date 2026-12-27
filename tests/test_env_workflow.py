"""Env-var graph B3: TF_VAR_* a workflow job provides against the stack variables it plans."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest
import z3

from lib.engine.paths import load_facts
from lib.engine.registry import RepoIR
from lib.engine.verify import bind_ir_assertions
from lib.formal.extractors.env_graph import build_env_graph, extract_env_graph
from lib.formal.world import build_world

TODAY = date(2026, 12, 26)


def _write(root: Path, rel: str, text: str) -> None:
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_text(text, encoding="utf-8")


def _tree(tmp_path: Path, *, live: dict[str, list[str]], workflow: str, stack_tf: str = "") -> Path:
    _write(tmp_path, ".github/workflows/iac.yml", workflow)
    _write(
        tmp_path,
        "laws/live_env_keys.json",
        json.dumps(
            {
                "schema_version": 1,
                "observed_on": TODAY.isoformat(),
                "source": "unit-test",
                "github_environment_secrets": live,
            }
        ),
    )
    _write(tmp_path, "laws/env_contract.yaml", "schema_version: 1\nallow: []\naliases: []\n")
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
        "      - name: summary only\n        run: bash run_iac_stack.sh plan-summary stacks/20-x\n"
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
    assert not any(k[0].endswith("stacks/20-x") for k in g.edges["env_prod"])  # not a TF command
    # Dropping the export leaves a required variable with no producer; Z3 names both sides.
    _write(root, ".github/workflows/iac.yml", wf.replace("export TF_VAR_addr", "echo TF_VAR_addr"))
    status, core = _unsat_core(root)
    assert status == z3.unsat
    assert any(c.startswith(f"env_req[{b}|TF_VAR_addr]") for c in core)


_CALL = 'bash "$RUNNER_TEMP/run_iac_stack.sh" '


def _b3_errors(tmp_path: Path, run: str, stack_tf: str = 'variable "a" {\n}\n') -> list[str]:
    wf = "jobs:\n  j:\n    steps:\n      - run: |\n" + "".join(
        f"          {line}\n" for line in run.splitlines()
    )
    root = _tree(tmp_path, live={}, workflow=wf, stack_tf=stack_tf)
    return [m for _l, _g, m in build_env_graph(root, as_of=TODAY).errors]


@pytest.mark.parametrize(
    "run",
    [
        _CALL + "pr-plan \"$STACK\"",  # stack is not a literal
        "sudo ./run_iac_stack.sh plan stacks/10-base",  # a form the scanner does not model
        "env V=1 ./run_iac_stack.sh apply stacks/10-base",
        "S=run_iac_stack.sh; bash $S plan stacks/10-base",
        "source run_iac_stack.sh plan stacks/10-base",
        "bash run_iac_stack.sh destroy stacks/10-base",  # a command that is not known to be safe
        "echo $(./run_iac_stack.sh apply stacks/10-base p)",  # a call inside a benign head
        "printf '%s' `./run_iac_stack.sh apply stacks/10-base p`",
    ],
)
def test_unparsable_wrapper_call_is_an_error_not_a_missing_obligation(
    tmp_path: Path, run: str
) -> None:
    assert any(e.startswith("B3:iac.yml:j:") for e in _b3_errors(tmp_path, run))


def test_backslash_continuation_and_dot_slash_stack_are_followed(tmp_path: Path) -> None:
    root = _tree(
        tmp_path,
        live={},
        workflow=(
            "jobs:\n  j:\n    steps:\n      - run: |\n"
            "          export TF_VAR_a=1\n"
            "          bash run_iac_stack.sh plan \\\n            ./stacks/10-base\n"
            "          export TF_VAR_late=1\n"
        ),
        stack_tf='variable "a" {\n}\n',
    )
    g = build_env_graph(root, as_of=TODAY)
    assert g.errors == []
    assert [k for k in g.edges["env_prod"]] == [("B3.iac/j/stacks/10-base", "TF_VAR_a")]


def test_unset_and_missing_stack_and_broken_yaml_fail_closed(tmp_path: Path) -> None:
    errs = _b3_errors(tmp_path, "export TF_VAR_a=1\nunset TF_VAR_a\n" + _CALL + "plan stacks/ghost")
    assert "B3:stack_missing:stacks/ghost" in errs
    root = _tree(tmp_path / "y", live={}, workflow="jobs: [unclosed\n")
    assert any(m.endswith("yaml_error") for _l, _g, m in build_env_graph(root).errors)
    root = _tree(tmp_path / "z", live={}, workflow="- not\n- a mapping\n")
    assert any(m.endswith("yaml_error") for _l, _g, m in build_env_graph(root).errors)


def test_scan_scope_inline_assignments_and_per_step_obligations(tmp_path: Path) -> None:
    wf = (
        "jobs:\n  j:\n    steps:\n"
        "      - run: |\n          TF_VAR_a=1 bash run_iac_stack.sh plan stacks/10-base\n"
        "          export TF_VAR_b=1; unset TF_VAR_b; bash run_iac_stack.sh plan stacks/10-base\n"
        "      - run: bash run_iac_stack.sh apply stacks/10-base\n"
    )
    root = _tree(tmp_path, live={}, workflow=wf, stack_tf='variable "a" {\n}\nvariable "b" {\n}\n')
    _write(root, ".github/workflows/other.yaml", wf.replace("TF_VAR_a=1 ", ""))
    g = build_env_graph(root, as_of=TODAY)
    assert g.errors == []
    assert {b for b in g.boundaries if b.startswith("B3.")} == {
        "B3.iac/j/stacks/10-base#0",
        "B3.iac/j/stacks/10-base#1",
        "B3.other/j/stacks/10-base#0",
        "B3.other/j/stacks/10-base#1",
    }  # .yaml is scanned, and each step carries its own obligation
    # the inline TF_VAR_a belongs to one call only, the unset removes TF_VAR_b before the second
    assert not [k for k in g.edges["env_prod"] if k[1] in {"TF_VAR_a", "TF_VAR_b"}]


def test_direct_execution_and_non_stack_commands_are_not_errors(tmp_path: Path) -> None:
    run = (
        "          ./scripts/run_iac_stack.sh preview-teardown\n"
        "          bash .github/actions/iac/run_iac_stack.sh fmt-check\n"
        '          X="$(bash "$RUNNER_TEMP/run_iac_stack.sh" print-tf-encryption stacks/a)"\n'
    )
    wf = "jobs:\n  j:\n    steps:\n      - run: |\n" + run
    root = _tree(tmp_path, live={}, workflow=wf, stack_tf='variable "a" {\n}\n')
    g = build_env_graph(root, as_of=TODAY)
    assert g.errors == [] and not [b for b in g.boundaries if b.startswith("B3.")]
    direct = "jobs:\n  j:\n    steps:\n      - run: ./run_iac_stack.sh pr-plan stacks/10-base\n"
    _write(root, ".github/workflows/iac.yml", direct)
    edges = build_env_graph(root, as_of=TODAY).edges
    assert ("B3.iac/j/stacks/10-base", "TF_VAR_a") in edges["env_req"]


def test_plan_summary_needs_its_tf_vars_like_apply(tmp_path: Path) -> None:
    root = _tree(
        tmp_path,
        live={},
        workflow=(
            "jobs:\n  j:\n    steps:\n"
            "      - run: bash run_iac_stack.sh plan-summary stacks/10-base p\n"
        ),
        stack_tf='variable "a" {\n}\n',
    )
    g = build_env_graph(root, as_of=TODAY)
    assert ("B3.iac/j/stacks/10-base", "TF_VAR_a") in g.edges["env_req"]
    assert ("B3.iac/j/stacks/10-base", "TF_VAR_a") not in g.edges["env_prod"]


def test_forms_the_scanner_cannot_bind_are_errors(tmp_path: Path) -> None:
    root = _tree(
        tmp_path,
        live={},
        workflow=(
            "jobs:\n  r:\n    uses: ./.github/workflows/x.yml\n  j:\n    steps:\n"
            "      - working-directory: sub\n"
            "        run: bash run_iac_stack.sh plan stacks/10-base\n"
            "      - run: 7\n"
        ),
        stack_tf='variable "a" {\n}\n',
    )
    _write(root, ".github/actions/x/action.yml",
        "runs:\n  steps:\n    - run: bash run_iac_stack.sh\n")
    errs = "\n".join(m for _l, _g, m in build_env_graph(root, as_of=TODAY).errors)
    for needle in (
        "reusable_workflow_job_not_modelled:iac.yml:r",
        "working_directory_not_modelled:iac.yml:j",
        "composite_action_not_modelled:.github/actions/x/action.yml",
    ):
        assert needle in errs
