"""Env-var graph: vendored SDK contract, B1/B3 extraction, and the Z3 binding (no clauses yet)."""

from __future__ import annotations

import json
import shutil
from datetime import date
from pathlib import Path

import pytest
import z3

from lib.engine.paths import REPO_ROOT, load_facts
from lib.engine.registry import RepoIR
from lib.engine.verify import bind_ir_assertions
from lib.formal.extractors.env_graph import (
    build_env_graph,
    extract_env_graph,
    load_sdk_contract,
)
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
    if stack_tf:
        _write(tmp_path, "stacks/10-base/variables.tf", stack_tf)
    return tmp_path


def _unsat_core(root: Path, clause: str = "i1") -> tuple[z3.CheckSatResult, list[str]]:
    ir = RepoIR(facts={}, priors={})
    extract_env_graph(ir, root)
    w = build_world("t_", facts=load_facts(), env_universe=(ir.env_boundaries, ir.env_vars))
    b = z3.Const("b", w.env_prod.domain(0))
    v = z3.Const("v", w.env_prod.domain(1))
    s = z3.Solver()
    for label, expr in bind_ir_assertions(w, ir):
        if label.startswith(("env_", "no_env_edges")):
            s.assert_and_track(expr, label)
    s.assert_and_track(z3.ForAll([b, v], z3.Implies(w.env_req(b, v), w.env_prod(b, v))), clause)
    return s.check(), [str(c) for c in s.unsat_core()]


def test_repo_sdk_contract_is_pinned_and_loads() -> None:
    sdk, errs = load_sdk_contract(REPO_ROOT)
    assert errs == [] and sdk is not None
    pin = json.loads((REPO_ROOT / "production.json").read_text())
    assert sdk.tag == pin["apps"]["canary"]["version"]
    assert sdk.fields["DATABASE_URL"]["required"] is True
    assert sdk.fields["LLM_API_KEY"]["required_in"] == []  # optional feature, not required anywhere
    assert sdk.shared_sensitive["S3_SECRET_KEY"] is True


def test_sdk_contract_fails_closed_on_tamper_and_pin_drift(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / "services" / "canary", tmp_path / "services" / "canary")
    shutil.copy(REPO_ROOT / "production.json", tmp_path / "production.json")
    assert load_sdk_contract(tmp_path)[1] == []
    manifest = tmp_path / "services" / "canary" / "env.manifest.json"
    manifest.write_text(manifest.read_text() + "\n", encoding="utf-8")
    assert any("env.manifest.json does not match" in e for e in load_sdk_contract(tmp_path)[1])
    shutil.copy(REPO_ROOT / "services/canary/env.manifest.json", manifest)
    prod = json.loads((tmp_path / "production.json").read_text())
    prod["apps"]["canary"]["version"] = "v9.9.9"
    (tmp_path / "production.json").write_text(json.dumps(prod), encoding="utf-8")
    assert any("!= production.json" in e for e in load_sdk_contract(tmp_path)[1])
    (tmp_path / "services" / "canary" / "sdk.lock").unlink()
    assert "sdk.lock unreadable" in load_sdk_contract(tmp_path)[1][0]


def test_repo_graph_has_no_unprovided_required_variable() -> None:
    g = build_env_graph(REPO_ROOT, as_of=TODAY)
    assert g.errors == []
    assert {"B1.production", "B3.iac/production/stacks/20-platform"} <= g.boundaries
    missing = sorted(k for k in g.edges["env_req"] if k not in g.edges["env_prod"])
    assert missing == []
    assert ("TF_VAR_data00_server_id",) not in g.edges["env_sens"]  # secrets come from the manifest


def test_default_world_and_verify_world_share_the_env_sorts() -> None:
    ir = RepoIR(facts={}, priors={})
    extract_env_graph(ir, REPO_ROOT)
    w = build_world("ir_", facts=load_facts())
    assert (tuple(w.env_boundaries), tuple(w.env_vars)) == (ir.env_boundaries, ir.env_vars)


def test_unscoped_job_secret_is_named_by_the_unsat_core(tmp_path: Path) -> None:
    root = _tree(
        tmp_path,
        live={"staging": ["A"]},
        workflow=(
            "jobs:\n  ok:\n    environment: staging\n    env:\n      X: ${{ secrets.A }}\n"
            "  bad:\n    steps:\n      - run: echo ${{ secrets.LEAKED }}\n"
        ),
    )
    status, core = _unsat_core(root)
    assert status == z3.unsat
    assert any(c.startswith("env_req[B1.<repo_unscoped>|LEAKED]") for c in core)


def test_missing_and_orphan_secrets_only_in_the_right_environment(tmp_path: Path) -> None:
    root = _tree(
        tmp_path,
        live={"staging": ["A", "ORPHAN"], "production": ["B"]},
        workflow=(
            "jobs:\n  s:\n    environment: staging\n    env:\n      X: ${{ secrets.A }}\n"
            "      Y: ${{ secrets.B }}\n  p:\n    environment: production\n    env:\n"
            "      Z: ${{ secrets.B }}\n"
        ),
    )
    g = build_env_graph(root, as_of=TODAY)
    unprovided = sorted(k for k in g.edges["env_req"] if k not in g.edges["env_prod"])
    assert unprovided == [("B1.staging", "B")]  # B exists only in production
    assert ("B1.staging", "ORPHAN") not in g.edges["env_cons"]
    assert ("B1.staging", "ORPHAN") in g.edges["env_prod"]


def test_environment_without_live_reading_fails_closed(tmp_path: Path) -> None:
    root = _tree(
        tmp_path,
        live={"staging": []},
        workflow="jobs:\n  p:\n    environment: ghost\n    env:\n      X: ${{ secrets.A }}\n",
    )
    assert ("R-013", "V-M2-05", "live_env_keys:no_reading:ghost") in build_env_graph(root).errors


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


@pytest.mark.parametrize("bad", ["not json", "[]", '{"schema_version": 2}'])
def test_bad_live_keys_file_is_an_extraction_error(tmp_path: Path, bad: str) -> None:
    root = _tree(tmp_path, live={}, workflow="jobs: {}\n")
    _write(root, "laws/live_env_keys.json", bad)
    assert build_env_graph(root, as_of=TODAY).errors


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


def test_deleted_vendored_sdk_dir_is_an_error_when_production_pins_canary(tmp_path: Path) -> None:
    assert load_sdk_contract(tmp_path) == (None, [])
    (tmp_path / "production.json").write_text('{"apps": {"canary": {}}}', encoding="utf-8")
    assert load_sdk_contract(tmp_path)[1] == ["vendored SDK contract directory is missing"]


def test_stale_live_reading_is_surfaced_and_empty_universe_binds(tmp_path: Path) -> None:
    root = _tree(tmp_path, live={"staging": []}, workflow="jobs:\n  s:\n    environment: staging\n")
    g = build_env_graph(root, as_of=date(2036, 1, 1))
    assert g.stale and g.errors == []
    ir = RepoIR(facts={}, priors={})
    extract_env_graph(ir, root)
    assert ir.env_boundaries and not ir.env_vars  # boundary only: the placeholder var must bind
    w = build_world("e_", facts=load_facts(), env_universe=(ir.env_boundaries, ir.env_vars))
    assert [lbl for lbl, _ in bind_ir_assertions(w, ir) if lbl == "no_env_edges"]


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
