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


def _j(run: str, extra: str = "") -> str:
    """One job `j` with a single `run:` block."""
    body = "".join(f"          {line}\n" for line in run.splitlines())
    return f"jobs:\n  j:\n{extra}    steps:\n      - run: |\n{body}"


@pytest.mark.parametrize(
    "run",
    [
        'bash "$WRAPPER" pr-plan stacks/10-base',
        '"$WRAPPER" pr-plan "$STACK"',
        'timeout 60 "$WRAPPER" pr-plan "$STACK"',
        'bash -euo pipefail "$WRAPPER" "$CMD" "$STACK"',
        'x="$("$WRAPPER" apply "$STACK")"',
        "bash .github/actions/iac/run_iac_*.sh plan stacks/10-base",
        "./.github/actions/iac/*.sh apply \"$STACK\"",
        'bash /tmp/w.sh "$ACTION" stacks/10-base',
        "X=1 ./w plan stacks/10-base",
        "x=\"$(bash /tmp/w plan stacks/10-base)\"",
        'bash -o nounset "$WRAPPER" "$CMD" "$STACK"',
        'bash --norc "$WRAPPER" "$CMD" "$STACK"',
        'y=$("$WRAPPER")',
        'echo "out: `$WRAPPER x y`"',
        'echo "out: $(bash $WRAPPER x y)"',
        'bash -c "tofu plan"',
        'echo "true; ./run_iac_stack.sh apply stacks/10-base" | bash',
        'X="$(tofu plan)" bash run_iac_stack.sh plan stacks/10-base',
        'X="$($TOOL out)" bash run_iac_stack.sh plan stacks/10-base',
        'echo "a << b"\n"$WRAPPER" plan "$STACK"',
        'x=$((1<<bits))\n"$WRAPPER" plan "$STACK"',
        "python3 - <<'PY'\nx = 1",
        "cp .github/actions/iac/run_iac_stack.sh /tmp/w.sh",
        "tofu -chdir=stacks/10-base plan",
        "cd stacks/10-base && terraform apply -auto-approve",
        'timeout 60 tofu -chdir="$STACK" destroy',
        "x=\"$(tofu -chdir=stacks/10-base $VERB)\"",
        "bash <<'EOF'\ntofu -chdir=stacks/10-base plan\nEOF",
    ],
)
def test_tofu_reached_by_a_form_the_scanner_cannot_bind_is_an_error(
    tmp_path: Path, run: str
) -> None:
    assert any(e.startswith("B3:iac.yml:j:") for e in _b3_errors(tmp_path, run)), run


def test_wrapper_held_in_env_or_tofu_in_a_composite_action_is_an_error(tmp_path: Path) -> None:
    wf = _j("python3 run.py", "    env:\n      W: .github/actions/iac/run_iac_stack.sh\n")
    root = _tree(tmp_path, live={}, workflow=wf)
    _write(
        root,
        ".github/actions/x/action.yml",
        "runs:\n  using: composite\n  steps:\n    - run: tofu apply\n      shell: bash\n",
    )
    errs = [m for _l, _g, m in build_env_graph(root, as_of=TODAY).errors]
    assert "B3:wrapper_path_in_env:iac.yml:j" in errs
    assert "B3:composite_action_not_modelled:.github/actions/x/action.yml" in errs


@pytest.mark.parametrize(
    "run",
    [
        "bash -n scripts/*.sh .github/actions/iac/*.sh",
        "tofu -chdir=stacks/10-base init -input=false >/dev/null",
        'n="$(tofu -chdir=stacks/10-base output -json ids)"',
        'command -v tofu >/dev/null || { echo "install tofu and plan stacks/10-base"; exit 1; }',
        '[ -n "${!name:-}" ] || [[ "$x" =~ ^[0-9]+$ ]]',
        'case "$X" in\n  a|b) ;;\n  *) echo no ;;\nesac',
        "n=\"$(jq -r '\n  [.a[] | select(.b)]\n  | if . == 0 then \"m\" else . end\n')\"",
        "python3 - <<'PY'\n$x = 1\nPY",
        'git diff "$BASE" stacks/10-base',
        'cat <<"$X"',
        'GITHUB_COMMIT_SHA="$SHA" apply stacks/10-base x',
        'echo "URL(s) in \\`laws/*.yaml\\`:"',
        "echo '```text'\necho 'run $(bash $X) `$Y`'",
        'files=("$a" "$b")',
        'x=`date` && echo "`date` $x"',
        'echo "then run bash $X"',
    ],
)
def test_ordinary_shell_is_not_an_error(tmp_path: Path, run: str) -> None:
    assert _b3_errors(tmp_path, run) == []


def _provided(tmp_path: Path, run: str, step_env: str = "") -> list[str]:
    """TF_VAR_a, if the job counts as providing it to the wrapper call."""
    wf = _j(run)
    if step_env:
        wf = wf.replace("- run: |", f"- env:\n          TF_VAR_a: {step_env}\n        run: |")
    root = _tree(tmp_path, live={}, workflow=wf, stack_tf='variable "a" {\n}\n')
    g = build_env_graph(root, as_of=TODAY)
    assert g.errors == []
    assert ("B3.iac/j/stacks/10-base", "TF_VAR_a") in g.edges["env_req"]
    return [k[1] for k in g.edges["env_prod"]]


_PLAN = "bash run_iac_stack.sh plan stacks/10-base"


@pytest.mark.parametrize(
    ("run", "step_env"),
    [
        (f"unset TF_VAR_a\n{_PLAN}", "x"),
        (f"if true; then unset TF_VAR_a; fi\n{_PLAN}", "x"),
        (f"export -n TF_VAR_a\n{_PLAN}", "x"),
        (f"X=1 unset TF_VAR_a\n{_PLAN}", "x"),
        (f"bash <<EOF\nunset TF_VAR_a\n{_PLAN}\nEOF", "x"),
        (f"TF_VAR_a=1\n{_PLAN}", ""),
        (f"export TF_VAR_a\n{_PLAN}", ""),
        (f"unset TF_VAR_a\nexport TF_VAR_a\n{_PLAN}", "x"),
        (f"if true; then\n  export TF_VAR_a=1\nfi\n{_PLAN}", ""),
        (f"if true; then :; else export TF_VAR_a=1; fi\n{_PLAN}", ""),
        (f"for x in 1; do\n  export TF_VAR_a=1\ndone\n{_PLAN}", ""),
        (f'case "$X" in\n  y) export TF_VAR_a=1 ;;\nesac\n{_PLAN}', ""),
        (f'[ -n "$X" ] && export TF_VAR_a=1\n{_PLAN}', ""),
        (f'[ -n "$X" ] ||\n  export TF_VAR_a=1\n{_PLAN}', ""),
        (f'test -n "$X" || {{\n  export TF_VAR_a=1\n}}\n{_PLAN}', ""),
        (f"if true; then\n  TF_VAR_a=1\nfi\nexport TF_VAR_a\n{_PLAN}", ""),
        (f"cat <<EOF\nexport TF_VAR_a=1\nEOF\n{_PLAN}", ""),
        (f"if a; then :\nelse if b; then :; fi\nexport TF_VAR_a=1\nfi\n{_PLAN}", ""),
        (f"if a; then\n  {{ if b; then :; fi; }}\n  export TF_VAR_a=1\nfi\n{_PLAN}", ""),
    ],
)
def test_tf_var_that_tofu_may_not_see_is_not_a_provider(
    tmp_path: Path, run: str, step_env: str
) -> None:
    assert _provided(tmp_path, run, step_env) == []


@pytest.mark.parametrize(
    ("run", "step_env"),
    [
        (_PLAN, "x"),
        (f"export TF_VAR_a=1\n{_PLAN}", ""),
        (f"TF_VAR_a=1\nexport TF_VAR_a\n{_PLAN}", ""),
        (f"TF_VAR_a=\"$(python3 - <<'PY'\nif x:\nPY\n)\"\nexport TF_VAR_a\n{_PLAN}", ""),
        (f"unset TF_VAR_a\nTF_VAR_a='x y'\nexport TF_VAR_a\n{_PLAN}", "x"),
        (f"if true; then export TF_VAR_a=1; {_PLAN}; fi", ""),
        (f"cd . && export TF_VAR_a=1 && {_PLAN}", ""),
        (f"if true; then echo; fi\nexport TF_VAR_a=1\n{_PLAN}", ""),
        (f"x=\"$(jq -r '\n  | if . then 1 else 2 end\n')\"\nexport TF_VAR_a=1\n{_PLAN}", ""),
        (f'[ -n "$X" ] || {{ echo "no; fi"; exit 1; }}\nexport TF_VAR_a=1\n{_PLAN}', ""),
    ],
)
def test_tf_var_exported_on_every_path_to_the_call_is_a_provider(
    tmp_path: Path, run: str, step_env: str
) -> None:
    assert _provided(tmp_path, run, step_env) == ["TF_VAR_a"]
