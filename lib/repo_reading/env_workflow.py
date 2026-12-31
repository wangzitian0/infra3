"""Env-var graph, workflow side: the B3 `TF_VAR_*` providers.

Workflow YAML is parsed with PyYAML. `run:` shell is not parsed: a `run:` block is only searched
for the stack each wrapper call names and for `export TF_VAR_x`. `tofu` itself rejects a run that
misses a required variable. Base dependencies only (the HCL parser is imported lazily).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from lib.repo_reading.workflows import local_workflow
from lib.ssot import load_yaml_text

_WRAPPER = "run_iac_stack.sh"
_NO_TF_CMDS = frozenset(  # wrapper commands that never run tofu on a stack
    {
        "fmt-check",
        "validate-all",
        "preview-train",
        "preview-teardown",
        "print-tf-encryption",
        "summarize-plan-json",
        "plan-changeset-sha256",
        "verify-destroy-targets",
        "verify-pr-changeset",
    }
)
_CALL_RE = re.compile(  # the wrapper, its command (a word or a variable), then a literal stack
    r"""\brun_iac_stack\.sh["']?[ \t]+["']?([\w${}-]+)["']?(?=\s|$)"""
    r"""(?:[ \t]+["']?(?:\./)?(stacks/[\w./-]+))?""",
    re.MULTILINE,
)
_EXPORT_RE = re.compile(r"\bexport[ \t]+(TF_VAR_\w+)")
_GATE = ("R-013", "V-M2-05")


def _yaml_files(wf_dir: Path) -> list[Path]:
    return sorted([*wf_dir.glob("*.yml"), *wf_dir.glob("*.yaml")]) if wf_dir.is_dir() else []


def workflow_files(root: Path) -> list[Path]:
    return _yaml_files(root / ".github" / "workflows")


def _stack_variables(root: Path, stack: str) -> tuple[dict[str, bool], list[str]]:
    """Return ({variable: required (no default)}, errors) from the stack HCL variable blocks.

    Values supplied through *.tfvars files are not modelled; CI passes everything as TF_VAR_*.
    """
    from lib.repo_reading.hcl import hcl_unquote, load_hcl_file

    out: dict[str, bool] = {}
    tfs = sorted((root / stack).glob("*.tf"))
    if not tfs:
        return out, [f"stack_missing:{stack}"]
    for tf in tfs:
        try:
            doc = load_hcl_file(tf)
        except ValueError as exc:
            return out, [f"stack_unparsable:{stack}:{exc}"]
        for block in doc.get("variable") or ():
            for name, body in block.items():
                out[str(hcl_unquote(name))] = not (isinstance(body, dict) and "default" in body)
    return out, []


def _as_dict(v: Any) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _tf_var_keys(env: Any) -> set[str]:
    return {k for k in _as_dict(env) if isinstance(k, str) and k.startswith("TF_VAR_")}


def _scan_run(run: str) -> tuple[set[str], set[str], list[str]]:
    """Return (stacks the script runs tofu on, TF_VAR names it exports, errors)."""
    lines = run.replace("\\\n", " ").splitlines()
    script = "\n".join(line for line in lines if not line.lstrip().startswith("#"))
    stacks: set[str] = set()
    errors: list[str] = []
    for cmd, stack in _CALL_RE.findall(script):
        if cmd in _NO_TF_CMDS:
            continue
        if stack:
            stacks.add(stack)
        else:
            errors.append(f"wrapper_call_without_literal_stack:{cmd}")
    return stacks, set(_EXPORT_RE.findall(script)), errors


def add_b3(g: Any, root: Path) -> None:
    """Add `B3.<workflow>/<job>/<stack>` for each step that runs the wrapper on a stack.

    A step provides the `TF_VAR_*` of its workflow, job and step `env:` and those its script
    exports.
    """
    stacks: dict[str, dict[str, bool]] = {}

    def err(msg: str) -> None:
        g.errors.append((*_GATE, f"B3:{msg}"))

    for action in sorted((root / ".github" / "actions").glob("**/action.y*ml")):
        if _WRAPPER in action.read_text(encoding="utf-8"):
            err(f"composite_action_not_modelled:{action.relative_to(root)}")
    for wf in workflow_files(root):
        try:
            doc = _as_dict(load_yaml_text(wf.read_text(encoding="utf-8")))
        except yaml.YAMLError:
            err(f"{wf.name}:yaml_error")
            continue
        is_called = "workflow_call" in _as_dict(doc.get("on", doc.get(True)))
        for job, body in _as_dict(doc.get("jobs")).items():
            body = _as_dict(body)
            # A local called workflow is bound as a file of its own; no other call is modelled.
            if "uses" in body and (is_called or local_workflow(root, body["uses"]) is None):
                err(f"reusable_workflow_job_not_modelled:{wf.name}:{job}")
            base = _tf_var_keys(doc.get("env")) | _tf_var_keys(body.get("env"))
            per_stack: dict[str, list[set[str]]] = {}
            steps = body.get("steps")
            for step in map(_as_dict, steps if isinstance(steps, list) else []):
                called, exported, errors = _scan_run(str(step.get("run") or ""))
                for e in errors:
                    err(f"{wf.name}:{job}:{e}")
                for stack in called:
                    names = base | _tf_var_keys(step.get("env")) | exported
                    per_stack.setdefault(stack, []).append(names)
            for stack, step_sets in sorted(per_stack.items()):
                if stack not in stacks:
                    stacks[stack], verrs = _stack_variables(root, stack)
                    for e in verrs:
                        err(e)
                for n, names in enumerate(step_sets):
                    b = f"B3.{wf.stem}/{job}/{stack}" + (f"#{n}" if len(step_sets) > 1 else "")
                    g.boundaries.add(b)
                    for v in sorted(names):
                        g.add("env_prod", (b, v), f"{wf.name}:{job}")
                    for name, required in sorted(stacks[stack].items()):
                        why = f"{stack}:variable.{name}"
                        if required or f"TF_VAR_{name}" in names:  # an unset default is the default
                            g.add("env_cons", (b, f"TF_VAR_{name}"), why)
                        if required:
                            g.add("env_req", (b, f"TF_VAR_{name}"), f"{why}:no default")
