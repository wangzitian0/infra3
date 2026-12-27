"""Stage 1 env-var graph, workflow side: B1 `secrets.X` references and B3 `TF_VAR_*` providers.

Workflow YAML is parsed with PyYAML. Two things in it are not YAML: GitHub expressions (so one
pattern is applied to the string leaves of the parsed tree) and `run:` shell. The shell of the
two wrapper scripts is never read. A workflow `run:` block is only scanned for the wrapper
invocation and for `TF_VAR_*` exports, with a crude word split; every line that mentions the
wrapper but is not recognised as one literal stack call is an extraction error, so a call can
never be dropped silently. Base dependencies only (the HCL parser is imported lazily).
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping, Sequence
from collections.abc import Set as AbstractSet
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "UNSCOPED",
    "add_b3",
    "compute_gh_env_key_diffs",
    "extract_wf_secret_refs",
    "lex_run",
    "workflow_files",
]

UNSCOPED = "<repo_unscoped>"
_SECRET_RE = re.compile(r"\bsecrets\.([A-Z][A-Z0-9_]*)\b")
_FALLBACK_RE = re.compile(r"secrets\.([A-Z][A-Z0-9_]*)\s*\|\|\s*(?:'\{\}'|\"\{\}\"|''|\"\")")
_WRAPPER = "run_iac_stack.sh"
_TF_CMDS = frozenset({"plan", "plan-summary", "apply", "pr-plan"})  # run tofu: need TF_VAR_*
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
        "verify-formal-plan",
    }
)
_BENIGN_HEADS = frozenset({"cp", "chmod", "echo", "printf"})
_SPLIT = str.maketrans({c: " " for c in "\"'()`{}<>"})
_GATE = ("R-013", "V-M2-05")


def _yaml_files(wf_dir: Path) -> list[Path]:
    return sorted([*wf_dir.glob("*.yml"), *wf_dir.glob("*.yaml")]) if wf_dir.is_dir() else []


def workflow_files(root: Path) -> list[Path]:
    return _yaml_files(root / ".github" / "workflows")


def _walk_strings(node: Any) -> list[str]:
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        return [s for k, v in node.items() for s in (*_walk_strings(k), *_walk_strings(v))]
    if isinstance(node, list):
        return [s for v in node for s in _walk_strings(v)]
    return []


def extract_wf_secret_refs(wf_dir: Path) -> tuple[dict[str, set[str]], list[str]]:
    """Return ({github environment: secret names its jobs reference}, `|| ''` fallbacks)."""
    by_env: dict[str, set[str]] = {}
    fallbacks: list[str] = []
    for wf in _yaml_files(wf_dir):
        try:
            doc = yaml.safe_load(wf.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            fallbacks.append(f"{wf.name}:yaml_error")
            continue
        jobs = doc.get("jobs") if isinstance(doc, dict) else None
        if not isinstance(jobs, dict):
            fallbacks.append(f"{wf.name}:yaml_error")  # not a workflow mapping
            continue
        top = {k: v for k, v in doc.items() if k != "jobs"}
        top_text = "\n".join(_walk_strings(top))
        fallbacks.extend(f"{wf.name}:{n}" for n in _FALLBACK_RE.findall(top_text))
        if top_refs := set(_SECRET_RE.findall(top_text)) - {"GITHUB_TOKEN"}:
            by_env.setdefault(UNSCOPED, set()).update(top_refs)
        for jbody in jobs.values():
            if not isinstance(jbody, dict):
                fallbacks.append(f"{wf.name}:yaml_error")
                continue
            env_name = str(jbody.get("environment") or "").strip()
            text = "\n".join(_walk_strings(jbody))
            fallbacks.extend(f"{wf.name}:{n}" for n in _FALLBACK_RE.findall(text))
            refs = set(_SECRET_RE.findall(text)) - {"GITHUB_TOKEN"}
            if refs or env_name:
                by_env.setdefault(env_name or UNSCOPED, set()).update(refs)
    return by_env, sorted(set(fallbacks))


def compute_gh_env_key_diffs(
    env_key_names: Mapping[str, Sequence[str]],
    wf_ref_names: Mapping[str, AbstractSet[str]],
) -> tuple[list[str], list[str]]:
    """Return sorted (gh_env_orphans, wf_unpopulated_secrets) across GitHub environments."""
    orphans = sorted(
        f"{env}:{name}"
        for env, names in env_key_names.items()
        for name in set(names) - set(wf_ref_names.get(env, ()))
    )
    unpopulated = sorted(
        f"{env}:{name}"
        for env, rnames in wf_ref_names.items()
        if env in env_key_names or env == "<repo_unscoped>"
        for name in set(rnames) - set(env_key_names.get(env, ()))
    )
    return orphans, unpopulated


def _stack_variables(root: Path, stack: str) -> tuple[dict[str, bool], list[str]]:
    """Return ({variable: required (no default)}, errors) from the stack HCL variable blocks.

    Values supplied through *.tfvars files are not modelled; CI passes everything as TF_VAR_*.
    """
    from lib.formal.parsers import hcl_unquote, load_hcl_file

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


def lex_run(script: str) -> tuple[list[tuple[str, str, frozenset[str]]], list[str]]:
    """Scan a `run:` block in order: ([(command, stack, TF_VAR names exported so far)], errors)."""
    provided: set[str] = set()
    calls: list[tuple[str, str, frozenset[str]]] = []
    errors: list[str] = []
    text = script.replace("\\\n", " ")
    for raw in text.splitlines():
        if raw.lstrip().startswith("#"):
            continue
        for stmt in raw.replace("&&", ";").replace("||", ";").replace("|", ";").split(";"):
            words = stmt.translate(_SPLIT).split()
            lead = 0
            while lead < len(words) and "=" in words[lead] and words[lead][0].isalpha():
                lead += 1
            cmd_words = words[lead:]
            assigns = {w.split("=", 1)[0] for w in words[:lead] if w.startswith("TF_VAR_")}
            if not cmd_words:
                provided |= assigns
            elif cmd_words[0] == "export":
                provided |= {w.split("=", 1)[0] for w in cmd_words[1:] if w.startswith("TF_VAR_")}
            elif cmd_words[0] == "unset":
                provided -= set(cmd_words[1:])
            hits = [i for i, w in enumerate(words) if w.rsplit("/", 1)[-1] == _WRAPPER]
            ok = 0
            for i in hits:
                if (i == lead or words[i - 1] in ("bash", "sh")) and i + 1 < len(words):
                    ok += 1
                    cmd = words[i + 1]
                    paths = (w.removeprefix("./") for w in words[i + 2 :])
                    stack = next((w for w in paths if w.startswith("stacks/")), "")
                    if cmd in _NO_TF_CMDS:
                        continue
                    if cmd in _TF_CMDS or cmd.startswith("$"):
                        if stack.startswith("stacks/"):
                            calls.append((cmd, stack, frozenset(provided | assigns)))
                        else:
                            errors.append(f"wrapper_call_without_literal_stack:{cmd}")
                    else:
                        errors.append(f"unknown_wrapper_command:{cmd}")
            if _WRAPPER in stmt and ok != stmt.count(_WRAPPER):
                nested = "$(" in stmt or "`" in stmt  # a call can hide inside echo "$(...)"
                if nested or not (cmd_words and cmd_words[0] in _BENIGN_HEADS):
                    errors.append(f"unrecognised_wrapper_mention:{stmt.strip()[:60]}")
    return calls, errors


def _as_dict(v: Any) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _tf_var_keys(env: Any) -> set[str]:
    return {k for k in _as_dict(env) if isinstance(k, str) and k.startswith("TF_VAR_")}


def _steps(wf: Path, job: str, body: dict[str, Any], errs: list[str]) -> Iterator[dict[str, Any]]:
    steps = body.get("steps") or []
    if not isinstance(steps, list):
        errs.append(f"malformed_steps:{wf.name}:{job}")
        return
    for step in steps:
        if isinstance(step, dict):
            yield step
        else:
            errs.append(f"malformed_step:{wf.name}:{job}")


def add_b3(g: Any, root: Path) -> None:
    """Add `B3.<workflow>/<job>/<stack>` per wrapper call, plus the not-modelled-form errors."""
    stacks: dict[str, dict[str, bool]] = {}

    def err(msg: str) -> None:
        g.errors.append((*_GATE, f"B3:{msg}"))

    for action in sorted((root / ".github" / "actions").glob("**/action.y*ml")):
        if _WRAPPER in action.read_text(encoding="utf-8"):
            err(f"composite_action_not_modelled:{action.relative_to(root)}")
    for wf in workflow_files(root):
        try:
            doc = yaml.safe_load(wf.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            continue  # reported once by the B1 pass
        jobs = _as_dict(_as_dict(doc).get("jobs"))
        for job, body in jobs.items():
            if not isinstance(body, dict):
                continue
            if "uses" in body:
                err(f"reusable_workflow_job_not_modelled:{wf.name}:{job}")
            base = _tf_var_keys(_as_dict(doc).get("env")) | _tf_var_keys(body.get("env"))
            per_stack: dict[str, list[set[str]]] = {}
            errs: list[str] = []
            for step in _steps(wf, job, body, errs):
                calls, lex_errs = lex_run(str(step.get("run") or ""))
                errs.extend(f"{wf.name}:{job}:{e}" for e in lex_errs)
                if calls and "working-directory" in step:
                    errs.append(f"working_directory_not_modelled:{wf.name}:{job}")
                by_stack: dict[str, set[str]] = {}
                for _cmd, stack, exported in calls:  # every call of the step must be covered
                    names = base | _tf_var_keys(step.get("env")) | set(exported)
                    by_stack[stack] = by_stack[stack] & names if stack in by_stack else names
                for stack, names in by_stack.items():
                    per_stack.setdefault(stack, []).append(names)
            for e in errs:
                err(e)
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
