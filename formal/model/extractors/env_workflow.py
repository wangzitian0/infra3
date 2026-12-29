"""Stage 1 env-var graph, workflow side: B1 `secrets.X` references and B3 `TF_VAR_*` providers.

Workflow YAML is parsed with PyYAML. Two things in it are not YAML: GitHub expressions (so
patterns are applied to the string leaves of the parsed tree) and `run:` shell. Shell is not
parsed: a `run:` block is only searched for the stack each wrapper call names and for
`export TF_VAR_x`. `tofu` itself rejects a run that misses a required variable. Base
dependencies only (the HCL parser is imported lazily).
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from pathlib import Path
from typing import Any

import yaml

from formal.model.parsers import load_yaml_text

__all__ = [
    "UNSCOPED",
    "add_b3",
    "compute_gh_env_key_diffs",
    "extract_wf_secret_refs",
    "local_workflow",
    "workflow_files",
]

UNSCOPED = "<repo_unscoped>"
_SECRET_RE = re.compile(r"\bsecrets\.([A-Z][A-Z0-9_]*)\b")
_FALLBACK_RE = re.compile(
    r"(?i:secrets)\s*(?:\.\s*|\[\s*')([A-Za-z_]\w*)(?:'\s*\])?"
    r"(?:\s*\))*\s*\|\|\s*(?:\(\s*)*(?:'\{\}'|\"\{\}\"|''|\"\"|(?i:null)\b)"
)
# Inside `${{ }}` GitHub also accepts `secrets['x']`, any letter case and computed keys.
_EXPR_RE = re.compile(r"\$\{\{((?:'[^']*'|[^'])*?)\}\}")
_ACCESS_RE = re.compile(
    r"'[^']*'|(?<![\w.-])(?P<ctx>(?i:secrets))(?![\w-])"
    r"(?:\s*\.\s*(?P<dot>[A-Za-z_]\w*)|\s*\[\s*'(?P<key>\w+)'\s*\])?"
)
_WRAPPER = "run_iac_stack.sh"
_LOCAL_WORKFLOW_RE = re.compile(r"\./\.github/workflows/[\w.-]+\.ya?ml")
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


def local_workflow(root: Path, uses: object) -> dict[str, Any] | None:
    """The workflow that a job's `uses: ./.github/workflows/<file>` calls, else None.

    A called workflow runs on its caller's events, so what its jobs read and run counts for the
    calling job.
    """
    path = str(uses or "")
    if not _LOCAL_WORKFLOW_RE.fullmatch(path) or not (root / path).is_file():
        return None
    try:
        doc = load_yaml_text((root / path).read_text(encoding="utf-8"))
    except yaml.YAMLError:
        return None
    on = doc.get("on", doc.get(True)) if isinstance(doc, dict) else None
    return doc if isinstance(on, dict) and "workflow_call" in on else None


def _walk_strings(node: Any) -> list[str]:
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        return [s for k, v in node.items() for s in (*_walk_strings(k), *_walk_strings(v))]
    if isinstance(node, list):
        return [s for v in node for s in _walk_strings(v)]
    return []


def _secret_refs(strings: list[str]) -> tuple[set[str], bool]:
    """Return (secret names referenced, whether an expression reads one it does not name)."""
    names = {n for text in strings for n in _SECRET_RE.findall(text)}
    unbound = False
    for expr in (e for text in strings for e in _EXPR_RE.findall(text)):
        for m in _ACCESS_RE.finditer(expr):
            if m["ctx"]:
                name = m["dot"] or m["key"]
                unbound = unbound or not name
                if name:
                    names.add(name.upper())  # GitHub secret names are case-insensitive
    return names - {"GITHUB_TOKEN"}, unbound


def extract_wf_secret_refs(
    wf_dir: Path, unbound: list[str] | None = None
) -> tuple[dict[str, set[str]], list[str]]:
    """Return ({github environment: secret names its jobs reference}, `|| ''` fallbacks).

    A reference whose name is not static is reported in `unbound`.
    """
    by_env: dict[str, set[str]] = {}
    fallbacks: list[str] = []
    for wf in _yaml_files(wf_dir):
        try:
            doc = load_yaml_text(wf.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            fallbacks.append(f"{wf.name}:yaml_error")
            continue
        jobs = doc.get("jobs") if isinstance(doc, dict) else None
        if not isinstance(jobs, dict):
            fallbacks.append(f"{wf.name}:yaml_error")  # not a workflow mapping
            continue
        top_strings = _walk_strings({k: v for k, v in doc.items() if k != "jobs"})
        found = _FALLBACK_RE.findall("\n".join(top_strings))
        fallbacks.extend(f"{wf.name}:{n.upper()}" for n in found)
        top_refs, computed = _secret_refs(top_strings)
        if top_refs:
            by_env.setdefault(UNSCOPED, set()).update(top_refs)
        for jbody in jobs.values():
            if not isinstance(jbody, dict):
                fallbacks.append(f"{wf.name}:yaml_error")
                continue
            env_name = str(jbody.get("environment") or "").strip()
            strings = _walk_strings(jbody)
            found = _FALLBACK_RE.findall("\n".join(strings))
            fallbacks.extend(f"{wf.name}:{n.upper()}" for n in found)
            refs, job_computed = _secret_refs(strings)
            computed = computed or job_computed
            if refs or env_name:
                by_env.setdefault(env_name or UNSCOPED, set()).update(refs)
        if computed and unbound is not None:
            unbound.append(f"{wf.name}:unbound_secrets_reference")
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
    from formal.model.parsers import hcl_unquote, load_hcl_file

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
            continue  # reported once by the B1 pass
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
