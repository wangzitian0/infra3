"""Stage 1 environment-variable graph: the vendored SDK contract and the B1/B3 boundaries.

Every boundary is a pair (producer set, consumer set) of variable names. This module only extracts
facts; the policy (which pairs must hold) lives in Z3 spec clauses. Top-level imports are base
dependencies only, so scripts that run without the [formal] extras can import it.

B1 `B1.<github env>`: names configured as GitHub Environment secrets (laws/live_env_keys.json)
   against the `secrets.X` references of the jobs that run in that environment.
B3 `B3.<workflow>/<job>/<stack>`: `TF_VAR_*` a job provides against the stack `variable` blocks.
The consumer truth of the To Do app is the vendored SDK manifest (`SDK_DIR`).
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "EnvGraph",
    "SdkContract",
    "build_env_graph",
    "env_universe",
    "extract_env_graph",
    "extract_wf_secret_refs",
    "load_live_env_keys",
    "load_sdk_contract",
]

SDK_DIR = "services/canary"
UNSCOPED = "<repo_unscoped>"
_SDK_FILES = ("env.manifest.json", "sdk_shared_env.yaml")
# GitHub expressions have no Python parser dependency in this repository, so this single pattern
# is applied to the string leaves of the parsed workflow YAML (never to raw file text).
_SECRET_RE = re.compile(r"\bsecrets\.([A-Z][A-Z0-9_]*)\b")
_FALLBACK_RE = re.compile(r"secrets\.([A-Z][A-Z0-9_]*)\s*\|\|\s*(?:'\{\}'|\"\{\}\"|''|\"\")")
_WRAPPER = "run_iac_stack.sh"
_TF_CMDS = frozenset({"plan", "apply", "pr-plan"})
_Edges = dict[str, dict[tuple[str, ...], str]]
_KINDS = ("env_prod", "env_cons", "env_req", "env_sens", "env_plain")


@dataclass(frozen=True)
class SdkContract:
    """Consumer truth of the To Do app, read from the vendored infra2-sdk files."""

    tag: str
    fields: dict[str, dict[str, Any]]
    shared_sensitive: dict[str, bool]


@dataclass
class EnvGraph:
    boundaries: set[str] = field(default_factory=set)
    edges: _Edges = field(default_factory=lambda: {k: {} for k in _KINDS})
    errors: list[tuple[str, str, str]] = field(default_factory=list)  # (law, gate, message)
    stale: bool = False  # the GitHub Environment secret reading is older than MAX_VALID_DAYS

    def add(self, kind: str, key: tuple[str, ...], reason: str) -> None:
        self.edges[kind].setdefault(key, reason)

    def variables(self) -> tuple[str, ...]:
        return tuple(sorted({k[-1] for edges in self.edges.values() for k in edges}))


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def load_sdk_contract(root: Path) -> tuple[SdkContract | None, list[str]]:
    """Load the vendored SDK contract; fail closed on a lock, hash, or pin mismatch."""
    d = root / SDK_DIR
    if not d.is_dir():
        pinned = _read_json(root / "production.json")
        has_app = isinstance(pinned, dict) and "canary" in (pinned.get("apps") or {})
        return None, (["vendored SDK contract directory is missing"] if has_app else [])
    errs: list[str] = []
    try:
        lock = json.loads((d / "sdk.lock").read_text(encoding="utf-8"))
        tag, sums = str(lock["tag"]), dict(lock["sha256"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return None, [f"sdk.lock unreadable: {exc}"]
    if set(sums) != set(_SDK_FILES):
        errs.append(f"sdk.lock must pin exactly {sorted(_SDK_FILES)}")
    for name in sorted(set(sums) & set(_SDK_FILES)):
        p = d / name
        if not p.is_file() or _sha256(p) != sums[name]:
            errs.append(f"{name} does not match its sdk.lock sha256")
    try:
        pinned = json.loads((root / "production.json").read_text(encoding="utf-8"))
        want = pinned["apps"]["canary"]["version"]
    except (OSError, ValueError, KeyError, TypeError):
        want = None
    if want != tag:
        errs.append(f"sdk.lock tag {tag!r} != production.json apps.canary.version {want!r}")
    if errs:
        return None, errs
    try:
        manifest = json.loads((d / "env.manifest.json").read_text(encoding="utf-8"))
        fields = {str(f["env"]): dict(f) for f in manifest["fields"]}
        shared = yaml.safe_load((d / "sdk_shared_env.yaml").read_text(encoding="utf-8"))
        if shared["schema_version"] != 3 or manifest["contract_version"] != 3:
            return None, ["SDK contract schema is not v3"]
        sens = {
            str(e["name"]): bool(e["sensitive"])
            for grp in shared["groups"].values()
            for e in grp
        }
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return None, [f"vendored SDK files malformed: {exc}"]
    clash = sorted(n for n, f in fields.items() if n in sens and sens[n] != bool(f["sensitive"]))
    if clash:
        return None, [f"manifest and shared_env disagree on sensitivity of {clash}"]
    return SdkContract(tag, fields, sens), []


def _walk_strings(node: Any) -> list[str]:
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        return [s for k, v in node.items() for s in (*_walk_strings(k), *_walk_strings(v))]
    if isinstance(node, list):
        return [s for v in node for s in _walk_strings(v)]
    return []


def extract_wf_secret_refs(wf_dir: Path) -> tuple[dict[str, set[str]], list[str]]:
    """Return ({github environment: secret names referenced by its jobs}, `|| ''` fallbacks)."""
    by_env: dict[str, set[str]] = {}
    fallbacks: list[str] = []
    if not wf_dir.is_dir():
        return by_env, fallbacks
    for wf in sorted(wf_dir.glob("*.yml")):
        try:
            doc = yaml.safe_load(wf.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            fallbacks.append(f"{wf.name}:yaml_error")
            continue
        jobs = doc.get("jobs") if isinstance(doc, dict) else None
        if not isinstance(jobs, dict):
            fallbacks.append(f"{wf.name}:yaml_error")  # not a workflow mapping
            continue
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


def load_live_env_keys(root: Path, ref_day: date) -> tuple[dict[str, list[str]], bool, list[str]]:
    """Return (GitHub Environment secret names, reading still fresh, errors)."""
    ek_path = root / "laws" / "live_env_keys.json"
    if not ek_path.is_file():
        if (root / "laws").is_dir() and (root / ".github" / "workflows").is_dir():
            return {}, False, ["live_env_keys:missing_file"]
        return {}, True, []
    try:
        doc = json.loads(ek_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {}, False, [f"live_env_keys:invalid_json:{exc}"]
    if not isinstance(doc, dict):
        return {}, False, ["live_env_keys:not_object"]
    if type(doc.get("schema_version")) is not int or doc["schema_version"] != 1:
        return {}, False, ["live_env_keys:bad_schema_version"]
    src = doc.get("source")
    if not isinstance(src, str) or not src.strip():
        return {}, False, ["live_env_keys:missing_source"]
    obs_raw = doc.get("observed_on")
    try:
        obs_date = date.fromisoformat(obs_raw) if isinstance(obs_raw, str) else None
    except ValueError:
        obs_date = None
    if obs_date is None:
        return {}, False, ["live_env_keys:bad_observed_on"]
    if obs_date > ref_day:
        return {}, False, [f"live_env_keys:observed_on_future:{obs_raw}"]
    gh_raw = doc.get("github_environment_secrets")
    if not isinstance(gh_raw, dict) or not all(
        isinstance(k, str) and isinstance(v, list) and all(isinstance(x, str) for x in v)
        for k, v in gh_raw.items()
    ):
        return {}, False, ["live_env_keys:bad_github_environment_secrets"]
    from lib.engine.live import MAX_VALID_DAYS

    fresh = ref_day <= obs_date + timedelta(days=MAX_VALID_DAYS)
    return {k: sorted(set(v)) for k, v in sorted(gh_raw.items())}, fresh, []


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


def _lex_run(script: str) -> tuple[list[tuple[str, str, frozenset[str]]], list[str]]:
    """Token-level scan of a workflow `run:` block, in order.

    Returns ([(command, stack, TF_VAR names exported before the call)], errors). Imperative shell
    is not modelled: any line that mentions the wrapper but cannot be parsed into a literal
    stack call is an error, so a missed invocation can never silently drop its obligations.
    """
    provided: set[str] = set()
    calls: list[tuple[str, str, frozenset[str]]] = []
    errors: list[str] = []
    for line in script.replace("\\\n", " ").splitlines():
        try:
            toks = shlex.split(line, comments=True)
        except ValueError:  # a quote spans lines
            if _WRAPPER in line:
                errors.append(f"unparsable_wrapper_line:{line.strip()[:60]}")
            continue
        head, rest = toks[:1], toks[1:]
        if head == ["export"]:
            provided.update(t.split("=", 1)[0] for t in rest if t.startswith("TF_VAR_"))
        elif head == ["unset"]:
            provided.difference_update(rest)
        elif head and head[0].startswith("TF_VAR_"):
            provided.add(head[0].split("=", 1)[0])
        for i, tok in enumerate(toks):
            if not tok.endswith(_WRAPPER) or (i and toks[i - 1] not in ("bash", "sh")):
                continue  # only an invocation, not `cp`/`chmod`/`echo` of the script path
            args = toks[i + 1 :]
            cmd = args[0] if args else ""
            if cmd not in _TF_CMDS and not cmd.startswith("$"):
                continue
            paths = (a.removeprefix("./") for a in args[1:])
            stack = next((a for a in paths if a.startswith("stacks/")), "")
            if stack:
                calls.append((cmd, stack, frozenset(provided)))
            else:
                errors.append(f"wrapper_call_without_literal_stack:{cmd}")
    return calls, errors


def _tf_var_keys(env: Any) -> set[str]:
    return {k for k in (env or {}) if isinstance(k, str) and k.startswith("TF_VAR_")}


def _add_b3(g: EnvGraph, root: Path, wf_dir: Path) -> None:
    stacks: dict[str, dict[str, bool]] = {}
    for wf in sorted(wf_dir.glob("*.yml")):
        try:
            doc = yaml.safe_load(wf.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            continue  # reported once by the B1 pass
        jobs = doc.get("jobs") if isinstance(doc, dict) else None
        for job, body in (jobs.items() if isinstance(jobs, dict) else ()):
            if not isinstance(body, dict):
                continue
            provided: dict[str, set[str]] = {}
            base = _tf_var_keys(doc.get("env")) | _tf_var_keys(body.get("env"))
            for step in body.get("steps") or ():
                if not isinstance(step, dict):
                    continue
                calls, errs = _lex_run(str(step.get("run") or ""))
                g.errors.extend(("R-013", "V-M2-05", f"B3:{wf.name}:{job}:{e}") for e in errs)
                for _cmd, stack, exported in calls:
                    provided.setdefault(stack, set()).update(
                        base | _tf_var_keys(step.get("env")) | exported
                    )
            for stack, names in sorted(provided.items()):
                b = f"B3.{wf.stem}/{job}/{stack}"
                g.boundaries.add(b)
                if stack not in stacks:
                    stacks[stack], errs = _stack_variables(root, stack)
                    g.errors.extend(("R-013", "V-M2-05", f"B3:{e}") for e in errs)
                for n in sorted(names):
                    g.add("env_prod", (b, n), f"{wf.name}:{job}")
                for name, required in sorted(stacks[stack].items()):
                    why = f"{stack}:variable.{name}"
                    g.add("env_cons", (b, f"TF_VAR_{name}"), why)
                    if required:
                        g.add("env_req", (b, f"TF_VAR_{name}"), f"{why}:no default")


def build_env_graph(root: Path, *, as_of: date | None = None) -> EnvGraph:
    """Extract the SDK consumer facts and the B1 and B3 boundaries from `root`."""
    g = EnvGraph()
    sdk, sdk_errs = load_sdk_contract(root)
    g.errors.extend(("R-015", "V-M2-01", f"sdk_contract:{e}") for e in sdk_errs)
    if sdk is not None:
        for name, f in sdk.fields.items():
            if f.get("sensitive"):
                g.add("env_sens", (name,), f"manifest:{sdk.tag}")
        for name, sensitive in sdk.shared_sensitive.items():
            if sensitive:
                g.add("env_sens", (name,), f"shared_env:{sdk.tag}")
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return g
    by_env, fallbacks = extract_wf_secret_refs(wf_dir)
    live, fresh, errs = load_live_env_keys(root, as_of or datetime.now(UTC).date())
    g.errors.extend(("R-013", "V-M2-05", e) for e in errs)
    g.errors.extend(("R-013", "V-M2-05", f"workflow:{f}") for f in fallbacks if "yaml_error" in f)
    g.stale = bool(live) and not fresh
    for env in sorted(set(by_env) | set(live)):
        b = f"B1.{env}"
        g.boundaries.add(b)
        if env not in live and env != UNSCOPED and not errs:
            g.errors.append(("R-013", "V-M2-05", f"live_env_keys:no_reading:{env}"))
        for name in live.get(env, ()):
            g.add("env_prod", (b, name), "live_env_keys")
        for name in sorted(by_env.get(env, ())):
            g.add("env_cons", (b, name), "workflow:secrets")
            g.add("env_req", (b, name), "workflow:secrets (GitHub resolves a missing one to '')")
    _add_b3(g, root, wf_dir)
    return g


@lru_cache(maxsize=4)
def _cached_universe(root: Path) -> tuple[tuple[str, ...], tuple[str, ...]]:
    g = build_env_graph(root)
    return tuple(sorted(g.boundaries)), g.variables()


def env_universe(root: Path) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return the sorted (boundaries, variables) that size the Z3 EnumSorts of `root`."""
    return _cached_universe(root)


def extract_env_graph(ir: Any, root: Path) -> None:
    """Populate `ir` (a RepoIR) with the env graph; extraction errors fail their gates closed."""
    g = build_env_graph(root)
    for law, gate, msg in g.errors:
        ir.extraction_errors.setdefault((law, gate), []).append(msg)
    if g.stale:
        ir.pass_summaries[("R-013", "V-M2-05")] = (
            "proved from a stale laws/live_env_keys.json reading; refresh it with "
            "scripts/probe_live_facts.py"
        )
    ir.env_boundaries = tuple(sorted(g.boundaries))
    ir.env_vars = g.variables()
    ir.env_edges_by_kind = g.edges
