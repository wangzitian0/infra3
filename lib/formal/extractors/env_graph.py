"""Stage 1 environment-variable graph: the vendored SDK contract and the B1/B3 boundaries.

Every boundary is a pair (producer set, consumer set) of variable names. This module only extracts
facts; the policy (which pairs must hold) lives in Z3 spec clauses. Top-level imports are base
dependencies only, so scripts that run without the [formal] extras can import it.

B1 `B1.<github env>`: names configured as GitHub Environment secrets (laws/live_env_keys.json)
   against the `secrets.X` references of the jobs that run in that environment.
B3 `B3.<workflow>/<job>/<stack>`: `TF_VAR_*` a job provides against the stack `variable` blocks
   (env_workflow.py). B4, B5 and B7 are in env_deploy.py.
The consumer truth of the To Do app is the vendored SDK manifest (env_sdk.py).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import yaml

from lib.formal.extractors.env_sdk import load_sdk_contract
from lib.formal.extractors.env_workflow import UNSCOPED, add_b3, extract_wf_secret_refs

__all__ = [
    "ENV_EDGE_KINDS",
    "ENV_VAR_KINDS",
    "EnvGraph",
    "build_env_graph",
    "env_universe",
    "extract_env_graph",
    "extract_wf_secret_refs",
    "load_live_env_keys",
]

_Edges = dict[str, dict[tuple[str, ...], str]]
ENV_EDGE_KINDS = ("env_prod", "env_cons", "env_req", "env_allow")  # keyed (boundary, variable)
ENV_VAR_KINDS = ("env_sens", "env_plain", "env_alias", "env_fallback")  # keyed (variable,)
_KINDS = (*ENV_EDGE_KINDS, *ENV_VAR_KINDS)
# Gates whose verdict rests on laws/live_env_keys.json: R-013 through the B1 edges, R-015 through
# the producer/consumer clauses over those edges, R-016 through the set differences of env_ir.py
# that feed `module_encapsulation_clean`.
_LIVE_KEY_GATES = (("R-013", "V-M2-05"), ("R-015", "V-M2-01"), ("R-016", "V-M2-07"))


@dataclass
class EnvGraph:
    boundaries: set[str] = field(default_factory=set)
    edges: _Edges = field(default_factory=lambda: {k: {} for k in _KINDS})
    errors: list[tuple[str, str, str]] = field(default_factory=list)  # (law, gate, message)
    stale: bool = False  # the GitHub Environment secret reading is older than MAX_VALID_DAYS
    # (name, boundary) -> compose file: every name a deployed compose file spells, so a banned
    # alias is seen even where the name is defaulted or is only a key inside the container.
    mentions: dict[tuple[str, str], str] = field(default_factory=dict)

    def add(self, kind: str, key: tuple[str, ...], reason: str) -> None:
        self.edges[kind].setdefault(key, reason)

    def variables(self) -> tuple[str, ...]:
        return tuple(sorted({k[-1] for edges in self.edges.values() for k in edges}))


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


def load_env_contract(root: Path) -> tuple[dict[str, list[dict[str, str]]], list[str]]:
    """Load laws/env_contract.yaml (owner-locked allow-list and banned alias names)."""
    path = root / "laws" / "env_contract.yaml"
    if not path.is_file():
        return {"allow": [], "aliases": []}, ([] if not (root / "laws").is_dir() else ["missing"])
    from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

    class _Entry(BaseModel):
        model_config = ConfigDict(extra="forbid")
        boundary: str = ""
        var: str = ""
        canonical: str = ""
        alias: str = ""
        side: Literal["", "unsupplied", "unread"] = ""
        reason: str

        @field_validator("reason")
        @classmethod
        def _why(cls, v: str) -> str:
            if len(v.strip()) < 10:
                raise ValueError("a reason must be a real sentence")
            return v

    class _Doc(BaseModel):
        model_config = ConfigDict(extra="forbid")
        schema_version: int
        allow: list[_Entry]
        aliases: list[_Entry]

    try:
        doc = _Doc.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except (OSError, yaml.YAMLError, ValidationError) as exc:
        return {"allow": [], "aliases": []}, [f"invalid:{str(exc)[:200]}"]
    keys = [(e.boundary, e.var) for e in doc.allow]
    sided = all(e.side for e in doc.allow)
    if len(set(keys)) != len(keys) or not sided or not all(b and v for b, v in keys):
        msg = "allow entries need a unique boundary and var, and a side: unsupplied or unread"
        return {"allow": [], "aliases": []}, [msg]
    if not all(e.alias and e.canonical and e.alias != e.canonical for e in doc.aliases):
        msg = "alias entries need a canonical name and a different alias"
        return {"allow": [], "aliases": []}, [msg]
    return {
        "allow": [e.model_dump() for e in doc.allow],
        "aliases": [e.model_dump() for e in doc.aliases],
    }, []


def _add_contract(g: EnvGraph, root: Path) -> None:
    """Bind aliases and allow entries; an entry excuses only the direction it declares."""
    contract, errs = load_env_contract(root)
    g.errors.extend(("R-015", "V-M2-01", f"env_contract:{e}") for e in errs)
    for e in contract["aliases"]:
        g.add("env_alias", (e["alias"],), f"banned alias of {e['canonical']}: {e['reason']}")
        for (name, boundary), rel in sorted(g.mentions.items()):
            if name == e["alias"]:
                g.add("env_cons", (boundary, name), f"{rel}: spells the banned alias")
    for e in contract["allow"]:
        key = (e["boundary"], e["var"])
        produced, consumed = key in g.edges["env_prod"], key in g.edges["env_cons"]
        # `unsupplied`: read but never produced. `unread`: produced but never read.
        want = (False, True) if e["side"] == "unsupplied" else (True, False)
        if e["boundary"] not in g.boundaries:
            g.errors.append(("R-015", "V-M2-01", f"env_contract:unknown_boundary:{key}"))
        elif (produced, consumed) != want:
            msg = f"env_contract:unused_allow:{key}:{e['side']}"
            g.errors.append(("R-015", "V-M2-01", msg))
        else:
            g.add("env_allow", key, e["reason"])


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
        if (root / "stacks").is_dir():  # nothing below is extracted: that must not pass
            g.errors.append(("R-013", "V-M2-05", "workflow:missing_workflows_directory"))
        return g
    unbound: list[str] = []
    by_env, fallbacks = extract_wf_secret_refs(wf_dir, unbound)
    g.errors.extend(("R-013", "V-M2-05", f"workflow:{u}") for u in unbound)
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
    add_b3(g, root)
    from lib.formal.extractors.env_deploy import add_b4_b5, add_b7
    from lib.formal.extractors.env_fallback import add_named_fallbacks

    add_b4_b5(g, root)
    add_b7(g, root)
    for f in fallbacks:
        if "yaml_error" not in f:
            g.add("env_fallback", (f.split(":", 1)[1],), f"{f.split(':', 1)[0]}: secrets.X || ''")
    add_named_fallbacks(g, root)
    _add_contract(g, root)
    return g


@lru_cache(maxsize=4)
def _cached_universe(root: Path) -> tuple[tuple[str, ...], tuple[str, ...]]:
    g = build_env_graph(root)
    return tuple(sorted(g.boundaries)), g.variables()


def env_universe(root: Path) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return the sorted (boundaries, variables) that size the Z3 EnumSorts of `root`."""
    return _cached_universe(root)


def extract_env_graph(ir: Any, root: Path, *, as_of: date | None = None) -> None:
    """Populate `ir` (a RepoIR) with the env graph; extraction errors fail their gates closed.

    A stale reading keeps its edges, so a violation still fails, but no gate that rests on it is
    proved: PENDING, because only the locked engine can report ASSUMED.
    """
    g = build_env_graph(root, as_of=as_of)
    ir.env_extracted = True
    for law, gate, msg in g.errors:
        ir.extraction_errors.setdefault((law, gate), []).append(msg)
    if g.stale:
        for key in _LIVE_KEY_GATES:
            ir.pending_gates[key] = (
                "laws/live_env_keys.json is older than 30 days; refresh it with "
                "scripts/probe_live_facts.py"
            )
    ir.env_boundaries = tuple(sorted(g.boundaries))
    ir.env_vars = g.variables()
    ir.env_edges_by_kind = g.edges
