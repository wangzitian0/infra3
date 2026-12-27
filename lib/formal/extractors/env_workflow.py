"""Stage 1 env-var graph, workflow side: B1 `secrets.X` references per GitHub environment.

Workflow YAML is parsed with PyYAML. GitHub expressions are not YAML and no Python parser for
them is a dependency of this repository, so one pattern is applied to the string leaves of the
parsed tree (never to raw file text). Base dependencies only.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

__all__ = ["UNSCOPED", "extract_wf_secret_refs", "workflow_files"]

UNSCOPED = "<repo_unscoped>"
_SECRET_RE = re.compile(r"\bsecrets\.([A-Z][A-Z0-9_]*)\b")
_FALLBACK_RE = re.compile(r"secrets\.([A-Z][A-Z0-9_]*)\s*\|\|\s*(?:'\{\}'|\"\{\}\"|''|\"\")")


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
