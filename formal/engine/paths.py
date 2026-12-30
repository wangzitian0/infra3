"""Locked canonical repository paths, owner handle, and basic YAML loader."""

from __future__ import annotations

import pickle
from functools import lru_cache
from pathlib import Path
from typing import Any, TypeGuard

import yaml

_SAFE_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


@lru_cache(maxsize=256)
def _parse_yaml_bytes(text: str) -> bytes:
    """Cache safe YAML parse by text so callers receive independent copies."""
    return pickle.dumps(yaml.load(text, Loader=_SAFE_LOADER))


@lru_cache(maxsize=256)
def _read_yaml_file_bytes(resolved: str, mtime_ns: int, size: int) -> bytes:
    """Cache safe YAML parse keyed by resolved path, mtime_ns, and byte size."""
    del mtime_ns, size
    text = Path(resolved).read_text(encoding="utf-8")
    return _parse_yaml_bytes(text)


def load_yaml_text(text: str) -> Any:
    """Load YAML text using CSafeLoader when available with content-keyed caching."""
    return pickle.loads(_parse_yaml_bytes(text))


def load_yaml_file(path: Path) -> Any:
    """Load YAML file using CSafeLoader when available with stat-keyed caching."""
    st = path.stat()
    return pickle.loads(_read_yaml_file_bytes(str(path.resolve()), st.st_mtime_ns, st.st_size))

REPO_ROOT = Path(__file__).resolve().parents[2]
FACTS_PATH = REPO_ROOT / "facts.yaml"
NAMES_PATH = REPO_ROOT / "names.json"
PRODUCTION_PATH = REPO_ROOT / "production.json"
CONFIRMED_PATH = REPO_ROOT / "formal" / "intent" / "confirmed.yaml"
MILESTONES_PATH = REPO_ROOT / "formal" / "intent" / "milestones.yaml"
MODULES_PATH = REPO_ROOT / "formal" / "pinned" / "modules.yaml"
PROPOSALS_PATH = REPO_ROOT / "formal" / "model" / "proposals.yaml"
RATCHET_PATH = REPO_ROOT / "formal" / "pinned" / "ratchet.yaml"
WAIVERS_PATH = REPO_ROOT / "formal" / "intent" / "waivers.yaml"
STORIES_PATH = REPO_ROOT / "formal" / "intent" / "stories.yaml"
LINKS_PATH = REPO_ROOT / "formal" / "model" / "requirement_links.yaml"
ASSUMPTIONS_PATH = REPO_ROOT / "formal" / "pinned" / "assumptions.yaml"
CONFIRMATIONS_PATH = REPO_ROOT / "formal" / "model" / "confirmations.yaml"
DESIGN_PATH = REPO_ROOT / "formal" / "model" / "design.yaml"
ACCEPTANCE_PATH = REPO_ROOT / "formal" / "intent" / "acceptance.yaml"
PRIORS_PATH = REPO_ROOT / "formal" / "pinned" / "priors.yaml"
LIVE_FACTS_REL = Path("formal") / "pinned" / "live_facts.json"
WIKI_PATH = REPO_ROOT / "docs" / "wiki" / "Requirements.md"
CODEOWNERS_PATH = REPO_ROOT / ".github" / "CODEOWNERS"
EXPECTED_OWNER_HANDLE = "@wangzitian0"


def is_strict_int(val: Any) -> TypeGuard[int]:
    """Return True iff val is an int and not a bool."""
    return isinstance(val, int) and not isinstance(val, bool)


def load_facts(path: Path = FACTS_PATH) -> dict[str, Any]:
    data = load_yaml_file(path)
    if not isinstance(data, dict):
        raise ValueError(f"{path} must parse to a YAML mapping")
    return data
