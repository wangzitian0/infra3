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


def load_yaml_text(text: str) -> Any:
    """Load YAML text using CSafeLoader when available with content-keyed caching."""
    return pickle.loads(_parse_yaml_bytes(text))


def load_yaml_file(path: Path) -> Any:
    """Load YAML file using CSafeLoader when available with content-keyed caching."""
    return load_yaml_text(path.read_text(encoding="utf-8"))


def load_parts(path: Path) -> Any:
    """One YAML document: a file, or every `*.yaml` file of a directory read as one.

    A directory holds one part for each requirement, so that two changes write two files.
    Mappings merge and lists append. A key stated in two parts is an error: the later one would
    win without a trace."""
    if not path.is_dir():
        return load_yaml_file(path)
    if stray := sorted(p.name for p in path.iterdir() if not _is_part_or_note(p.name)):
        raise ValueError(f"{path.name}/ holds what nothing reads: {', '.join(stray)}")
    whole: dict[str, Any] = {}
    for part in sorted(path.glob("*.yaml")):
        _merge(whole, load_yaml_file(part), f"{path.name}/{part.name}")
    return whole


def _is_part_or_note(name: str) -> bool:
    return name.endswith(".yaml") or name == "README.md" or name.startswith(".")


def _merge(into: dict[str, Any], part: dict[str, Any], where: str) -> None:
    for key, value in part.items():
        if key not in into:
            into[key] = value
        elif isinstance(value, dict) and isinstance(into[key], dict):
            _merge(into[key], value, where)
        elif isinstance(value, list) and isinstance(into[key], list):
            into[key] = into[key] + value
        elif key != "schema_version" or into[key] != value:
            raise ValueError(f"{where}: {key} is stated in another part too")

REPO_ROOT = Path(__file__).resolve().parents[2]
FACTS_PATH = REPO_ROOT / "facts.yaml"
NAMES_PATH = REPO_ROOT / "names.json"
PRODUCTION_PATH = REPO_ROOT / "production.json"
CONFIRMED_PATH = REPO_ROOT / "formal" / "intent" / "confirmed.yaml"
MILESTONES_PATH = REPO_ROOT / "formal" / "intent" / "milestones.yaml"
MODULES_PATH = REPO_ROOT / "formal" / "pinned" / "modules.yaml"
PROPOSALS_PATH = REPO_ROOT / "formal" / "model" / "proposals.yaml"
RATCHET_PATH = REPO_ROOT / "formal" / "pinned" / "ratchet.yaml"
WAIVERS_PATH = REPO_ROOT / "formal" / "intent" / "waivers"
STORIES_PATH = REPO_ROOT / "formal" / "intent" / "stories"
LINKS_PATH = REPO_ROOT / "formal" / "model" / "links"
ASSUMPTIONS_PATH = REPO_ROOT / "formal" / "pinned" / "assumptions"
CONFIRMATIONS_PATH = REPO_ROOT / "formal" / "model" / "confirmations.yaml"
DESIGN_PATH = REPO_ROOT / "formal" / "model" / "design.yaml"
ACCEPTANCE_PATH = REPO_ROOT / "formal" / "intent" / "acceptance.yaml"
PRIORS_PATH = REPO_ROOT / "formal" / "pinned" / "priors.yaml"
LIVE_FACTS_REL = Path("formal") / "pinned" / "live_facts.json"
WIKI_DIR = REPO_ROOT / "docs" / "wiki"
WIKI_PATH = WIKI_DIR / "Requirements.md"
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
