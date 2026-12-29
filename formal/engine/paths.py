"""Locked canonical repository paths, owner handle, and basic YAML loader."""

from __future__ import annotations

from pathlib import Path
from typing import Any, TypeGuard

import yaml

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
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must parse to a YAML mapping")
    return data
