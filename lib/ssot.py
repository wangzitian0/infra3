"""Single standalone runtime accessor layer over facts.yaml (stdlib + yaml only)."""

from __future__ import annotations

import pickle
from functools import lru_cache
from pathlib import Path
from typing import Any, TypeGuard

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
FACTS_PATH = REPO_ROOT / "facts.yaml"
NAMES_PATH = REPO_ROOT / "names.json"
PRODUCTION_PATH = REPO_ROOT / "production.json"
_SAFE_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


@lru_cache(maxsize=512)
def _parse_yaml_text(text: str) -> bytes:
    """Cache PyYAML safe parse by text content so each caller gets an independent copy."""
    return pickle.dumps(yaml.load(text, Loader=_SAFE_LOADER))


def load_yaml_text(text: str) -> Any:
    """Load YAML 1.1 text from cache using CSafeLoader when available."""
    return pickle.loads(_parse_yaml_text(text))


def load_facts(path: Path = FACTS_PATH) -> dict[str, Any]:
    data = load_yaml_text(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must parse to a YAML mapping")
    return data


FOLLOW_MAIN_TIERS = frozenset({"nonprod_app", "bot_sandbox"})


def is_strict_int(val: Any) -> TypeGuard[int]:
    """Return True iff val is an int and not a bool."""
    return isinstance(val, int) and not isinstance(val, bool)


def get_internal_domain(facts: dict[str, Any]) -> str:
    """Derive internal DNS suffix strictly from facts['domain'] unless explicitly overridden."""
    explicit = facts.get("internal_domain")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    return f"in.{facts['domain']}"


def get_shared_internal_host(name: str, spec: dict[str, Any], facts: dict[str, Any]) -> str:
    """Derive shared service internal FQDN from internal_label and get_internal_domain."""
    explicit = spec.get("internal_host")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    label = spec.get("internal_label") or name
    return f"{label}.{get_internal_domain(facts)}"


def machines_by_tier(facts: dict[str, Any], tiers: str | frozenset[str] | set[str]) -> list[str]:
    target = {tiers} if isinstance(tiers, str) else set(tiers)
    return [
        name
        for name, spec in (facts.get("machines") or {}).items()
        if isinstance(spec, dict) and spec.get("tier") in target
    ]


def shared_endpoint(facts: dict[str, Any], key: str) -> tuple[str, int]:
    spec = facts["shared"][key]
    return str(spec["at"]), int(spec["port"])


def prod_s3_endpoint(facts: dict[str, Any]) -> tuple[str, int]:
    rustfs = facts["apps"]["rustfs"]
    return str(rustfs["at"]["production"]), int(rustfs.get("port", 9000))


def all_deploy_ctrl_endpoints(facts: dict[str, Any]) -> list[tuple[str, int]]:
    """Return (host, control_port) for every declared deploy_ctrl machine."""
    ctrls = sorted(machines_by_tier(facts, "deploy_ctrl"))
    if not ctrls:
        raise KeyError("facts.yaml defines no machine with tier 'deploy_ctrl'")
    return [(ctrl, int(facts["machines"][ctrl].get("control_port", 3000))) for ctrl in ctrls]
