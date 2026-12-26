"""Unlocked 4-stage formal domain model (temporary subset re-export for test_verify_ops.py)."""

from __future__ import annotations

import importlib
from typing import Any

# Kept temporarily while sibling PR #164 edits tests/test_verify_ops.py.
_EXPORTS: dict[str, tuple[str, str]] = {
    "load_laws": ("lib.engine.laws", "load_laws"),
    "load_priors": ("lib.engine.priors", "load_priors"),
    "load_ratchet": ("lib.engine.laws", "load_ratchet"),
    "validate_priors": ("lib.engine.priors", "validate_priors"),
    "verify_repo": ("lib.engine.verify", "verify_repo"),
}

__all__ = sorted(_EXPORTS)


def __getattr__(name: str) -> Any:
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    val = getattr(importlib.import_module(mod_name), attr_name)
    globals()[name] = val
    return val
