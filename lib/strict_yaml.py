"""YAML load that rejects duplicate and non-scalar mapping keys."""

from __future__ import annotations

import pickle
from functools import lru_cache
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.constructor import DuplicateKeyError
from ruamel.yaml.error import YAMLError


def _assert_scalar_yaml_keys(obj: Any) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, (str, int, float, bool)) and k is not None:
                raise YAMLError(f"unsupported non-scalar YAML mapping key: {k!r}")
            _assert_scalar_yaml_keys(v)
    elif isinstance(obj, list):
        for item in obj:
            _assert_scalar_yaml_keys(item)


@lru_cache(maxsize=512)
def _parse_strict_yaml(text: str) -> tuple[str | None, bytes]:
    """Cache YAML 1.2 parse by content as bytes so each caller gets an independent copy."""
    yml = YAML(typ="safe")
    yml.allow_duplicate_keys = False
    try:
        data = yml.load(text)
    except DuplicateKeyError as exc:
        return (str(exc), b"")
    _assert_scalar_yaml_keys(data)
    return (None, pickle.dumps(data))


def strict_yaml_load(text: str, rel: str, errs: list[str]) -> Any:
    """Load YAML with ruamel.yaml duplicate-key and non-scalar-key rejection."""
    dup_err, payload = _parse_strict_yaml(text)
    if dup_err is not None:
        errs.append(f"{rel}: conflicting duplicate key in YAML: {dup_err}")
        return {}
    return pickle.loads(payload)
