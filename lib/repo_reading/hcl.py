"""OpenTofu files as python-hcl2 reads them."""

from __future__ import annotations

import pickle
from functools import lru_cache
from pathlib import Path
from typing import Any

import hcl2

_META_KEYS = frozenset({"__comments__", "__is_block__"})


def hcl_unquote(val: Any) -> Any:
    """Strip one pair of surrounding quotes produced by python-hcl2 v8 strings/labels."""
    if isinstance(val, str) and len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        return val[1:-1]
    return val


@lru_cache(maxsize=256)
def _parse_hcl(text: str) -> bytes:
    """Cache by content, as bytes, so that each caller gets its own copy."""
    return pickle.dumps(hcl2.loads(text))


def load_hcl_file(path: Path) -> dict[str, Any]:
    """Parse an HCL/OpenTofu file via python-hcl2 into a Python AST dict."""
    try:
        data = pickle.loads(_parse_hcl(path.read_text(encoding="utf-8")))
    except Exception as exc:
        raise ValueError(f"{path.name}: HCL parse error: {exc}") from exc
    return data if isinstance(data, dict) else {}


def extract_hcl_resources(
    path: Path,
    resource_types: frozenset[str] | set[str],
) -> tuple[list[tuple[str, str, dict[str, Any]]], list[str], str | None]:
    """Return ((rtype, label, body_dict) list, duplicate labels, parse_error) from HCL2 AST."""
    try:
        data = load_hcl_file(path)
    except ValueError as exc:
        return [], [], str(exc)
    out: list[tuple[str, str, dict[str, Any]]] = []
    seen: set[tuple[str, str]] = set()
    dups: list[str] = []
    for block in data.get("resource") or ():
        if not isinstance(block, dict):
            continue
        for raw_rtype, labels in block.items():
            rtype = str(hcl_unquote(raw_rtype))
            if rtype not in resource_types or not isinstance(labels, dict):
                continue
            for raw_lbl, body in labels.items():
                lbl = str(hcl_unquote(raw_lbl))
                key = (rtype, lbl)
                if key in seen:
                    dups.append(f"{rtype}.{lbl}")
                seen.add(key)
                if isinstance(body, dict):
                    out.append((rtype, lbl, body))
    return out, dups, None


def extract_hcl_providers(path: Path) -> tuple[list[str], list[str], str | None]:
    """Return (provider_block_names, terraform.required_providers_keys, parse_error)."""
    try:
        data = load_hcl_file(path)
    except ValueError as exc:
        return [], [], str(exc)
    providers = [
        str(hcl_unquote(key))
        for pblock in data.get("provider") or ()
        if isinstance(pblock, dict)
        for key in pblock
        if key not in _META_KEYS
    ]
    req_keys = [
        str(hcl_unquote(key))
        for tf_block in data.get("terraform") or ()
        if isinstance(tf_block, dict)
        for rp in tf_block.get("required_providers") or ()
        if isinstance(rp, dict)
        for key in rp
        if key not in _META_KEYS
    ]
    return providers, req_keys, None


def walk_hcl_tokens(obj: Any) -> list[str]:
    """Walk all non-comment string keys and scalar values in a parsed HCL2 AST."""
    out: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in _META_KEYS:
                continue
            out.append(str(hcl_unquote(k)))
            out.extend(walk_hcl_tokens(v))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(walk_hcl_tokens(item))
    elif isinstance(obj, str):
        out.append(str(hcl_unquote(obj)))
    return out
