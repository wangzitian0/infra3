"""Stage 1 L2/L3 declarative config extractor (ruamel.yaml/JSON/TOML/dotenv) + policy probes."""

from __future__ import annotations

import io
import json
import tomllib
from pathlib import Path
from typing import Any

from dotenv.parser import parse_stream
from ruamel.yaml.error import YAMLError

from formal.engine.derivation import L2_CODE_KEYS, L3_ALERT_KEYS
from formal.model.parsers import strict_yaml_load
from formal.model.probes.runtime_probes import probe_runtime_policy_facts

_ALERT_NAME_TOKENS = ("alert", "watchdog", "monitor")


def _strip_unquoted_comment(line: str) -> str:
    in_quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote != "'":
            escaped = True
            continue
        if in_quote:
            if ch == in_quote:
                in_quote = None
        elif ch in {"'", '"'}:
            in_quote = ch
        elif ch == "#":
            return line[:idx]
    return line


def _is_alert_path(rel_posix: str) -> bool:
    low = rel_posix.lower()
    return low.startswith(("services/homer/", "services/signoz/")) or any(
        tok in Path(low).name for tok in _ALERT_NAME_TOKENS
    )


def _walk_nested_kv(obj: Any, out: list[tuple[str, Any]]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            ku = str(k).upper()
            if ku in (*L2_CODE_KEYS, *L3_ALERT_KEYS):
                out.append((ku, v))
            elif isinstance(v, (dict, list)):
                _walk_nested_kv(v, out)
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, str) and "=" in item:
                k, v = item.split("=", 1)
                ku = k.strip().upper()
                if ku in (*L2_CODE_KEYS, *L3_ALERT_KEYS):
                    out.append((ku, v.strip().strip("\"'")))
            else:
                _walk_nested_kv(item, out)


def _extract_dotenv_pairs(text: str, rel: str, errs: list[str]) -> list[tuple[str, Any]]:
    seen: dict[str, str] = {}
    for binding in parse_stream(io.StringIO(text)):
        if binding.error or not binding.key or binding.value is None:
            continue
        ku = binding.key.upper()
        if ku not in (*L2_CODE_KEYS, *L3_ALERT_KEYS):
            continue
        val = _strip_unquoted_comment(binding.value).strip()
        if ku in seen and seen[ku] != val:
            errs.append(f"{rel}: conflicting duplicate values for {ku}: [{seen[ku]}, {val}]")
        seen[ku] = val
    return list(seen.items())


def _extract_kv_from_file(
    path: Path, text: str
) -> tuple[dict[str, int], dict[str, int], list[str]]:
    c_out: dict[str, int] = {}
    a_out: dict[str, int] = {}
    errs: list[str] = []
    rel = path.name
    pairs: list[tuple[str, Any]] = []
    if path.suffix in {".yml", ".yaml"}:
        try:
            obj = strict_yaml_load(text, rel, errs)
        except YAMLError as exc:
            return c_out, a_out, [f"{rel}: invalid YAML: {exc}"]
        _walk_nested_kv(obj, pairs)
    elif path.suffix == ".json":

        def _json_pairs(items: list[tuple[str, Any]]) -> dict[Any, Any]:
            d: dict[Any, Any] = {}
            for k, v in items:
                if k in d and d[k] != v:
                    errs.append(f"{rel}: conflicting duplicate values for {k}: [{d[k]}, {v}]")
                d[k] = v
            return d

        try:
            obj = json.loads(text, object_pairs_hook=_json_pairs)
        except json.JSONDecodeError as exc:
            return c_out, a_out, [f"{rel}: invalid JSON: {exc}"]
        _walk_nested_kv(obj, pairs)
    elif path.suffix == ".toml":
        try:
            _walk_nested_kv(tomllib.loads(text), pairs)
        except tomllib.TOMLDecodeError as exc:
            return c_out, a_out, [f"{rel}: invalid TOML: {exc}"]
    elif path.suffix == ".env" or path.name == ".env":
        pairs.extend(_extract_dotenv_pairs(text, rel, errs))
    for k, raw in pairs:
        try:
            val = int(raw) if not isinstance(raw, bool) else None
        except (TypeError, ValueError):
            continue
        if val is None:
            continue
        bucket = c_out if k in L2_CODE_KEYS else a_out if k in L3_ALERT_KEYS else None
        if bucket is None:
            continue
        if k in bucket and bucket[k] != val:
            errs.append(f"{rel}: conflicting duplicate values for {k}: [{bucket[k]}, {val}]")
        bucket[k] = val
    return c_out, a_out, errs


def extract_code_and_alert_facts(
    root: Path,
) -> tuple[dict[str, int], dict[str, int], list[str]]:
    """Extract L2 code facts (declarative + show-policy probes) and L3 alert thresholds."""
    code_facts: dict[str, int] = {}
    code_src: dict[str, str] = {}
    alert_facts: dict[str, int] = {}
    alert_src: dict[str, str] = {}
    errors: list[str] = []
    exts = {".yml", ".yaml", ".env", ".json", ".toml"}
    for sub in ("scripts", "hosts", "services"):
        base = root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file() or (p.suffix not in exts and p.name != ".env"):
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            rel = p.relative_to(root).as_posix()
            cf, af, ferrs = _extract_kv_from_file(p, text)
            errors.extend(ferrs)
            if _is_alert_path(rel):
                if cf:
                    errors.append(f"{rel}: code keys inside alert path: {sorted(cf)}")
                for k, v in af.items():
                    if k in alert_facts and alert_facts[k] != v:
                        errors.append(
                            f"conflicting {k}: {alert_src[k]}={alert_facts[k]} vs {rel}={v}"
                        )
                    alert_facts[k], alert_src[k] = v, rel
            else:
                if af:
                    errors.append(f"{rel}: alert keys inside code path: {sorted(af)}")
                for k, v in cf.items():
                    if k in code_facts and code_facts[k] != v:
                        errors.append(
                            f"conflicting {k}: {code_src[k]}={code_facts[k]} vs {rel}={v}"
                        )
                    code_facts[k], code_src[k] = v, rel
    probed_vals, probed_srcs, probe_errs = probe_runtime_policy_facts(root)
    errors.extend(probe_errs)
    for k, v in probed_vals.items():
        if k in L3_ALERT_KEYS:
            errors.append(f"{probed_srcs[k]}: alert keys inside code path: {[k]}")
            continue
        if k not in L2_CODE_KEYS:
            continue
        if k in code_facts and code_facts[k] != v:
            errors.append(
                f"conflicting {k}: {code_src[k]}={code_facts[k]} vs {probed_srcs[k]}={v}"
            )
        code_facts[k], code_src[k] = v, probed_srcs[k]
    return code_facts, alert_facts, errors
