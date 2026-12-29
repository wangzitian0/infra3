"""Stage 1 env-var graph, invariant I5: one variable read with a fallback to another name.

Three places are read, one expression at a time: workflow values, compose interpolation and the
Python files under `services/`. Shell and JavaScript are not read, and a fallback to a literal
default is not a finding. The workflow `secrets.X || ''` form is in env_workflow.py. Base
dependencies only.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml

from formal.model.parsers import load_yaml_text

__all__ = ["add_named_fallbacks"]

# `secrets.X`, `secrets['X']` and any letter case, as GitHub accepts them. The second operand is
# a lookahead so that every link of `a || b || c` is reported.
_REF = r"(?i:secrets|vars|env)\s*(?:\.\s*|\[\s*')([A-Za-z_]\w*)(?:'\s*\])?"
_EXPR_RE = re.compile(rf"(?<![\w.-]){_REF}(?:\s*\))*\s*\|\|\s*(?=(?:\(\s*)*{_REF})")
_COMPOSE_RE = re.compile(r"\$\{([A-Za-z_]\w*):?-[^}]*?\$\{?([A-Za-z_]\w*)")
_STRING_METHODS = frozenset({"strip", "lstrip", "rstrip", "lower", "upper"})
_GATE = ("R-015", "V-M2-01")


def _strings(node: Any) -> Iterator[str]:
    """String values of a parsed YAML tree; an `if:` condition is boolean logic, not a value."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            if key != "if":
                yield from _strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _strings(value)


def _environ(node: ast.AST) -> bool:
    return getattr(node, "attr", getattr(node, "id", None)) == "environ"


def _literal(node: ast.AST) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _names(node: ast.AST) -> list[str]:
    """Variable names that the expression may evaluate to, in the order they are tried."""
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        return [name for value in node.values for name in _names(value)]
    if isinstance(node, ast.Subscript):
        name = _literal(node.slice) if _environ(node.value) else None
        return [name] if name else []
    if not isinstance(node, ast.Call):
        return []
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr in _STRING_METHODS:
        return _names(func.value)
    getter = getattr(func, "attr", getattr(func, "id", None))
    if getter not in ("get", "getenv") or not node.args:
        return []
    name = _literal(node.args[0])
    env_read = getter == "getenv" or (isinstance(func, ast.Attribute) and _environ(func.value))
    if not name or not (env_read or name.isupper()):  # a dict `.get` of a payload field
        return []
    default = [*node.args[1:], *(k.value for k in node.keywords if k.arg == "default")]
    return [name, *(n for d in default for n in _names(d))]


def _pairs(names: list[str]) -> Iterator[tuple[str, str]]:
    return ((a, b) for a, b in zip(names, names[1:], strict=False) if a != b)


def add_named_fallbacks(g: Any, root: Path) -> None:
    """Add an `env_fallback` edge for every variable that falls back to another one."""

    def found(where: str, pairs: Any) -> None:
        for name, other in pairs:
            g.add("env_fallback", (name,), f"{where}: falls back to {other}")

    for wf in sorted((root / ".github" / "workflows").glob("*.y*ml")):
        try:
            doc = load_yaml_text(wf.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            continue  # env_workflow.py reports it
        pairs = (p for text in _strings(doc) for p in _EXPR_RE.findall(text))
        found(wf.name, ((a.upper(), b.upper()) for a, b in pairs if a.upper() != b.upper()))
    for compose in sorted((root / "services").glob("*/compose.y*ml")):
        doc = load_yaml_text(compose.read_text(encoding="utf-8"))
        rel = compose.relative_to(root).as_posix()
        for text in _strings(doc):
            pairs = _COMPOSE_RE.findall(text.replace("$$", ""))
            found(rel, ((a, b) for a, b in pairs if a != b))
    for source in sorted((root / "services").rglob("*.py")):
        rel = source.relative_to(root).as_posix()
        try:
            tree = ast.parse(source.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            g.errors.append((*_GATE, f"python:{rel}:unparsable"))
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call | ast.BoolOp):
                found(rel, _pairs(_names(node)))
