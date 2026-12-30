"""Stage 1 R-012 extractor rejecting hand-built env-suffixed resource names in deploy scripts."""

from __future__ import annotations

import ast
import re
from pathlib import Path

__all__ = ["extract_handbuilt_env_name_errors"]

_SCAN_DIRS = (".github/actions", "scripts")
_NAME_KEYS = frozenset({"S3_BUCKET", "SECRET_PATH", "S3_HOST", "INTERNAL_HOST", "S3_ENDPOINT"})
_HEREDOC_PY_RE = re.compile(
    r"python3\s+-[^\n]*<<'PY'\n(.*?)\nPY",
    re.DOTALL,
)
_ENV_SUFFIX_RE = re.compile(r"-(?:preview|staging|production)(?:\b|$)")
_ENV_PATH_RE = re.compile(r"(?:^|/)(?:preview|staging|production)(?:/|$)")
_SHELL_ASSIGN_RE = re.compile(
    r"^\s*(?:export\s+)?(S3_BUCKET|SECRET_PATH|S3_HOST|INTERNAL_HOST|S3_ENDPOINT)=([^\n#]+)"
)


def _node_text(node: ast.AST) -> str:
    """Concatenate literal string fragments inside an AST string/f-string/binop/format node."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(_node_text(v) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _node_text(node.left) + _node_text(node.right)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return _node_text(node.func.value)
    return ""


def _calls_name_codec(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            fn = sub.func
            name = (
                fn.id
                if isinstance(fn, ast.Name)
                else (fn.attr if isinstance(fn, ast.Attribute) else "")
            )
            if name in {"encode", "names_encode"}:
                return True
    return False


def _is_handbuilt_value(key: str, text: str) -> bool:
    if not text:
        return False
    if key == "S3_BUCKET":
        return bool(_ENV_SUFFIX_RE.search(text))
    if key == "SECRET_PATH":
        return bool(_ENV_PATH_RE.search(text))
    if key in {"S3_HOST", "INTERNAL_HOST", "S3_ENDPOINT"}:
        return ".in." in text
    return False


def _check_name_value(key: str, value: ast.AST, rel: str, errs: list[str]) -> None:
    if key in _NAME_KEYS and not _calls_name_codec(value) and _is_handbuilt_value(
        key, _node_text(value)
    ):
        errs.append(f"{rel}:{key}:handbuilt_env_name")


def _scan_python_ast(src: str, rel: str, errs: list[str]) -> None:
    try:
        tree = ast.parse(src, filename=rel)
    except SyntaxError:
        return
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values, strict=False):
                if isinstance(k, ast.Constant) and isinstance(k.value, str) and v is not None:
                    _check_name_value(k.value, v, rel, errs)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    _check_name_value(target.id, node.value, rel, errs)
                elif isinstance(target, ast.Subscript):
                    sl = target.slice
                    if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                        _check_name_value(sl.value, node.value, rel, errs)


def _scan_file(path: Path, rel: str, errs: list[str]) -> None:
    txt = path.read_text(encoding="utf-8", errors="ignore")
    if path.suffix == ".py":
        _scan_python_ast(txt, rel, errs)
        return
    for block in _HEREDOC_PY_RE.findall(txt):
        _scan_python_ast(block, rel, errs)
    for lineno, raw in enumerate(txt.splitlines(), 1):
        stripped = raw.strip()
        if stripped.startswith("#"):
            continue
        m = _SHELL_ASSIGN_RE.match(raw)
        if not m:
            continue
        key, rhs = m.group(1), m.group(2).strip().strip("\"'")
        if _is_handbuilt_value(key, rhs):
            errs.append(f"{rel}:{lineno}:{key}:handbuilt_env_name")


def extract_handbuilt_env_name_errors(root: Path) -> list[str]:
    """Return R-012 violations for hand-built env-suffixed resource names in deploy scripts."""
    errs: list[str] = []
    for sub in _SCAN_DIRS:
        base = root / sub
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file() or p.suffix not in {".sh", ".py"}:
                continue
            rel = p.relative_to(root).as_posix()
            _scan_file(p, rel, errs)
    return errs
