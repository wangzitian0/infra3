"""Shared Stage 1 repo file walkers, CODEOWNERS parser, hygiene cache, and R-025 ratio."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from formal.engine.hygiene import validate_public_hygiene
from formal.model.extractors.env_sdk import VENDORED_FILES

SCAN_TEXT_SUFFIXES = frozenset({".yml", ".yaml", ".tf", ".py", ".sh"})
_AUTHENTIK_RE = re.compile(r"authentik", re.IGNORECASE)


def iter_repo_text_files(
    root: Path,
    subdirs: tuple[str, ...],
    *,
    suffixes: frozenset[str] | None = None,
    extra_files: tuple[str, ...] = (),
) -> list[tuple[str, str]]:
    """Return sorted (rel_posix, utf8_text) pairs under subdirs/extra_files, skipping binaries."""
    paths: list[Path] = []
    for sub in subdirs:
        base = root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if p.is_file() and (suffixes is None or p.suffix.lower() in suffixes):
                paths.append(p)
    for rel_extra in extra_files:
        p = root / rel_extra
        if p.is_file():
            paths.append(p)
    out: list[tuple[str, str]] = []
    for p in paths:
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        out.append((p.relative_to(root).as_posix(), text))
    return out


def parse_codeowners(path: Path) -> tuple[dict[str, tuple[str, ...]], list[str]]:
    """Return (path->owners mapping, sorted duplicate paths) from CODEOWNERS."""
    if not path.is_file():
        return {}, []
    mapping: dict[str, tuple[str, ...]] = {}
    dups: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        key = parts[0]
        if key in mapping:
            dups.add(key)
        mapping[key] = tuple(parts[1:])
    return mapping, sorted(dups)


def find_authentik_hits(root: Path) -> list[str]:
    return [
        rel
        for rel, text in iter_repo_text_files(
            root,
            ("services", "modules", "stacks", "hosts", "scripts"),
            suffixes=SCAN_TEXT_SUFFIXES,
            extra_files=("facts.yaml",),
        )
        if _AUTHENTIK_RE.search(text)
    ]


def find_substring_hits(
    root: Path,
    subdirs: tuple[str, ...],
    tokens: tuple[str, ...],
    *,
    suffixes: frozenset[str] | None = None,
    extra_files: tuple[str, ...] = (),
    case_insensitive: bool = False,
) -> list[str]:
    hits: list[str] = []
    for rel, text in iter_repo_text_files(
        root, subdirs, suffixes=suffixes, extra_files=extra_files
    ):
        hay = text.lower() if case_insensitive else text
        found = [t for t in tokens if (t.lower() if case_insensitive else t) in hay]
        if found:
            hits.append(f"{rel}:{found}")
    return hits


_CONTROL_PLANE_GLUE_DIRS = ("scripts", ".github/actions", "stacks")


def extract_glue_to_compose_ratio_facts(
    root: Path,
    *,
    app_task_owners_ok: bool = True,
) -> dict[str, Any]:
    """Count unique control-plane *.{sh,py} lines vs declarative services/**/*.{yaml,yml,xml}."""
    services_dir = root / "services"
    compose_files = (
        sorted([*services_dir.rglob("compose.yaml"), *services_dir.rglob("compose.yml")])
        if services_dir.is_dir()
        else []
    )
    if len(compose_files) < 2:
        return {"present": False}

    glue_lines = 0
    seen_digests: set[str] = set()
    dup_files: list[str] = []
    for sub in _CONTROL_PLANE_GLUE_DIRS:
        gdir = root / sub
        if not gdir.is_dir():
            continue
        for p in sorted(gdir.rglob("*")):
            if not p.is_file() or p.suffix.lower() not in {".sh", ".py"}:
                continue
            low_name = p.name.lower()
            if low_name.startswith(("app_verify", "app_benchmark", "test_app_")):
                dup_files.append(p.relative_to(root).as_posix())
            raw_bytes = p.read_bytes()
            digest = hashlib.sha256(raw_bytes).hexdigest()
            if digest in seen_digests:
                continue
            seen_digests.add(digest)
            glue_lines += len(raw_bytes.decode("utf-8", errors="replace").splitlines())

    vendored = {root / rel for rel in VENDORED_FILES}
    raw_compose_lines = sum(
        len(p.read_text(encoding="utf-8").splitlines())
        for p in sorted(services_dir.rglob("*"))
        if p.is_file() and p.suffix.lower() in {".yaml", ".yml", ".xml"} and p not in vendored
    )
    return {
        "present": True,
        "glue_lines": glue_lines,
        "compose_lines": max(raw_compose_lines, 1),
        "raw_compose_lines": raw_compose_lines,
        "duplicates_app_glue": (not app_task_owners_ok) or bool(dup_files),
        "dup_files": dup_files,
    }


_HYGIENE_SKIP_PARTS = frozenset(
    {".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache", ".terraform"}
)
_HYGIENE_CACHE: dict[tuple[str, str], list[str]] = {}


def check_cached_public_hygiene(root: Path, facts: dict[str, Any]) -> list[str]:
    """Run formal.engine.hygiene.validate_public_hygiene cached by SHA-256 content digest."""
    hasher = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if any(part in _HYGIENE_SKIP_PARTS for part in p.parts):
            continue
        try:
            if p.is_symlink() or not p.is_file():
                continue
            rel = p.relative_to(root).as_posix()
            data = p.read_bytes()
        except OSError:
            continue
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(str(len(data)).encode("ascii"))
        hasher.update(b"\0")
        hasher.update(data)
        hasher.update(b"\0")
    key = (str(root.resolve()), hasher.hexdigest())
    if key not in _HYGIENE_CACHE:
        _HYGIENE_CACHE[key] = validate_public_hygiene(root, facts=facts)
    return list(_HYGIENE_CACHE[key])

