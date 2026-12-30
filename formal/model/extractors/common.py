"""Shared Stage 1 repo file walkers, CODEOWNERS parser, hygiene cache, and R-025 ratio."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

from formal.engine.hygiene import validate_public_hygiene
from formal.model.extractors.env_sdk import VENDORED_FILES

SCAN_TEXT_SUFFIXES = frozenset({".yml", ".yaml", ".tf", ".py", ".sh"})
_AUTHENTIK_RE = re.compile(r"authentik", re.IGNORECASE)


_HYGIENE_SKIP_PARTS = frozenset(
    {".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache", ".terraform"}
)


def _walk_files(base: Path) -> list[Path]:
    """Walk regular files under `base` in sorted order, pruning `_HYGIENE_SKIP_PARTS`."""
    found: list[Path] = []
    for dirpath, dirs, files in os.walk(base):
        dirs[:] = [d for d in sorted(dirs) if d not in _HYGIENE_SKIP_PARTS]
        parent = Path(dirpath)
        for fname in sorted(files):
            full = parent / fname
            if full.is_file():
                found.append(full)
    found.sort()
    return found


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
        for p in _walk_files(base):
            if suffixes is None or p.suffix.lower() in suffixes:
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
        for p in _walk_files(gdir):
            if p.suffix.lower() not in {".sh", ".py"}:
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
        for p in _walk_files(services_dir)
        if p.suffix.lower() in {".yaml", ".yml", ".xml"} and p not in vendored
    )
    return {
        "present": True,
        "glue_lines": glue_lines,
        "compose_lines": max(raw_compose_lines, 1),
        "raw_compose_lines": raw_compose_lines,
        "duplicates_app_glue": (not app_task_owners_ok) or bool(dup_files),
        "dup_files": dup_files,
    }


_HYGIENE_CACHE: dict[tuple[str, bool, str, str], list[str]] = {}
_HYGIENE_CLEAN_DIGESTS: set[tuple[str, str]] = set()


def check_cached_public_hygiene(root: Path, facts: dict[str, Any]) -> list[str]:
    """Run formal.engine.hygiene.validate_public_hygiene cached by pruned tree SHA-256 digest."""
    resolved_root = root.resolve()
    is_git = (root / ".git").exists()
    hasher = hashlib.sha256()
    symlinks_contained = True

    def _hash_symlink(full: Path, rel: str) -> None:
        nonlocal symlinks_contained
        try:
            target = os.readlink(full)
        except OSError:
            symlinks_contained = False
            return
        hasher.update(b"L\0")
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(target.encode("utf-8", errors="surrogateescape"))
        hasher.update(b"\0")
        if symlinks_contained:
            try:
                if not full.exists():
                    symlinks_contained = False
                else:
                    rel_target = full.resolve(strict=True).relative_to(resolved_root)
                    if any(part in _HYGIENE_SKIP_PARTS for part in rel_target.parts):
                        symlinks_contained = False
            except (OSError, ValueError):
                symlinks_contained = False

    for dirpath, dirs, files in os.walk(root):
        base = Path(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            if d in _HYGIENE_SKIP_PARTS:
                continue
            full_d = base / d
            if os.path.islink(full_d):
                _hash_symlink(full_d, full_d.relative_to(root).as_posix())
            else:
                kept_dirs.append(d)
        dirs[:] = kept_dirs
        for fname in sorted(files):
            full_f = base / fname
            rel = full_f.relative_to(root).as_posix()
            if os.path.islink(full_f):
                _hash_symlink(full_f, rel)
                continue
            try:
                if not full_f.is_file():
                    continue
                data = full_f.read_bytes()
            except OSError:
                continue
            hasher.update(b"F\0")
            hasher.update(rel.encode("utf-8"))
            hasher.update(b"\0")
            hasher.update(str(len(data)).encode("ascii"))
            hasher.update(b"\0")
            hasher.update(data)
            hasher.update(b"\0")

    facts_sig = json.dumps(
        [facts.get("domain"), facts.get("domain_alias"), facts.get("networks")],
        sort_keys=True,
        default=str,
    )
    digest = hasher.hexdigest()
    if not symlinks_contained:
        return validate_public_hygiene(root, facts=facts)
    share_clean = not is_git
    if share_clean and (facts_sig, digest) in _HYGIENE_CLEAN_DIGESTS:
        return []
    key = (str(resolved_root), is_git, facts_sig, digest)
    if key not in _HYGIENE_CACHE:
        errs = validate_public_hygiene(root, facts=facts)
        _HYGIENE_CACHE[key] = errs
        if not errs and share_clean:
            _HYGIENE_CLEAN_DIGESTS.add((facts_sig, digest))
    return list(_HYGIENE_CACHE[key])

