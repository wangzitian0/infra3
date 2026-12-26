"""Stage 1 operational-file partition extractor for laws/modules.yaml (PR 1 of 2, #135)."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from lib.engine.modules import load_modules, resolve_path_owner
from lib.engine.registry import RepoIR
from lib.ssot import REPO_ROOT

__all__ = ["extract_module_contracts"]

_PARTITION_ROOTS = (
    "stacks",
    "modules",
    "services",
    "hosts",
    "scripts",
    ".github/workflows",
    ".github/actions",
    "laws",
    "lib",
)
_PARTITION_FILES = ("facts.yaml", "names.json", "production.json", "RUNBOOK.md")


def _iter_operational_files(root: Path) -> list[str]:
    """Return sorted repo-relative POSIX paths under operational directories and root files."""
    if (root / ".git").exists():
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            tracked = proc.stdout.splitlines()
            return sorted(
                p
                for p in tracked
                if p in _PARTITION_FILES or any(p.startswith(f"{r}/") for r in _PARTITION_ROOTS)
            )
    found: list[str] = []
    for rel in _PARTITION_FILES:
        if (root / rel).is_file():
            found.append(rel)
    for sub in _PARTITION_ROOTS:
        base = root / sub
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            parts = p.relative_to(root).parts
            if "__pycache__" in parts or ".terraform" in parts or p.suffix == ".pyc":
                continue
            found.append(p.relative_to(root).as_posix())
    return sorted(set(found))


def _extract_path_partition(root: Path, mods: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    for rel in _iter_operational_files(root):
        owner, winners = resolve_path_owner(rel, mods)
        if owner is None:
            errs.append(f"unowned:{rel}" if not winners else f"ambiguous:{rel}:{winners}")
    return errs


def extract_module_contracts(
    ir: RepoIR,
    root: Path = REPO_ROOT,
    laws: list[dict[str, Any]] | None = None,
) -> None:
    """Populate module_partition_clean from laws/modules.yaml path ownership."""
    del laws  # used by PR 2 encapsulation/R-028 extractors
    mods = load_modules()
    partition_errs = (
        _extract_path_partition(root, mods)
        if (root == REPO_ROOT or (root / "facts.yaml").is_file())
        else []
    )
    ir.scalar_bindings["module_partition_clean"] = not partition_errs
    if partition_errs:
        ir.fail_context[("R-016", "V-M2-07")] = (
            f"module partition violations: {partition_errs}"
        )
