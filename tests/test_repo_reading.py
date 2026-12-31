"""The readers that left formal/model stay under its scan for literal bindings (#496)."""

from __future__ import annotations

from formal.engine.registry import detect_untracked_ir_literals
from lib.ssot import REPO_ROOT


def test_moved_readers_bind_no_literal_without_saying_so() -> None:
    files = tuple(sorted((REPO_ROOT / "lib" / "repo_reading").glob("*.py")))

    assert detect_untracked_ir_literals(files) == []
