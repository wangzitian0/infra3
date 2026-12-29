"""The HCL cache must not change what a caller sees."""

from __future__ import annotations

from pathlib import Path

import pytest

from formal.model.parsers import load_hcl_file


def test_hcl_cache_returns_independent_copies_and_sees_edits(tmp_path: Path) -> None:
    tf = tmp_path / "main.tf"
    tf.write_text('locals {\n  a = 1\n}\n', encoding="utf-8")
    first = load_hcl_file(tf)
    first["locals"].clear()
    assert load_hcl_file(tf)["locals"][0]["a"] == 1
    tf.write_text('locals {\n  a = 2\n}\n', encoding="utf-8")
    assert load_hcl_file(tf)["locals"][0]["a"] == 2


def test_hcl_error_names_the_file_that_failed(tmp_path: Path) -> None:
    for name in ("one.tf", "two.tf"):
        (tmp_path / name).write_text("locals {", encoding="utf-8")
        with pytest.raises(ValueError, match=name):
            load_hcl_file(tmp_path / name)
