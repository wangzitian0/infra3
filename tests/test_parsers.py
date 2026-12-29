"""The HCL cache must not change what a caller sees."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from ruamel.yaml.error import YAMLError

from formal.model.parsers import load_hcl_file, strict_yaml_load
from lib.ssot import load_yaml_text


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


def test_strict_yaml_cache_returns_independent_copies_and_formats_caller_rel() -> None:
    errs: list[str] = []
    first = strict_yaml_load("a:\n  b: [1, 2]\n", "first.yml", errs)
    assert errs == []
    first["a"]["b"].clear()
    assert strict_yaml_load("a:\n  b: [1, 2]\n", "second.yml", errs) == {"a": {"b": [1, 2]}}
    assert errs == []

    errs1: list[str] = []
    errs2: list[str] = []
    dup_one = strict_yaml_load("a: 1\na: 2\n", "one.yml", errs1)
    dup_two = strict_yaml_load("a: 1\na: 2\n", "two.yml", errs2)
    assert dup_one == {}
    assert dup_two == {}
    assert dup_one is not dup_two
    assert any("one.yml: conflicting duplicate key in YAML:" in e for e in errs1)
    assert any("two.yml: conflicting duplicate key in YAML:" in e for e in errs2)

    for _ in range(2):
        with pytest.raises(YAMLError):
            strict_yaml_load("[1, 2]: bad\n", "bad.yml", [])


def test_load_yaml_text_cache_returns_independent_copies() -> None:
    text = "items:\n  - k: v\non: true\n"
    first = load_yaml_text(text)
    first["items"].clear()
    second = load_yaml_text(text)
    assert second == yaml.safe_load(text)
    assert second["items"] == [{"k": "v"}]
