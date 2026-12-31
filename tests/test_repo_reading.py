"""The locked literal scan follows the readers that left formal/model (#496)."""

from __future__ import annotations

from pathlib import Path

import pytest

from formal.engine import registry

READER = "def extract_reader(ir):\n    ir.scalar_bindings['held'] = ir.facts['held']\n"
PLANTED = "def extract_reader(ir):\n    ir.scalar_bindings['held'] = True\n"


def _tree(root: Path) -> None:
    for name in ("formal/model/sensor.py", "lib/repo_reading/reader.py"):
        (root / name).parent.mkdir(parents=True)
        (root / name).write_text(READER, encoding="utf-8")


@pytest.mark.parametrize(
    ("planted", "content"),
    [
        ("lib/repo_reading/reader/__init__.py", PLANTED),
        ("lib/repo_reading/reader/__init__.py", ""),
        ("lib/repo_reading/reader.cpython-313-x86_64-linux-gnu.so", ""),
        ("lib/strict_yaml/__init__.py", PLANTED),
    ],
)
def test_a_planted_module_in_lib_fails_the_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, planted: str, content: str
) -> None:
    _tree(tmp_path)
    (tmp_path / "lib" / "strict_yaml.py").write_text("", encoding="utf-8")
    monkeypatch.setattr(registry, "REPO_ROOT", tmp_path)
    assert registry.detect_untracked_ir_literals() == []

    (tmp_path / planted).parent.mkdir(exist_ok=True)
    (tmp_path / planted).write_text(content, encoding="utf-8")

    assert registry.detect_untracked_ir_literals()
