"""The files that a change writes hold one requirement's part each, so two changes meet in none."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from formal.engine.ledger import load_waivers
from formal.engine.paths import REPO_ROOT, load_parts


def parts(folder: str) -> list[tuple[str, dict[str, Any]]]:
    found = sorted((REPO_ROOT / folder).glob("*.yaml"))
    assert found, folder
    return [(path.stem, yaml.safe_load(path.read_text(encoding="utf-8"))) for path in found]


def named(value: Any) -> set[str]:
    """The requirements that an entry says it belongs to."""
    if isinstance(value, dict):
        owner = [str(value[key]) for key in ("law", "clause", "id") if key in value]
        keys = [str(k) for k in value if re.fullmatch(r"R-\d{3}", str(k))]
        return set(keys) | {m for text in owner for m in re.findall(r"R-\d{3}", text)}
    return set(re.findall(r"R-\d{3}", str(value))[:1])


@pytest.mark.parametrize(
    ("folder", "keys"),
    [
        ("formal/model/links", ("links", "unstated")),
        ("formal/intent/stories", ("stories",)),
        ("formal/intent/waivers", ("waivers",)),
        ("formal/pinned/ratchet", ("pinned_clauses", "true_by_model", "undecided_clauses")),
    ],
)
def test_a_part_holds_only_its_own_requirement(folder: str, keys: tuple[str, ...]) -> None:
    for stem, part in parts(folder):
        for key in keys:
            entries = part.get(key) or []
            entries = [{k: v} for k, v in entries.items()] if isinstance(entries, dict) else entries
            for entry in entries:
                assert named(entry) <= {stem}, (folder, stem, entry)


def test_an_assumption_file_declares_the_symbol_it_is_named_for() -> None:
    for stem, part in parts("formal/pinned/assumptions"):
        assert list(part["assumptions"]) == [stem], stem


def test_parts_are_read_as_one_document_and_a_key_is_stated_once(tmp_path: Path) -> None:
    (tmp_path / "a.yaml").write_text("schema_version: 1\nrows: [1]\nby: {x: 1}\n", "utf-8")
    (tmp_path / "b.yaml").write_text("schema_version: 1\nrows: [2]\nby: {y: 2}\n", "utf-8")
    assert load_parts(tmp_path) == {"schema_version": 1, "rows": [1, 2], "by": {"x": 1, "y": 2}}
    (tmp_path / "c.yaml").write_text("by: {x: 1}\n", "utf-8")
    with pytest.raises(ValueError, match="x is stated in another part too"):
        load_parts(tmp_path)
    (tmp_path / "c.yaml").rename(tmp_path / "c.yml")
    with pytest.raises(ValueError, match="holds what nothing reads: c.yml"):
        load_parts(tmp_path)


def test_an_obligation_is_waived_once(tmp_path: Path) -> None:
    entry = "waivers:\n  - {id: assumption:x, to: assumed, reason: r, decided_on: 2026-12-31}\n"
    for name in ("R-001.yaml", "R-002.yaml"):
        (tmp_path / name).write_text("schema_version: 1\n" + entry, "utf-8")
    with pytest.raises(ValueError, match="waived twice: assumption:x"):
        load_waivers(tmp_path)
