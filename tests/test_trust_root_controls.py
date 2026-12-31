"""Controls on the trust root: CODEOWNERS locks and the sources that the link check reads."""

from __future__ import annotations

import fnmatch
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
OWNER = "@wangzitian0"
ENGINE_DIR = ROOT / "formal" / "engine"
LAW_DIRS = (ROOT / "formal" / "intent", ROOT / "formal" / "pinned", ROOT / "lib" / "pinned")


def _tracked() -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files"], capture_output=True, text=True, check=True
    )
    return proc.stdout.splitlines()


def _under(directory: Path) -> list[str]:
    prefix = directory.relative_to(ROOT).as_posix() + "/"
    return [f for f in _tracked() if f.startswith(prefix)]


def _owners(rel: str) -> list[str]:
    """Owners of one path; CODEOWNERS applies the last matching rule."""
    owners: list[str] = []
    for line in (ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if not parts or parts[0].startswith("#"):
            continue
        rule = parts[0]
        assert rule.startswith("/") and "*" not in rule, f"rule form not covered here: {rule}"
        path = "/" + rel
        if path == rule or (rule.endswith("/") and path.startswith(rule)):
            owners = parts[1:]
    return owners


@pytest.mark.parametrize("directory", (ENGINE_DIR, *LAW_DIRS), ids=lambda d: d.name)
def test_locked_directories_own_present_and_new_files(directory: Path) -> None:
    files = _under(directory)
    assert files, f"no tracked files in {directory}"
    new_file = (directory / "new_file.txt").relative_to(ROOT).as_posix()
    for rel in (*files, new_file):
        assert _owners(rel) == [OWNER], rel


def test_every_package_init_above_the_engine_is_committed_and_locked() -> None:
    inits = [ROOT / "lib" / "__init__.py"]
    inits += [p / "__init__.py" for p in ENGINE_DIR.parents if ROOT in p.parents]
    tracked = set(_tracked())
    for init in inits:
        rel = init.relative_to(ROOT).as_posix()
        assert rel in tracked, f"{rel} is not committed"
        assert _owners(rel) == [OWNER], rel


def test_packaging_names_the_formal_package() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    include = project["tool"]["setuptools"]["packages"]["find"]["include"]
    for package in ("formal", "lib"):
        assert any(fnmatch.fnmatchcase(package, pattern) for pattern in include), package


def test_link_check_reads_the_source_directories_and_fails_on_none() -> None:
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "link-check.yml").read_text("utf-8"))
    steps = wf["jobs"]["check-links"]["steps"]
    (lychee,) = [
        s for s in steps if str(s.get("uses", "")).startswith("lycheeverse/lychee-action@")
    ]
    opts = lychee["with"]
    assert opts["fail"] is True
    assert opts["failIfEmpty"] is True
    args = str(opts["args"])
    for d in (ROOT / "formal" / "intent", ROOT / "lib" / "pinned"):
        glob = f"{d.relative_to(ROOT).as_posix()}/*.yaml"
        assert glob in args, f"link-check.yml args missing {glob!r}: {args!r}"
