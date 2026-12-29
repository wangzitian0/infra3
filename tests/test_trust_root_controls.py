"""Controls on the trust root: scan targets, pinned inputs, CI path lists and CODEOWNERS locks.

The directories are read from the imported packages and path constants, so the controls
follow the code wherever it lives.
"""

from __future__ import annotations

import fnmatch
import re
import shutil
import subprocess
import sys
import textwrap
import tomllib
from datetime import UTC, datetime
from pathlib import Path

import pytest

import formal.engine
import formal.model
from formal.engine import registry
from formal.engine.paths import (
    CODEOWNERS_PATH,
    CONFIRMED_PATH,
    EXPECTED_OWNER_HANDLE,
    LIVE_FACTS_REL,
    MILESTONES_PATH,
    MODULES_PATH,
    PRIORS_PATH,
    RATCHET_PATH,
    REPO_ROOT,
)
from formal.model import ci_gate_ir, modules_ir
from formal.model.extractors.env_graph import load_env_contract, load_live_env_keys
from formal.model.extractors.env_sdk import PIN_PATH, load_sdk_contract

ENGINE_DIR = Path(formal.engine.__file__).resolve().parent
MODEL_DIR = Path(formal.model.__file__).resolve().parent
LAW_DIRS = tuple(
    sorted(
        {
            p.parent
            for p in (
                CONFIRMED_PATH,
                MILESTONES_PATH,
                MODULES_PATH,
                PRIORS_PATH,
                RATCHET_PATH,
                REPO_ROOT / LIVE_FACTS_REL,
                REPO_ROOT / PIN_PATH,
            )
        }
    )
)
FORMAL_DIRS = (ENGINE_DIR, MODEL_DIR, *LAW_DIRS)
TOP_DIRS = sorted({d.relative_to(REPO_ROOT).parts[0] for d in FORMAL_DIRS})


def _tracked() -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files"], capture_output=True, text=True, check=True
    )
    return proc.stdout.splitlines()


def _under(directory: Path) -> list[str]:
    prefix = directory.relative_to(REPO_ROOT).as_posix() + "/"
    return [f for f in _tracked() if f.startswith(prefix)]


def _owners(rel: str) -> list[str]:
    """Owners of one path; CODEOWNERS applies the last matching rule."""
    owners: list[str] = []
    for line in CODEOWNERS_PATH.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if not parts or parts[0].startswith("#"):
            continue
        rule = parts[0]
        assert rule.startswith("/") and "*" not in rule, f"rule form not covered here: {rule}"
        path = "/" + rel
        if path == rule or (rule.endswith("/") and path.startswith(rule)):
            owners = parts[1:]
    return owners


def test_literal_scan_fails_when_it_finds_no_files(tmp_path: Path, monkeypatch) -> None:
    assert registry.detect_untracked_ir_literals(())
    monkeypatch.setattr(registry, "REPO_ROOT", tmp_path)
    assert registry.detect_untracked_ir_literals()


def test_literal_scan_covers_the_model_package(tmp_path: Path, monkeypatch) -> None:
    copy = tmp_path / MODEL_DIR.relative_to(REPO_ROOT)
    shutil.copytree(MODEL_DIR, copy, ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setattr(registry, "REPO_ROOT", tmp_path)
    assert registry.detect_untracked_ir_literals() == []
    (copy / "extractors" / "planted.py").write_text(
        'def bind(ir):\n    ir.scalar_bindings["planted_literal"] = True\n', encoding="utf-8"
    )
    assert any("planted_literal" in e for e in registry.detect_untracked_ir_literals())


def test_a_missing_law_directory_is_an_error_in_every_pin_check(tmp_path: Path) -> None:
    for rel in _tracked():
        src = REPO_ROOT / rel
        if src.is_file() and not src.is_symlink():
            (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, tmp_path / rel)
    today = datetime.now(UTC).date()

    def errors() -> dict[str, list[str]]:
        return {
            "sdk_pin": load_sdk_contract(tmp_path)[1],
            "env_contract": load_env_contract(tmp_path)[1],
            "live_env_keys": load_live_env_keys(tmp_path, today)[2],
        }

    assert not any(errors().values()), errors()
    for directory in LAW_DIRS:
        shutil.rmtree(tmp_path / directory.relative_to(REPO_ROOT))
    assert all(errors().values()), errors()


@pytest.mark.parametrize("directory", (ENGINE_DIR, *LAW_DIRS), ids=lambda d: d.name)
def test_locked_directories_own_present_and_new_files(directory: Path) -> None:
    files = _under(directory)
    assert files, f"no tracked files in {directory}"
    new_file = (directory / "new_file.txt").relative_to(REPO_ROOT).as_posix()
    for rel in (*files, new_file):
        assert _owners(rel) == [EXPECTED_OWNER_HANDLE], rel


def test_every_package_init_above_the_engine_is_committed_and_locked() -> None:
    inits = [REPO_ROOT / "lib" / "__init__.py"]
    inits += [p / "__init__.py" for p in ENGINE_DIR.parents if REPO_ROOT in p.parents]
    tracked = set(_tracked())
    for init in inits:
        rel = init.relative_to(REPO_ROOT).as_posix()
        assert rel in tracked, f"{rel} is not committed"
        assert _owners(rel) == [EXPECTED_OWNER_HANDLE], rel


def test_ci_path_lists_cover_the_formal_directories() -> None:
    assert set(TOP_DIRS) <= set(modules_ir._PARTITION_ROOTS)
    assert set(TOP_DIRS) <= set(ci_gate_ir._FORMAL_ROOT_PATHS)

    workflows = REPO_ROOT / ".github" / "workflows"
    snapshots = [
        line.split()
        for wf in sorted(workflows.glob("*.yml"))
        for line in re.findall(r'cp -R (.+) "\$RUNNER_TEMP/formal_root/"', wf.read_text("utf-8"))
    ]
    assert snapshots, "no workflow copies the verifier snapshot"
    for words in snapshots:
        assert set(TOP_DIRS) <= set(words), words

    iac = (workflows / "iac.yml").read_text(encoding="utf-8")
    match = re.search(r"grep -qE '([^']+)'; then\s*\n\s*prod_pr_plan=\"true\"", iac)
    assert match, "iac.yml has no production plan trigger"
    trigger = re.compile(match.group(1))
    for directory in FORMAL_DIRS:
        missed = [rel for rel in _under(directory) if not trigger.search(rel)]
        assert not missed, missed


def test_packaging_and_plan_wrapper_name_the_engine_package() -> None:
    project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    include = project["tool"]["setuptools"]["packages"]["find"]["include"]
    for package in (formal.engine.__name__, formal.model.__name__):
        assert any(fnmatch.fnmatchcase(package, pattern) for pattern in include), package
    wrapper = REPO_ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh"
    assert f"-m {formal.engine.__name__} verify-plan" in wrapper.read_text(encoding="utf-8")


def test_link_check_reads_the_law_directories_and_fails_on_none(tmp_path: Path) -> None:
    workflow = (REPO_ROOT / ".github" / "workflows" / "link-check.yml").read_text("utf-8")
    body = re.search(r"<<'PY'\n(.*?)\n\s*PY\n", workflow, re.DOTALL)
    assert body, "link-check.yml has no inline Python"
    script = textwrap.dedent(body.group(1))
    named = re.search(r"^law_dirs = \((.*)\)$", script, re.MULTILINE)
    assert named, "link-check.yml does not name its law directories"
    listed = set(re.findall(r'"([^"]+)"', named.group(1)))
    wanted = {d.relative_to(REPO_ROOT).as_posix() for d in LAW_DIRS}
    assert listed == wanted
    proc = subprocess.run(
        [sys.executable, "-c", script], cwd=tmp_path, capture_output=True, text=True, timeout=60
    )
    assert proc.returncode != 0
    assert "no law files found" in proc.stderr


def test_nothing_is_tracked_at_the_former_locations() -> None:
    former = ("laws/", "lib/engine/", "lib/formal/")
    assert [f for f in _tracked() if f.startswith(former)] == []
