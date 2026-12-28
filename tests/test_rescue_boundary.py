"""The plane boundary (R-005, R-016) and the M2 goal (R-020): not built today, red when broken."""

from __future__ import annotations

import copy
import shutil
from pathlib import Path

import pytest

from lib.engine import verify as verify_mod
from lib.engine.laws import load_laws, load_ratchet
from lib.engine.paths import REPO_ROOT, load_facts
from lib.engine.verify import verify_repo
from lib.formal.extractors.rescue_boundary import NOT_BUILT
from lib.formal.ir import build_repo_ir

REACH, REBUILD, TODO = (f"{law} [{gate}]:" for law, gate in NOT_BUILT)


def _tree(dst: Path) -> Path:
    for rel in ("facts.yaml", "names.json", "production.json"):
        shutil.copy2(REPO_ROOT / rel, dst / rel)
    for d in ("stacks", "modules", "services", "hosts", "scripts", ".github", "laws", "lib"):
        skip = shutil.ignore_patterns("__pycache__", ".terraform", "*.pyc")
        shutil.copytree(REPO_ROOT / d, dst / d, ignore=skip)
    return dst


@pytest.mark.proof
def test_the_new_requirements_read_as_not_built() -> None:
    vr = verify_repo(load_facts(), load_laws(), load_ratchet())
    status = {(law, gate): s for law, gate, s, _rests in vr.board}
    assert {status[row] for row in NOT_BUILT} == {"PENDING"}


def _add_tailnet_resource(root: Path) -> None:
    tf = root / "stacks" / "10-base" / "rescue.tf"
    tf.write_text('resource "tailscale_acl" "x" {\n  acl = "{}"\n}\n', encoding="utf-8")


def _add_host_bridge(root: Path) -> None:
    tf = root / "stacks" / "00-foundation" / "bridge.tf"
    body = 'resource "proxmox_network_linux_bridge" "x" {\n  name = "vmbr1"\n}\n'
    tf.write_text(body, encoding="utf-8")


def _give_rescue_an_iac_path(root: Path) -> None:
    mods = root / "laws" / "modules.yaml"
    text = mods.read_text(encoding="utf-8")
    owned = "      - RUNBOOK.md\n"
    mods.write_text(text.replace(owned, owned + "      - stacks/rescue/\n"), encoding="utf-8")


def _drop_converge_code(root: Path) -> None:
    (root / "hosts" / "vps00" / "playbook.yml").unlink()


@pytest.mark.proof
@pytest.mark.parametrize(
    ("gate", "break_it"),
    [
        (REACH, _add_tailnet_resource),
        (REACH, _add_host_bridge),
        (REACH, _give_rescue_an_iac_path),
        (REBUILD, _drop_converge_code),
    ],
)
def test_a_broken_boundary_turns_its_gate_red(tmp_path: Path, gate: str, break_it) -> None:
    root, facts = _tree(tmp_path), copy.deepcopy(load_facts())
    break_it(root)
    vr = verify_repo(facts, load_laws(), load_ratchet(), root=root)
    assert any(e.startswith(gate) for e in vr.hard_errors), vr.hard_errors


@pytest.mark.proof
@pytest.mark.parametrize(
    ("gate", "symbol"),
    [
        (REACH, "iac_grants_exclude_rescue"),
        (REBUILD, "plane_rebuild_demonstrated"),
        (TODO, "agent_todo_routine_demonstrated"),
    ],
)
def test_a_false_reading_of_a_not_built_half_turns_its_gate_red(
    monkeypatch: pytest.MonkeyPatch, gate: str, symbol: str
) -> None:
    def with_reading(*args, **kwargs):
        ir = build_repo_ir(*args, **kwargs)
        ir.scalar_bindings[symbol] = False
        return ir

    monkeypatch.setattr(verify_mod, "build_repo_ir", with_reading)
    vr = verify_repo(load_facts(), load_laws(), load_ratchet())
    assert any(e.startswith(gate) for e in vr.hard_errors), vr.hard_errors
