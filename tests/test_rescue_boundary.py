"""The plane boundary (R-005, R-016) and the M2 goal (R-020): not built today, red when broken."""

from __future__ import annotations

import copy
import shutil
from pathlib import Path

import pytest

from formal.engine import verify as verify_mod
from formal.engine.laws import load_laws, load_ratchet
from formal.engine.ledger import compare
from formal.engine.paths import REPO_ROOT, load_facts
from formal.engine.verify import verify_repo
from formal.model.extractors.rescue_boundary import NOT_BUILT
from formal.model.ir import build_repo_ir

REACH, REBUILD, TODO = (f"{law} [{gate}]:" for law, gate in NOT_BUILT)


def _tree(dst: Path) -> Path:
    dst.mkdir(parents=True, exist_ok=True)
    for rel in ("facts.yaml", "names.json", "production.json"):
        shutil.copy2(REPO_ROOT / rel, dst / rel)
    for d in ("stacks", "modules", "services", "hosts", "scripts", ".github", "formal", "lib"):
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


def _add_host_firewall_rules(root: Path) -> None:
    tf = root / "stacks" / "00-foundation" / "host.tf"
    kind = "proxmox_virtual_environment_firewall_rules"
    tf.write_text(f'resource "{kind}" "host" {{\n  node_name = "n"\n}}\n', encoding="utf-8")


def _give_rescue_an_iac_path(root: Path) -> None:
    mods = root / "formal" / "pinned" / "modules.yaml"
    text = mods.read_text(encoding="utf-8")
    owned = "      - RUNBOOK.md\n"
    mods.write_text(text.replace(owned, owned + "      - stacks/rescue/\n"), encoding="utf-8")


def _drop_converge_code(root: Path) -> None:
    (root / "hosts" / "vps00" / "playbook.yml").unlink()


@pytest.mark.proof
def test_a_broken_boundary_turns_its_gate_red(tmp_path: Path) -> None:
    from formal.engine.priors import load_priors
    from formal.engine.registry import RepoIR
    from formal.model.extractors.rescue_boundary import extract_rescue_boundary

    facts = copy.deepcopy(load_facts())
    priors = load_priors()
    cases = (
        ("tailnet", _add_tailnet_resource, "iac_declares_rescue_reach"),
        ("bridge", _add_host_bridge, "iac_declares_rescue_reach"),
        ("firewall", _add_host_firewall_rules, "iac_declares_rescue_reach"),
        ("iac_path", _give_rescue_an_iac_path, "iac_declares_rescue_reach"),
        ("converge", _drop_converge_code, "machine_without_converge_code"),
    )
    for name, break_it, sym in cases:
        root = _tree(tmp_path / name)
        break_it(root)
        ir = RepoIR(facts=facts, priors=priors)
        extract_rescue_boundary(ir, facts, root)
        assert ir.scalar_bindings[sym] is True, (name, sym, ir.scalar_bindings)

    # One end-to-end verify_repo proving both REACH (R-005) and REBUILD (R-016) fail closed.
    combined = _tree(tmp_path / "combined")
    _add_tailnet_resource(combined)
    _drop_converge_code(combined)
    vr = verify_repo(facts, load_laws(), load_ratchet(), root=combined)
    assert any(e.startswith(REACH) for e in vr.hard_errors), vr.hard_errors
    assert any(e.startswith(REBUILD) for e in vr.hard_errors), vr.hard_errors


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


@pytest.mark.proof
def test_a_proved_row_that_falls_back_to_not_built_is_a_ratchet_regression(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def moved_back(*args, **kwargs):
        ir = build_repo_ir(*args, **kwargs)
        ir.pending_gates[("R-005", "V-M2-02")] = "not built: moved back"
        return ir

    before = verify_repo(load_facts(), load_laws(), load_ratchet())
    monkeypatch.setattr(verify_mod, "build_repo_ir", moved_back)
    after = verify_repo(load_facts(), load_laws(), load_ratchet())
    fell_back, _gained = compare(before.obligations, after.obligations)
    assert any("[V-M2-02] fell back from proved to not built" in line for line in fell_back)
