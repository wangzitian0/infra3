"""Regression tests for #340: reject extra or unfiltered docker/podman prune commands."""

from __future__ import annotations

import shutil
from pathlib import Path

from formal.engine import load_laws, load_priors
from formal.engine.paths import load_facts
from formal.model.extractors.breakers import (
    _find_unauthorized_prune_commands,
    extract_circuit_breaker_facts,
)
from formal.model.ir import build_repo_ir

ROOT = Path(__file__).resolve().parents[1]


def _copy_breaker_inputs(dst: Path) -> None:
    for rel in (
        "scripts/runtime_guards.sh",
        "scripts/watchdog_report.py",
        "hosts/common/runtime_guards.yml",
        "hosts/common/tasks.yml",
        "services/otlp/alert_runner.py",
        "services/otlp/compose.yaml",
        "services/homer/alerts.yaml",
    ):
        src = ROOT / rel
        if src.is_file():
            target = dst / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)


def test_issue340_main_has_zero_unauthorized_prune_commands() -> None:
    assert _find_unauthorized_prune_commands(ROOT) == []
    res = extract_circuit_breaker_facts(ROOT)
    assert res["storage_guard_ok"] is True


def test_issue340_extra_maintenance_script_fails_r023_check(tmp_path: Path) -> None:
    case = tmp_path / "case_extra"
    _copy_breaker_inputs(case)
    extra = case / "hosts" / "prod00" / "extra_maintenance.sh"
    extra.parent.mkdir(parents=True, exist_ok=True)
    extra.write_text("#!/usr/bin/env bash\ndocker system prune -af\n", encoding="utf-8")
    assert _find_unauthorized_prune_commands(case) == [
        "hosts/prod00/extra_maintenance.sh:2:unauthorized_prune"
    ]
    res = extract_circuit_breaker_facts(case)
    assert res["present"] is True
    assert res["storage_guard_ok"] is False
    assert any("hosts/prod00/extra_maintenance.sh:2:unauthorized_prune" in e for e in res["errors"])
    ir = build_repo_ir(load_facts(), load_priors(), load_laws(), root=case)
    assert ir.scalar_bindings.get("host_storage_guard_active") is False


def test_issue340_playbook_workflow_and_unfiltered_guard_fail(tmp_path: Path) -> None:
    # 1. Unfiltered prune inside a host playbook
    case_pb = tmp_path / "pb"
    _copy_breaker_inputs(case_pb)
    pb = case_pb / "hosts" / "prod00" / "playbook.yml"
    pb.parent.mkdir(parents=True, exist_ok=True)
    pb.write_text(
        "- name: bad\n  ansible.builtin.shell: docker image prune -af\n", encoding="utf-8"
    )
    errs_pb = _find_unauthorized_prune_commands(case_pb)
    assert errs_pb == ["hosts/prod00/playbook.yml:2:unauthorized_prune"]

    # 2. Unfiltered prune inside a workflow file
    case_wf = tmp_path / "wf"
    _copy_breaker_inputs(case_wf)
    wf = case_wf / ".github" / "workflows" / "ci.yml"
    wf.parent.mkdir(parents=True, exist_ok=True)
    wf.write_text("      - run: podman system prune -af\n", encoding="utf-8")
    errs_wf = _find_unauthorized_prune_commands(case_wf)
    assert errs_wf == [".github/workflows/ci.yml:1:unauthorized_prune"]

    # 3. Dropping --filter "until=72h" inside scripts/runtime_guards.sh
    case_rg = tmp_path / "rg"
    _copy_breaker_inputs(case_rg)
    rg = case_rg / "scripts" / "runtime_guards.sh"
    txt = rg.read_text(encoding="utf-8")
    needle = 'docker image prune -a -f --filter "until=72h"'
    assert needle in txt
    rg.write_text(txt.replace(needle, "docker image prune -a -f", 1), encoding="utf-8")
    errs_rg = _find_unauthorized_prune_commands(case_rg)
    assert any(
        e.startswith("scripts/runtime_guards.sh:") and "unfiltered_prune" in e for e in errs_rg
    )
