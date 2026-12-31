"""Contract tests for 4-stage formal unification (Z3 graph, RAM parity, causality, tofu JSON)."""

from __future__ import annotations

import ast
import copy
from pathlib import Path

import pytest

from formal.engine import (
    derive_l1_thresholds,
    load_confirmed_laws,
    load_laws,
    load_priors,
    load_proposals,
    load_ratchet,
    prove_laws,
    render_wiki,
    verify_repo,
    verify_stack_plan,
)
from formal.engine.paths import FACTS_PATH, REPO_ROOT, WIKI_PATH, load_facts
from formal.model.ir import build_repo_ir
from formal.model.ir_inventory import RepoIR, compute_ram_summary, extract_flows


@pytest.mark.proof
def test_dynamic_3hop_ssh_pivot_caught_by_z3_transitive_closure() -> None:
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    facts["machines"]["ubuntu103"] = {
        "tier": "bot_sandbox", "ip": "10.73.1.103", "cpu": 2, "ram_gb": 2,
        "min_ram_gb": 1, "balloon": True, "disk_gib": 20, "swap_gib": 2,
        "weight": 50, "keep": False, "follow": "main", "ipfilter": True, "boot_order": 5,
    }
    facts["machines"]["jump01"] = {
        "tier": "nonprod_app", "ip": "10.73.1.104", "cpu": 2, "ram_gb": 2,
        "min_ram_gb": 1, "balloon": True, "disk_gib": 20, "swap_gib": 2,
        "weight": 50, "keep": False, "follow": "main", "ipfilter": True, "boot_order": 5,
    }
    # 3-hop path: ubuntu103 -(22)-> jump01 -(22)-> ubuntu100 -(8200)-> dokploy00
    facts["flows"].extend([
        {"from": "ubuntu103", "to": "jump01", "ports": [22], "enabled": True},
        {"from": "jump01", "to": "ubuntu100", "ports": [22], "enabled": True},
    ])
    vr = verify_repo(facts, load_laws(), load_ratchet())
    r11 = [e for e in vr.hard_errors if e.startswith("R-011 ")]
    assert r11, f"expected Z3 TransitiveClosure to catch 3-hop pivot, got {vr.hard_errors}"
    assert "bot_no_ctrl_multihop" in r11[0]
    assert "ubuntu103->jump01" in r11[0] and "jump01->ubuntu100" in r11[0]


def test_total_min_ram_gb_parity_across_ssot_ir_and_z3() -> None:
    facts = load_facts(FACTS_PATH)
    ram = compute_ram_summary(facts)
    assert ram["host_ram_gb"] == 4
    assert ram["ops00_ram_gb"] == 16
    assert ram["pool_ram_budget_gb"] == 40
    assert ram["pool_floor_limit_gb"] == 26
    assert ram["pool_ceil_limit_gb"] == 53
    assert ram["pool_min_ram_gb"] == 26
    assert ram["pool_max_ram_gb"] == 39
    assert ram["guest_min_ram_gb"] == 42
    assert ram["total_min_ram_gb"] == 46
    ir = build_repo_ir(facts, load_priors(), load_laws())
    assert ir.scalar_bindings["host_reserved_ram_gb"] == 4
    assert ir.scalar_bindings["ops00_ram_gb"] == 16
    assert ir.scalar_bindings["pool_min_ram_gb"] == 26
    assert ir.scalar_bindings["pool_max_ram_gb"] == 39
    assert ir.scalar_bindings["guest_min_ram_gb"] == 42
    assert ir.scalar_bindings["total_min_ram_gb"] == 46
    assert ir.scalar_bindings["total_max_ram_gb"] == ram["total_max_ram_gb"]


@pytest.mark.proof
def test_all_survival_theorems_emit_deterministic_drop_witnesses() -> None:
    facts, priors, laws = load_facts(FACTS_PATH), load_priors(), load_laws()
    pr = prove_laws(laws, facts=facts, priors=priors)
    assert pr.consistent is True and pr.errors == []
    assert len(pr.theorem_proofs) == 8
    for tid, info in pr.theorem_proofs.items():
        assert info["proven"] is True, tid
        assert info["vacuous"] is False, tid
        assert info["dead_weight_laws"] == [], tid
        assert info["drop_witnesses"], f"{tid} missing drop-law counterexample witnesses"
    pages = render_wiki(load_confirmed_laws(), load_proposals(), load_ratchet(), priors=priors)
    for name, text in pages.items():
        assert (WIKI_PATH.parent / name).read_text(encoding="utf-8") == text, name
    assert {p.name for p in (WIKI_PATH.parent / "requirements").glob("*.md")} == {
        f"{law['id']}.md" for law in load_confirmed_laws()
    }
    assert "L0 -> L1 Derived Operational & Breaker Thresholds" in pages["Requirements.md"]
    assert derive_l1_thresholds(priors).cold_restore_hours == 24


def test_tofu_show_json_plan_hook_catches_violations_via_z3() -> None:
    bad_plan = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": 'proxmox_virtual_environment_vm.persistent["prod00"]',
                        "type": "proxmox_virtual_environment_vm",
                        "name": "persistent",
                        "index": "prod00",
                        "values": {
                            "name": "prod00",
                            "on_boot": False,
                            "protection": False,
                            "disk": [{"discard": "ignore"}],
                        },
                    }
                ]
            }
        },
        "resource_changes": [],
    }
    res = verify_stack_plan("stacks/00-foundation", bad_plan)
    assert res.status == "FAIL"
    assert any(e.startswith("R-019 [V-M2-10]:") for e in res.errors)
    assert any(e.startswith("R-021 [V-M2-02]:") for e in res.errors)
    assert any(e.startswith("R-026 [V-M2-02]:") for e in res.errors)


def test_stage0_hygiene_has_zero_formal_imports() -> None:
    rel = Path("lib") / "hygiene.py"
    tree = ast.parse((Path(REPO_ROOT) / rel).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in {"formal", "lib"}, (rel, node.module)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in {"formal", "lib"}, (rel, alias.name)
    assert not (Path(REPO_ROOT) / "formal" / "engine" / "hygiene.py").exists()


@pytest.mark.proof
def test_gate_audit_regression_guards(tmp_path: Path) -> None:
    facts, priors, laws, ratchet = (
        load_facts(FACTS_PATH),
        load_priors(),
        load_laws(),
        load_ratchet(),
    )
    # 1. Raw non-LAN IP/CIDR and disabled unknown destinations fail closed in R-011.
    for idx, extra_flow in enumerate(
        (
            {"from": "ubuntu102", "to": "10.73.1.40", "ports": [5432], "enabled": True},
            {"from": "ubuntu102", "to": "10.73.1.0/24", "ports": [5432], "enabled": True},
            {"from": "ubuntu102", "to": "ghost_vm", "ports": [22], "enabled": False},
        )
    ):
        bad_f = copy.deepcopy(facts)
        bad_f["flows"].append(extra_flow)
        ir_f = RepoIR(facts=bad_f, priors=priors)
        extract_flows(ir_f)
        assert ir_f.extraction_errors.get(("R-011", "V-M2-01")), extra_flow
        if idx == 0:
            vr_f = verify_repo(bad_f, laws, ratchet)
            assert any(e.startswith("R-011 ") for e in vr_f.hard_errors), extra_flow

    # 2. Orthogonal Z3 bounds: elastic balloon (R-026), TS max nodes (R-004/R-024),
    # and VPS restore-drill floor (R-026).
    no_bal = copy.deepcopy(facts)
    no_bal["machines"]["ubuntu100"]["balloon"] = False
    bad_p = copy.deepcopy(priors)
    bad_p["vendor_and_platform_priors"]["tailscale_free_plan"]["max_rescue_mgmt_nodes"] = 10
    bad_p["vendor_and_platform_priors"]["proxmox_memory_and_lvm_thin"][
        "vps_min_restore_drills_before_wipe"
    ] = 1
    vr_combo = verify_repo(no_bal, laws, ratchet, priors=bad_p)
    assert any(
        e.startswith("R-026 ") and "burst_balloon_enabled" in e for e in vr_combo.hard_errors
    )
    assert any(e.startswith("R-004 ") and "ts_max_nodes_le_3" in e for e in vr_combo.hard_errors)
    assert any(e.startswith("R-024 ") and "ts_max_nodes_le_3" in e for e in vr_combo.hard_errors)
    assert any(
        e.startswith("R-026 ") and "vps_min_restore_drills_ge_2" in e for e in vr_combo.hard_errors
    )

    # 3. R-023 clamps thin_pool_max_pct against priors.yaml even if facts.yaml raises ratio.
    high_ratio = copy.deepcopy(facts)
    high_ratio["capacity"]["thin_pool_max_ratio"] = 0.99
    (tmp_path / "scripts").mkdir()
    src_sh = Path(REPO_ROOT) / "scripts" / "ansible_pull_run.sh"
    (tmp_path / "scripts" / "ansible_pull_run.sh").write_bytes(src_sh.read_bytes())
    (tmp_path / "scripts" / "halt.env").write_text("STORAGE_HALT_PCT=95\n", encoding="utf-8")
    vr_t = verify_repo(high_ratio, laws, ratchet, root=tmp_path)
    assert any(
        e.startswith("R-023 ") and "storage_halt_le_thin_max" in e for e in vr_t.hard_errors
    )


def test_ssot_sparse_checkout_standalone_import(tmp_path: Path) -> None:
    """scripts/ansible_pull_run.sh checks out only facts.yaml, lib/__init__.py, lib/ssot.py."""
    import shutil
    import subprocess
    import sys

    iso = tmp_path / "sparse"
    (iso / "lib").mkdir(parents=True)
    for rel in ("facts.yaml", "lib/__init__.py", "lib/ssot.py"):
        shutil.copy2(Path(REPO_ROOT) / rel, iso / rel)

    strip_editable = (
        "import sys; from pathlib import Path; "
        "sys.meta_path = [m for m in sys.meta_path if 'editable' not in repr(m).lower()]; "
        "sys.path = [sys.argv[1], *[p for p in sys.path "
        "if p and 'editable' not in p.lower() and not (Path(p) / 'formal' / 'engine').is_dir()]]; "
        "sys.path_importer_cache.clear(); "
    )

    ok_proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            strip_editable
            + "import lib.ssot; "
            "assert Path(lib.ssot.__file__).resolve() == "
            "(Path(sys.argv[1]) / 'lib' / 'ssot.py').resolve(); "
            "from lib.ssot import FOLLOW_MAIN_TIERS, load_facts; "
            "assert 'nonprod_app' in FOLLOW_MAIN_TIERS; "
            "assert load_facts(Path(sys.argv[1]) / 'facts.yaml')['machines']",
            str(iso),
        ],
        capture_output=True,
        text=True,
    )
    assert ok_proc.returncode == 0, ok_proc.stderr

    # Negative check: any internal formal.engine import breaks the 3-file sparse checkout.
    bad_ssot = iso / "lib" / "ssot.py"
    bad_ssot.write_text(
        bad_ssot.read_text(encoding="utf-8") + "\nfrom formal.engine import paths\n",
        encoding="utf-8",
    )
    bad_proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            strip_editable + "from lib.ssot import FOLLOW_MAIN_TIERS",
            str(iso),
        ],
        capture_output=True,
        text=True,
    )
    assert bad_proc.returncode != 0
    assert "ModuleNotFoundError" in bad_proc.stderr
