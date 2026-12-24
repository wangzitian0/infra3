"""Tests for Batch 3 formal laws (R-002, R-019, R-021, R-023, R-024) and Gate B checks."""

from __future__ import annotations

import copy
from pathlib import Path

from lib.formal import (
    check_laws,
    check_repo,
    compute_impact,
    load_laws,
    load_priors,
    load_ratchet,
    validate_priors,
)
from lib.names import FACTS_PATH, load_facts

_CO_PATH = Path(__file__).resolve().parents[1] / ".github" / "CODEOWNERS"


def _copy_base_tree(tmp_path: Path) -> Path:
    (tmp_path / "scripts").mkdir()
    src_script = Path(__file__).resolve().parents[1] / "scripts" / "ansible_pull_run.sh"
    (tmp_path / "scripts" / "ansible_pull_run.sh").write_bytes(src_script.read_bytes())
    return tmp_path


def test_batch3_priors_cross_field_validation() -> None:
    priors = load_priors()
    assert validate_priors(priors) == []
    rev = priors["vendor_and_platform_priors"]["reversion_worm_and_circuit_breakers"]
    int_keys = [k for k in rev if k != "sources"]
    assert len(int_keys) == 19

    # Storage warn >= halt fails.
    bad_warn = copy.deepcopy(priors)
    bad_warn["vendor_and_platform_priors"]["reversion_worm_and_circuit_breakers"][
        "storage_warn_pct"
    ] = 85
    assert any("storage_warn_pct" in e for e in validate_priors(bad_warn))

    # Storage halt > thin_pool_max_pct fails.
    bad_halt = copy.deepcopy(priors)
    bad_halt["vendor_and_platform_priors"]["reversion_worm_and_circuit_breakers"][
        "storage_halt_crawl_pct"
    ] = 90
    assert any("storage_halt_crawl_pct" in e for e in validate_priors(bad_halt))

    # prod_rpo > cold_restore fails.
    bad_rpo = copy.deepcopy(priors)
    bad_rpo["vendor_and_platform_priors"]["reversion_worm_and_circuit_breakers"][
        "prod_rpo_max_hours"
    ] = 30
    assert any("prod_rpo_max_hours" in e for e in validate_priors(bad_rpo))

    # prod_rpo >= daily_backup_alert fails.
    bad_daily = copy.deepcopy(priors)
    bad_daily["vendor_and_platform_priors"]["reversion_worm_and_circuit_breakers"][
        "daily_backup_alert_max_hours"
    ] = 24
    assert any("daily_backup_alert_max_hours" in e for e in validate_priors(bad_daily))

    # WORM retention too short compared to weekly alert fails.
    bad_worm = copy.deepcopy(priors)
    bad_worm["vendor_and_platform_priors"]["reversion_worm_and_circuit_breakers"][
        "worm_retention_min_days"
    ] = 7
    assert any("worm_retention_min_days" in e for e in validate_priors(bad_worm))


def test_batch3_fault_theorems_are_load_bearing_and_impact_closed() -> None:
    laws = load_laws()
    facts = load_facts(FACTS_PATH)
    priors = load_priors()
    ga = check_laws(laws, facts=facts, priors=priors)
    assert ga.consistent is True
    assert ga.errors == []

    for tid in (
        "F-R021-RANSOMWARE-AND-UNMOUNTED-BACKUP-SURVIVAL",
        "F-R002-R023-BOT-PROMPT-INJECTION-CONTAINED",
        "F-R013-R019-POWER-CUT-SLOW-ONT-ZERO-TOUCH-BOOT",
    ):
        info = ga.fault_proofs[tid]
        assert info["proven"] is True
        assert info["vacuous"] is False
        assert info["dead_weight_laws"] == []

    r_d, m_d, v_d = compute_impact(laws, "R-002")
    assert r_d == ["R-002", "R-023"]
    assert "MOD-07" in m_d
    assert "V-M2-08" in v_d and "V-M2-09" in v_d


def test_batch3_live_repo_gate_b_passes_and_pending_states() -> None:
    facts = load_facts(FACTS_PATH)
    laws = load_laws()
    ratchet = load_ratchet()
    gb = check_repo(facts, laws, ratchet)
    assert gb.hard_errors == []
    for lid in ("R-002", "R-019", "R-021", "R-023", "R-024"):
        assert any(m.startswith(f"{lid} ") for m in gb.passed_checks), f"{lid} missing PASS"
    assert any(m.startswith("R-002 [V-M2-07]:") for m in gb.pending_findings)
    assert any(m.startswith("R-019 [V-M2-10]:") for m in gb.pending_findings)
    assert any(m.startswith("R-021 [V-M2-02]:") for m in gb.pending_findings)


def test_r002_and_r023_reject_weakened_priors() -> None:
    facts = load_facts(FACTS_PATH)
    laws = load_laws()
    ratchet = load_ratchet()

    bad_rb = copy.deepcopy(load_priors())
    bad_rb["vendor_and_platform_priors"]["reversion_worm_and_circuit_breakers"][
        "bot_snapshot_rollback_max_sec"
    ] = 30
    gb_rb = check_repo(facts, laws, ratchet, priors=bad_rb)
    assert any(e.startswith("R-002 ") for e in gb_rb.hard_errors)

    bad_br = copy.deepcopy(load_priors())
    bad_br["vendor_and_platform_priors"]["reversion_worm_and_circuit_breakers"][
        "same_error_retry_breaker_limit"
    ] = 5
    gb_br = check_repo(facts, laws, ratchet, priors=bad_br)
    assert any(e.startswith("R-023 ") for e in gb_br.hard_errors)


def test_r019_and_r021_catch_inverted_boot_order_and_keep_flags() -> None:
    laws = load_laws()
    ratchet = load_ratchet()

    bad_bo = copy.deepcopy(load_facts(FACTS_PATH))
    bad_bo["machines"]["gateway00"]["boot_order"] = 3
    bad_bo["machines"]["dokploy00"]["boot_order"] = 2
    gb_bo = check_repo(bad_bo, laws, ratchet)
    assert any(e.startswith("R-019 ") and "boot_order" in e for e in gb_bo.hard_errors)

    bad_keep = copy.deepcopy(load_facts(FACTS_PATH))
    bad_keep["machines"]["prod00"]["keep"] = False
    bad_keep["machines"]["ubuntu102"]["keep"] = True
    gb_keep = check_repo(bad_keep, laws, ratchet)
    assert any(e.startswith("R-021 ") and "prod00" in e for e in gb_keep.hard_errors)
    assert any(e.startswith("R-021 ") and "ubuntu102" in e for e in gb_keep.hard_errors)

    bad_bkp = copy.deepcopy(load_facts(FACTS_PATH))
    bad_bkp["capacity"]["host_backup_disk_gib"] = 100
    gb_bkp = check_repo(bad_bkp, laws, ratchet)
    assert any(e.startswith("R-021 ") and "host_backup_disk_gib" in e for e in gb_bkp.hard_errors)


def test_r021_rejects_old_rustfs_and_legacy_overlay_driver(tmp_path: Path) -> None:
    root = _copy_base_tree(tmp_path)
    svc = root / "services" / "rustfs"
    svc.mkdir(parents=True)
    (svc / "compose.yaml").write_text(
        "services:\n  rustfs:\n    image: rustfs/rustfs:1.0.6\n",
        encoding="utf-8",
    )
    host_cfg = root / "hosts" / "data00"
    host_cfg.mkdir(parents=True)
    (host_cfg / "daemon.json").write_text(
        '{"storage-driver": "overlay"}\n',
        encoding="utf-8",
    )
    gb = check_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet(), root=root)
    assert any(e.startswith("R-021 ") and "rustfs" in e for e in gb.hard_errors)
    assert any(e.startswith("R-021 ") and "overlay" in e for e in gb.hard_errors)

    # Modern rustfs 1.0.7 and overlay2 pass.
    (svc / "compose.yaml").write_text(
        "services:\n  rustfs:\n    image: rustfs/rustfs:1.0.7\n",
        encoding="utf-8",
    )
    (host_cfg / "daemon.json").write_text(
        '{"storage-driver": "overlay2"}\n',
        encoding="utf-8",
    )
    gb_ok = check_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet(), root=root)
    assert not any(e.startswith("R-021 ") for e in gb_ok.hard_errors)


def test_r019_and_r021_tf_checks_compatible_with_pr29_and_catch_bypass(tmp_path: Path) -> None:
    root = _copy_base_tree(tmp_path)
    tf_dir = root / "stacks" / "00-foundation"
    tf_dir.mkdir(parents=True)
    vms_tf = tf_dir / "vms.tf"
    vms_tf.write_text(
        """
resource "proxmox_virtual_environment_vm" "persistent" {
  on_boot    = true
  protection = true
  disk {
    discard = "on"
  }
  lifecycle {
    prevent_destroy = true
  }
}
resource "proxmox_virtual_environment_vm" "disposable" {
  on_boot    = true
  protection = false
  disk {
    discard = "on"
  }
}
""",
        encoding="utf-8",
    )
    gb_ok = check_repo(
        load_facts(FACTS_PATH),
        load_laws(),
        load_ratchet(),
        codeowners_path=_CO_PATH,
        root=root,
    )
    assert any(m.startswith("R-019 [V-M2-10]:") for m in gb_ok.passed_checks)
    assert any(m.startswith("R-021 [V-M2-02]:") for m in gb_ok.passed_checks)

    # Commented-out protection=true with real protection=false must FAIL.
    vms_tf.write_text(
        """
resource "proxmox_virtual_environment_vm" "persistent" {
  # on_boot = true
  # protection = true
  on_boot    = false
  protection = false
  disk {
    discard = "on"
  }
  lifecycle {
    prevent_destroy = false
  }
}
""",
        encoding="utf-8",
    )
    gb_bad = check_repo(
        load_facts(FACTS_PATH),
        load_laws(),
        load_ratchet(),
        codeowners_path=_CO_PATH,
        root=root,
    )
    assert any(e.startswith("R-019 [V-M2-10]:") for e in gb_bad.hard_errors)
    assert any(e.startswith("R-021 [V-M2-02]:") for e in gb_bad.hard_errors)


def test_r024_allows_tailscale_purge_and_blocks_install_or_enable(tmp_path: Path) -> None:
    root = _copy_base_tree(tmp_path)
    bot_dir = root / "hosts" / "ubuntu102"
    bot_dir.mkdir(parents=True)
    pb = bot_dir / "playbook.yml"

    # Matches PR #29: explicit purge (state: absent) MUST PASS.
    pb.write_text(
        """
- name: bot_os
  hosts: localhost
  tasks:
    - name: Unconditionally purge Tailscale from bot_os sandbox (R-024)
      ansible.builtin.apt:
        name: tailscale
        state: absent
        purge: true
""",
        encoding="utf-8",
    )
    gb_ok = check_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet(), root=root)
    assert any(m.startswith("R-024 [V-M2-02]:") for m in gb_ok.passed_checks)

    # Installing or enabling tailscaled via YAML or shell script MUST FAIL.
    pb.write_text(
        """
- name: bot_os
  hosts: localhost
  tasks:
    - name: Install Tailscale
      ansible.builtin.apt:
        name: tailscale
        state: present
    - name: Enable tailscaled
      ansible.builtin.systemd:
        name: tailscaled
        enabled: true
""",
        encoding="utf-8",
    )
    (root / "scripts" / "bootstrap_bot_os.sh").write_text(
        "#!/usr/bin/env bash\n# apt install tailscale\napt-get install -y tailscale\n",
        encoding="utf-8",
    )
    gb_bad = check_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet(), root=root)
    assert any(
        e.startswith("R-024 [V-M2-02]:")
        and "playbook.yml" in e
        and "bootstrap_bot_os.sh" in e
        for e in gb_bad.hard_errors
    )
