"""Tests for Batch 3 four-layer formal derivation (L0 facts -> L1 axioms -> L2 code -> L3 alert)."""

from __future__ import annotations

import copy
from pathlib import Path

import z3

from lib.formal import (
    PREDICATES,
    build_world,
    check_laws,
    check_repo,
    compute_impact,
    domain_axioms,
    load_laws,
    load_priors,
    load_ratchet,
    validate_priors,
)
from lib.formal.domains._parsers import (
    extract_code_and_alert_facts,
    shell_installs_tailscale,
)
from lib.formal.priors import (
    derive_retry_breaker_k,
    derived_min_backup_disk_gib,
    derived_operation_bound_sec,
    parse_strict_semver,
    version_in_capability_interval,
)
from lib.names import FACTS_PATH, load_facts

_CO_PATH = Path(__file__).resolve().parents[1] / ".github" / "CODEOWNERS"


def _copy_base_tree(tmp_path: Path) -> Path:
    (tmp_path / "scripts").mkdir()
    src_script = Path(__file__).resolve().parents[1] / "scripts" / "ansible_pull_run.sh"
    (tmp_path / "scripts" / "ansible_pull_run.sh").write_bytes(src_script.read_bytes())
    return tmp_path


def test_l0_facts_and_l1_derivations_validate_and_couple_to_r003() -> None:
    priors = load_priors()
    assert validate_priors(priors) == []
    assert "reversion_worm_and_circuit_breakers" not in priors["vendor_and_platform_priors"]

    ops = priors["measured_baselines"]["operations"]
    assert derived_operation_bound_sec(ops["lvm_thin_snapshot_rollback"]) == 9
    assert derived_operation_bound_sec(ops["staging_clean_seed_reset"]) == 180
    assert derived_operation_bound_sec(ops["ont_optical_cold_sync"]) == 120
    assert derived_operation_bound_sec(ops["human_async_interception"]) == 600
    assert derived_operation_bound_sec(ops["cold_host_rebuild_restore"]) == 86400

    glitch = priors["measured_baselines"]["statistical_breakers"]["transient_api_glitch"]
    assert derive_retry_breaker_k(glitch) == 3
    footprint = priors["measured_baselines"]["backup_staging_footprint"]
    assert derived_min_backup_disk_gib(footprint) == 200

    # Drift in cold_host_rebuild_restore breaks coupling with R-003 nvme_ssd_failure_restore.
    bad_cold = copy.deepcopy(priors)
    bad_cold["measured_baselines"]["operations"]["cold_host_rebuild_restore"][
        "observed_override_sec"
    ] = 21600  # 21600 * 2 = 43200s = 12h != 24 c_hr
    assert any("nvme_ssd_failure_restore" in e for e in validate_priors(bad_cold))

    # Operation bound exceeding sync wait ceiling fails.
    bad_ceil = copy.deepcopy(priors)
    bad_ceil["measured_baselines"]["operations"]["lvm_thin_snapshot_rollback"][
        "observed_override_sec"
    ] = 6  # 6 * 3 = 18s > 15s
    assert any("exceeds ceiling" in e for e in validate_priors(bad_ceil))

    # Zero jitter margin and conflicting driver capability fail.
    bad_jit = copy.deepcopy(priors)
    bad_jit["measured_baselines"]["operations"]["lvm_thin_snapshot_rollback"][
        "jitter_multiplier"
    ] = 1
    assert any("jitter_multiplier >= 2" in e for e in validate_priors(bad_jit))

    bad_drv = copy.deepcopy(priors)
    bad_drv["component_capabilities"]["docker_overlay2_cgroupv2_xfs"][
        "required_driver"
    ] = "overlay"
    assert any("forbidden_drivers" in e for e in validate_priors(bad_drv))

    # Unachievable false-trip rate within cost amplification cap fails.
    bad_glitch = copy.deepcopy(priors)
    bad_glitch["measured_baselines"]["statistical_breakers"]["transient_api_glitch"][
        "single_fault_prob_pct"
    ] = 50
    assert any("no retry count" in e for e in validate_priors(bad_glitch))


def test_topology_rpo_and_capability_compensation_axioms() -> None:
    priors = load_priors()
    facts = load_facts(FACTS_PATH)

    # Non-diurnal-reproducible workload forces synchronous replication (RPO=0).
    w = build_world("topo_")
    s = z3.Solver()
    s.add(
        *domain_axioms(w, facts=facts, priors=priors),
        w.reject_wan_write_coupling == z3.BoolVal(True),
        w.prod_data_reproducible_in_diurnal_cycle == z3.BoolVal(False),
    )
    assert s.check() == z3.sat
    m = s.model()
    assert z3.is_true(m.evaluate(w.prod_uses_sync_replication))
    assert m.evaluate(w.prod_derived_rpo_hours).as_long() == 0

    # Diurnal-reproducible workload with reject_wan_write_coupling picks batch (RPO=period).
    w2 = build_world("topo2_")
    s2 = z3.Solver()
    s2.add(
        *domain_axioms(w2, facts=facts, priors=priors),
        w2.reject_wan_write_coupling == z3.BoolVal(True),
        w2.prod_data_reproducible_in_diurnal_cycle == z3.BoolVal(True),
        w2.code_prod_backup_period_hours == 24,
    )
    assert s2.check() == z3.sat
    m2 = s2.model()
    assert z3.is_false(m2.evaluate(w2.prod_uses_sync_replication))
    assert m2.evaluate(w2.prod_derived_rpo_hours).as_long() == 24

    # Missing native CF header capability in dokploy_tf_provider forces TCP tunnel forwarder.
    w3 = build_world("cap_")
    s3 = z3.Solver()
    s3.add(
        *domain_axioms(w3, facts=facts, priors=priors),
        PREDICATES["r021_worm_backup_protection"](w3),
        z3.Not(w3.deploy_uses_cf_tcp_tunnel_forwarder),
    )
    assert s3.check() == z3.unsat

    rustfs_cap = priors["component_capabilities"]["rustfs_strict_full_disk_safety"]
    assert version_in_capability_interval("1.0.7", rustfs_cap) is True
    assert version_in_capability_interval("1.9.2", rustfs_cap) is True
    assert version_in_capability_interval("1.0.6", rustfs_cap) is False
    assert version_in_capability_interval("2.0.0", rustfs_cap) is False
    assert version_in_capability_interval("1.0.7-rc.1", rustfs_cap) is False
    assert version_in_capability_interval("latest", rustfs_cap) is False


def test_batch3_fault_theorems_and_live_repo_pending_states() -> None:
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

    gb = check_repo(facts, laws, load_ratchet())
    assert gb.hard_errors == []
    for lid in ("R-002", "R-019", "R-021", "R-023", "R-024"):
        assert any(m.startswith(f"{lid} ") for m in gb.passed_checks), f"{lid} missing PASS"
    assert any(m.startswith("R-002 [V-M2-07]:") for m in gb.pending_findings)
    assert any(m.startswith("R-019 [V-M2-10]:") for m in gb.passed_checks)
    assert any(m.startswith("R-021 [V-M2-02]:") for m in gb.passed_checks)
    assert any(m.startswith("R-021 [V-M3-03]:") for m in gb.pending_findings)
    assert any(m.startswith("R-023 [V-M2-09]:") for m in gb.pending_findings)


def test_code_vs_alert_separation_transitions_pending_to_pass_and_catches_inversions(
    tmp_path: Path,
) -> None:
    root = _copy_base_tree(tmp_path)
    facts = load_facts(FACTS_PATH)
    laws = load_laws()
    ratchet = load_ratchet()

    code_cfg = root / "scripts" / "backup_and_crawl.sh"
    alert_dir = root / "services" / "homer"
    alert_dir.mkdir(parents=True)
    alert_cfg = alert_dir / "alerts.yaml"

    # Valid separation: code constants in scripts/, alert thresholds in services/homer/.
    code_cfg.write_text(
        "#!/usr/bin/env bash\n"
        "STORAGE_HALT_PCT=85\n"
        "MAX_DAILY_INGEST_GROWTH_PCT=5\n"
        "RETRY_BREAKER_LIMIT=3\n"
        "EGRESS_RECALL_DELAY_SEC=600\n"
        "PROD_BACKUP_INTERVAL_HOURS=24\n"
        "PROD_BACKUP_MAX_RUN_HOURS=2\n"
        "NONPROD_BACKUP_INTERVAL_HOURS=168\n"
        "NONPROD_BACKUP_MAX_RUN_HOURS=4\n"
        "AUTO_INTEGRITY_VERIFY_HOURS=168\n",
        encoding="utf-8",
    )
    alert_cfg.write_text(
        "STORAGE_WARN_PCT: 75\n"
        "OPERATOR_REACTION_DAYS: 2\n"
        "ERROR_PAGE_THRESHOLD: 3\n"
        "DAILY_BACKUP_STALE_ALERT_HOURS: 36\n"
        "WEEKLY_BACKUP_STALE_ALERT_HOURS: 192\n"
        "WORM_RETENTION_DAYS: 30\n",
        encoding="utf-8",
    )
    gb_ok = check_repo(facts, laws, ratchet, codeowners_path=_CO_PATH, root=root)
    assert any(m.startswith("R-021 [V-M3-03]:") for m in gb_ok.passed_checks)
    assert any(
        m.startswith("R-023 [V-M2-09]:") and "respect code facts" in m
        for m in gb_ok.passed_checks
    )

    # Dead alert (halt=70 < warn=75), retry spam (page=1 < retry=3), flap (daily=24), short WORM.
    code_cfg.write_text(
        "#!/usr/bin/env bash\n"
        "STORAGE_HALT_PCT=70\n"
        "MAX_DAILY_INGEST_GROWTH_PCT=5\n"
        "RETRY_BREAKER_LIMIT=3\n"
        "EGRESS_RECALL_DELAY_SEC=600\n"
        "PROD_BACKUP_INTERVAL_HOURS=24\n"
        "PROD_BACKUP_MAX_RUN_HOURS=2\n"
        "NONPROD_BACKUP_INTERVAL_HOURS=168\n"
        "NONPROD_BACKUP_MAX_RUN_HOURS=4\n"
        "AUTO_INTEGRITY_VERIFY_HOURS=168\n",
        encoding="utf-8",
    )
    alert_cfg.write_text(
        "STORAGE_WARN_PCT: 75\n"
        "OPERATOR_REACTION_DAYS: 2\n"
        "ERROR_PAGE_THRESHOLD: 1\n"
        "DAILY_BACKUP_STALE_ALERT_HOURS: 24\n"
        "WEEKLY_BACKUP_STALE_ALERT_HOURS: 192\n"
        "WORM_RETENTION_DAYS: 7\n",
        encoding="utf-8",
    )
    gb_bad = check_repo(facts, laws, ratchet, codeowners_path=_CO_PATH, root=root)
    assert any(e.startswith("R-021 [V-M3-03]:") for e in gb_bad.hard_errors)
    assert any(e.startswith("R-023 [V-M2-09]:") for e in gb_bad.hard_errors)

    # Shadowing duplicate key, negative value, and mixed-role leakage all FAIL (never PENDING).
    (root / "scripts" / "zz_bad.env").write_text("STORAGE_HALT_PCT=99\n", encoding="utf-8")
    gb_dup = check_repo(facts, laws, ratchet, codeowners_path=_CO_PATH, root=root)
    assert any("conflicting" in e for e in gb_dup.hard_errors)
    (root / "scripts" / "zz_bad.env").unlink()

    code_cfg.write_text("EGRESS_RECALL_DELAY_SEC=-10\n", encoding="utf-8")
    alert_cfg.write_text("", encoding="utf-8")
    gb_neg = check_repo(facts, laws, ratchet, codeowners_path=_CO_PATH, root=root)
    assert any(
        e.startswith("R-023 [V-M2-09]:") and "non-positive" in e for e in gb_neg.hard_errors
    )

    code_cfg.write_text("STORAGE_WARN_PCT=75\n", encoding="utf-8")
    gb_mix = check_repo(facts, laws, ratchet, codeowners_path=_CO_PATH, root=root)
    assert any("alert keys inside code path" in e for e in gb_mix.hard_errors)


def test_r021_capability_interval_ignores_urls_and_volumes(tmp_path: Path) -> None:
    root = _copy_base_tree(tmp_path)
    svc = root / "services" / "rustfs"
    svc.mkdir(parents=True)
    compose = svc / "compose.yaml"

    # Non-image URLs and volume mounts MUST NOT false-positive.
    compose.write_text(
        "services:\n"
        "  rustfs:\n"
        "    image: rustfs/rustfs:1.0.7\n"
        "    environment:\n"
        "      S3_ENDPOINT: http://rustfs:9000\n"
        "    volumes:\n"
        '      - "rustfs:/data"\n',
        encoding="utf-8",
    )
    host_cfg = root / "hosts" / "data00"
    host_cfg.mkdir(parents=True)
    (host_cfg / "daemon.json").write_text('{"storage-driver": "overlay2"}\n', encoding="utf-8")
    gb_ok = check_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet(), root=root)
    assert not any(e.startswith("R-021 ") for e in gb_ok.hard_errors)

    for bad_img in (
        "rustfs/rustfs:1.0.6",
        "rustfs/rustfs:2.0.0",
        "rustfs/rustfs:1.0.7-rc.1",
        "rustfs/rustfs:latest",
        "ghcr.io:443/rustfs:1.0.6",
    ):
        compose.write_text(f"services:\n  rustfs:\n    image: {bad_img}\n", encoding="utf-8")
        gb_bad = check_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet(), root=root)
        assert any("rustfs_outside_interval" in e for e in gb_bad.hard_errors)

    (host_cfg / "daemon.json").write_text('{"storage-driver": "overlay"}\n', encoding="utf-8")
    gb_drv = check_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet(), root=root)
    assert any("forbidden_docker_storage_driver" in e for e in gb_drv.hard_errors)


def test_r019_r021_r024_pr29_compat_and_bypass_resistance(tmp_path: Path) -> None:
    facts = load_facts(FACTS_PATH)
    laws = load_laws()
    ratchet = load_ratchet()
    root = _copy_base_tree(tmp_path)

    # Inverted boot_order and bad keep flags fail.
    bad_bo = copy.deepcopy(facts)
    bad_bo["machines"]["gateway00"]["boot_order"] = 3
    bad_bo["machines"]["dokploy00"]["boot_order"] = 2
    assert any(
        e.startswith("R-019 ") for e in check_repo(bad_bo, laws, ratchet, root=root).hard_errors
    )
    bad_keep = copy.deepcopy(facts)
    bad_keep["machines"]["prod00"]["keep"] = False
    assert any(
        e.startswith("R-021 ") for e in check_repo(bad_keep, laws, ratchet, root=root).hard_errors
    )

    # PR #29 style vms.tf and Tailscale purge pass cleanly.
    tf_dir = root / "stacks" / "00-foundation"
    tf_dir.mkdir(parents=True)
    vms_tf = tf_dir / "vms.tf"
    vms_tf.write_text(
        """
resource "proxmox_virtual_environment_vm" "persistent" {
  on_boot    = true
  protection = true
  disk { discard = "on" }
  lifecycle { prevent_destroy = true }
}
resource "proxmox_virtual_environment_vm" "disposable" {
  on_boot    = true
  protection = false
  disk { discard = "on" }
}
""",
        encoding="utf-8",
    )
    bot_dir = root / "hosts" / "ubuntu102"
    bot_dir.mkdir(parents=True)
    (bot_dir / "playbook.yml").write_text(
        """
- hosts: localhost
  tasks:
    - ansible.builtin.apt:
        name: tailscale
        state: absent
        purge: true
    - ansible.builtin.shell: apt-get purge -y tailscaled && systemctl disable tailscaled
""",
        encoding="utf-8",
    )
    gb_pr29 = check_repo(facts, laws, ratchet, codeowners_path=_CO_PATH, root=root)
    assert any(m.startswith("R-019 [V-M2-10]:") for m in gb_pr29.passed_checks)
    assert any(m.startswith("R-021 [V-M2-02]:") for m in gb_pr29.passed_checks)
    assert any(m.startswith("R-024 [V-M2-02]:") for m in gb_pr29.passed_checks)

    # Spoofed HCL string literals and new-host with_list Tailscale install fail.
    vms_tf.write_text(
        """
resource "proxmox_virtual_environment_vm" "prod_extra" {
  description = "on_boot = true protection = true prevent_destroy = true"
  on_boot     = false
  protection  = false
  disk { discard = "on" }
  lifecycle { prevent_destroy = false }
}
""",
        encoding="utf-8",
    )
    vm_dir = root / "hosts" / "ubuntu103"
    vm_dir.mkdir(parents=True)
    (vm_dir / "playbook.yml").write_text(
        """
- hosts: localhost
  tasks:
    - ansible.builtin.apt:
        name: "{{ item }}"
        state: present
      with_list: [curl, tailscale]
    - ansible.builtin.raw: dpkg --install tailscale.deb
    - ansible.builtin.shell: nohup tailscaled &
""",
        encoding="utf-8",
    )
    gb_bad = check_repo(facts, laws, ratchet, codeowners_path=_CO_PATH, root=root)
    assert any(e.startswith("R-019 [V-M2-10]:") for e in gb_bad.hard_errors)
    assert any(e.startswith("R-021 [V-M2-02]:") for e in gb_bad.hard_errors)
    assert any(
        e.startswith("R-024 [V-M2-02]:") and "ubuntu103/playbook.yml" in e
        for e in gb_bad.hard_errors
    )


def test_parser_ast_and_strict_kv_regressions(tmp_path: Path) -> None:
    for snippet in (
        "if true; then tailscale up; fi",
        "echo $(tailscale up)",
        "sudo -u root tailscale up",
        "systemctl --now enable tailscaled",
        'bash -o pipefail -lc "tailscaled"',
        'bash -euo pipefail -c "tailscaled --state=/tmp/ts"',
        'env -S "tailscale up"',
        "case $x in a) ;; esac; tailscale up",
        "case $x in\n  a) tailscale up ;;\nesac\n",
    ):
        assert shell_installs_tailscale(snippet), f"missed tailscale in {snippet!r}"
    assert not shell_installs_tailscale("command -v tailscaled")

    assert parse_strict_semver("1.0.7+build.1") is None
    assert parse_strict_semver("V1.0.7") is None
    assert parse_strict_semver("v1.0.7") == (1, 0, 7)

    (tmp_path / "scripts").mkdir()
    (tmp_path / "services" / "app").mkdir(parents=True)
    (tmp_path / "scripts" / "a.py").write_text("STORAGE_HALT_PCT = 99\n", encoding="utf-8")
    (tmp_path / "scripts" / "b.toml").write_text(
        "MAX_DAILY_INGEST_GROWTH_PCT = 10\n", encoding="utf-8"
    )
    (tmp_path / "scripts" / "c.sh").write_text(
        'STORAGE_HALT_PCT=99; echo "a # b"\n', encoding="utf-8"
    )
    (tmp_path / "services" / "app" / ".env").write_text(
        "RETRY_BREAKER_LIMIT=5#inline\n", encoding="utf-8"
    )
    (tmp_path / "services" / "app" / "compose.yml").write_text(
        "services:\n  s:\n    env:\n      STORAGE_HALT_PCT: 99\n"
        "    environment:\n      - EGRESS_RECALL_DELAY_SEC=600\n",
        encoding="utf-8",
    )
    cf, _af, errs = extract_code_and_alert_facts(tmp_path)
    assert cf["STORAGE_HALT_PCT"] == 99
    assert cf["MAX_DAILY_INGEST_GROWTH_PCT"] == 10
    assert cf["RETRY_BREAKER_LIMIT"] == 5
    assert cf["EGRESS_RECALL_DELAY_SEC"] == 600
    assert errs == []

    # Duplicate conflicting keys, unhashable keys, and invalid YAML/JSON fail closed.
    bad = tmp_path / "dup"
    (bad / "services").mkdir(parents=True)
    (bad / "services" / "dup.yml").write_text(
        "STORAGE_HALT_PCT: 80\nSTORAGE_HALT_PCT: 95\n", encoding="utf-8"
    )
    (bad / "services" / "dup.json").write_text(
        '{"STORAGE_HALT_PCT": 80, "STORAGE_HALT_PCT": 95}\n', encoding="utf-8"
    )
    (bad / "services" / "unhashable.yml").write_text("[a, b]: 1\n", encoding="utf-8")
    (bad / "services" / "broken.yml").write_text("a: [1, 2\n", encoding="utf-8")
    (bad / "services" / "broken.json").write_text("{bad\n", encoding="utf-8")
    _cf2, _af2, berrs = extract_code_and_alert_facts(bad)
    assert any("dup.yml: conflicting duplicate" in e for e in berrs)
    assert any("dup.json: conflicting duplicate" in e for e in berrs)
    assert any("unhashable.yml: invalid YAML" in e for e in berrs)
    assert any("broken.yml: invalid YAML" in e for e in berrs)
    assert any("broken.json: invalid JSON" in e for e in berrs)
