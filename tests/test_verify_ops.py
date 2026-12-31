"""Tests for priors derivations, OSS AST parsers (hcl2/dotenv/ruamel.yaml), and L3-L5 checks."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from formal.engine import load_laws, load_priors, load_ratchet, validate_priors, verify_repo
from formal.engine.derivation import (
    derive_retry_breaker_k,
    derived_min_backup_disk_gib,
    derived_operation_bound_sec,
)
from formal.engine.priors import parse_strict_semver
from formal.model.config_extract import extract_code_and_alert_facts
from formal.model.extractors.compose_and_stack import extract_rustfs_and_driver_errors
from formal.model.parsers import (
    extract_hcl_providers,
    extract_hcl_resources,
)
from lib.ssot import FACTS_PATH, load_facts

_CO_PATH = Path(__file__).resolve().parents[1] / ".github" / "CODEOWNERS"


def _copy_base_tree(tmp_path: Path) -> Path:
    (tmp_path / "scripts").mkdir()
    src_script = Path(__file__).resolve().parents[1] / "scripts" / "ansible_pull_run.sh"
    (tmp_path / "scripts" / "ansible_pull_run.sh").write_bytes(src_script.read_bytes())
    # facts.yaml lists public routes, and each one is resolved in names.json.
    names = Path(__file__).resolve().parents[1] / "names.json"
    (tmp_path / "names.json").write_bytes(names.read_bytes())
    return tmp_path


def test_priors_derivations_and_cross_field_guards() -> None:
    priors = load_priors()
    assert validate_priors(priors) == []

    ops = priors["measured_baselines"]["operations"]
    assert derived_operation_bound_sec(ops["lvm_thin_snapshot_rollback"]) == 9
    assert derived_operation_bound_sec(ops["staging_clean_seed_reset"]) == 300
    assert derived_operation_bound_sec(ops["ont_optical_cold_sync"]) == 120
    assert derived_operation_bound_sec(ops["human_async_interception"]) == 600
    assert derived_operation_bound_sec(ops["cold_host_rebuild_restore"]) == 86400
    glitch = priors["measured_baselines"]["statistical_breakers"]["transient_api_glitch"]
    assert derive_retry_breaker_k(glitch) == 3
    assert (
        derived_min_backup_disk_gib(priors["measured_baselines"]["backup_staging_footprint"]) == 200
    )

    bad_budget = copy.deepcopy(priors)
    bad_budget["sla"]["annual_downtime_budget_c_hr"] = 5000
    pve_bad = bad_budget["vendor_and_platform_priors"]["proxmox_memory_and_lvm_thin"]
    pve_bad["host_measured_usable_ram_gib"] = "bad"
    perrs = validate_priors(bad_budget)
    assert any("derived budget" in e for e in perrs)
    assert any("parse as float" in e for e in perrs)

    bad_cold = copy.deepcopy(priors)
    bad_cold_ops = bad_cold["measured_baselines"]["operations"]
    bad_cold_ops["cold_host_rebuild_restore"]["observed_override_sec"] = 21600
    assert any("nvme_ssd_failure_restore" in e for e in validate_priors(bad_cold))

    bad_ceil = copy.deepcopy(priors)
    bad_ceil_ops = bad_ceil["measured_baselines"]["operations"]
    bad_ceil_ops["lvm_thin_snapshot_rollback"]["observed_override_sec"] = 6
    assert any("exceeds ceiling" in e for e in validate_priors(bad_ceil))

    bad_jit = copy.deepcopy(priors)
    bad_jit_ops = bad_jit["measured_baselines"]["operations"]
    bad_jit_ops["lvm_thin_snapshot_rollback"]["jitter_multiplier"] = 1
    assert any("jitter_multiplier >= 2" in e for e in validate_priors(bad_jit))

    bad_drv = copy.deepcopy(priors)
    bad_drv["component_capabilities"]["docker_overlay2_cgroupv2_xfs"]["required_driver"] = "overlay"
    assert any("forbidden_drivers" in e for e in validate_priors(bad_drv))

    bad_glitch = copy.deepcopy(priors)
    bad_g = bad_glitch["measured_baselines"]["statistical_breakers"]["transient_api_glitch"]
    bad_g["single_fault_prob_pct"] = 50
    assert any("no retry count" in e for e in validate_priors(bad_glitch))


@pytest.mark.proof
def test_code_vs_alert_separation_and_inversions(tmp_path: Path) -> None:
    root = _copy_base_tree(tmp_path)
    facts, laws, base_ratchet = load_facts(FACTS_PATH), load_laws(), load_ratchet()
    # Minimal partial root omits .github/workflows/iac.yml and stacks/ (tests R-021/R-023 only).
    ratchet = base_ratchet
    code_cfg = root / "scripts" / "backup_and_crawl.env"
    alert_dir = root / "services" / "homer"
    alert_dir.mkdir(parents=True)
    alert_cfg = alert_dir / "alerts.yaml"

    code_cfg.write_text(
        "STORAGE_HALT_PCT=85\nMAX_DAILY_INGEST_GROWTH_PCT=5\n"
        "PROD_BACKUP_INTERVAL_HOURS=24\n"
        "PROD_BACKUP_MAX_RUN_HOURS=2\nNONPROD_BACKUP_INTERVAL_HOURS=168\n"
        "NONPROD_BACKUP_MAX_RUN_HOURS=4\nAUTO_INTEGRITY_VERIFY_HOURS=168\n"
    )
    alert_cfg.write_text(
        "STORAGE_WARN_PCT: 75\nOPERATOR_REACTION_DAYS: 2\n"
        "DAILY_BACKUP_STALE_ALERT_HOURS: 36\nWEEKLY_BACKUP_STALE_ALERT_HOURS: 192\n"
        "WORM_RETENTION_DAYS: 30\n"
    )
    vr_ok = verify_repo(facts, laws, ratchet, codeowners_path=_CO_PATH, root=root)
    assert vr_ok.hard_errors == []
    assert any(m.startswith("R-021 [V-M3-03]:") for m in vr_ok.assumed_checks)
    assert any(m.startswith("R-023 [V-M2-09]:") for m in vr_ok.pending_findings)
    assert not any(m.startswith("R-023 [V-M2-09]:") for m in vr_ok.passed_checks)

    # The warn line's lead time is the claim R-023.warn-before-cleanup of the proof graph, and
    # test_design_values ties its values to the code. Here: a cleanup line above the thin-pool cap.
    code_cfg.write_text(
        "STORAGE_HALT_PCT=90\nMAX_DAILY_INGEST_GROWTH_PCT=5\n"
        "PROD_BACKUP_INTERVAL_HOURS=24\n"
        "PROD_BACKUP_MAX_RUN_HOURS=2\nNONPROD_BACKUP_INTERVAL_HOURS=168\n"
        "NONPROD_BACKUP_MAX_RUN_HOURS=4\nAUTO_INTEGRITY_VERIFY_HOURS=168\n"
    )
    alert_cfg.write_text(
        "STORAGE_WARN_PCT: 75\nOPERATOR_REACTION_DAYS: 2\n"
        "DAILY_BACKUP_STALE_ALERT_HOURS: 24\nWEEKLY_BACKUP_STALE_ALERT_HOURS: 192\n"
        "WORM_RETENTION_DAYS: 7\n"
    )
    vr_bad = verify_repo(facts, laws, ratchet, codeowners_path=_CO_PATH, root=root)
    assert any(e.startswith("R-021 [V-M3-03]:") for e in vr_bad.hard_errors)
    assert any(
        e.startswith("R-023 [V-M2-09]:") and "storage_halt_le_thin_max" in e
        for e in vr_bad.hard_errors
    )

    (root / "scripts" / "zz_bad.env").write_text("STORAGE_HALT_PCT=99\n")
    assert any("conflicting" in e for e in extract_code_and_alert_facts(root)[2])
    (root / "scripts" / "zz_bad.env").unlink()

    code_cfg.write_text("STORAGE_HALT_PCT=-10\n")
    alert_cfg.write_text("")
    assert any(
        e.startswith("R-023 [V-M2-09]:") and "non-positive" in e
        for e in verify_repo(facts, laws, ratchet, codeowners_path=_CO_PATH, root=root).hard_errors
    )
    code_cfg.write_text("STORAGE_WARN_PCT=75\n")
    assert any("alert keys inside code path" in e for e in extract_code_and_alert_facts(root)[2])


@pytest.mark.proof
def test_r021_capability_interval_and_pr29_compatibility(tmp_path: Path) -> None:
    root = _copy_base_tree(tmp_path)
    facts, laws, ratchet = load_facts(FACTS_PATH), load_laws(), load_ratchet()
    svc = root / "services" / "rustfs"
    svc.mkdir(parents=True)
    compose = svc / "compose.yaml"
    compose.write_text(
        "services:\n  rustfs:\n    image: rustfs/rustfs:1.0.7\n"
        "    environment:\n      S3_ENDPOINT: http://rustfs:9000\n"
        '    volumes:\n      - "rustfs:/data"\n'
    )
    host_cfg = root / "hosts" / "data00"
    host_cfg.mkdir(parents=True)
    (host_cfg / "daemon.json").write_text('{"storage-driver": "overlay2"}\n')
    assert not any(
        e.startswith("R-021 ") for e in verify_repo(facts, laws, ratchet, root=root).hard_errors
    )

    priors = load_priors()
    for idx, bad_img in enumerate(
        (
            "rustfs/rustfs:1.0.6",
            "rustfs/rustfs:2.0.0",
            "rustfs/rustfs:1.0.7-rc.1",
            "rustfs/rustfs:latest",
            "ghcr.io:443/rustfs:1.0.6",
        )
    ):
        compose.write_text(f"services:\n  rustfs:\n    image: {bad_img}\n")
        assert any(
            "rustfs_outside_interval" in e for e in extract_rustfs_and_driver_errors(root, priors)
        ), bad_img
        if idx == 0:
            errs_img = verify_repo(facts, laws, ratchet, root=root).hard_errors
            assert any("rustfs_outside_interval" in e for e in errs_img)

    (host_cfg / "daemon.json").write_text('{"storage-driver": "overlay"}\n')
    errs_drv = verify_repo(facts, laws, ratchet, root=root).hard_errors
    assert any("forbidden_docker_storage_driver" in e for e in errs_drv)

    bad_bo = copy.deepcopy(facts)
    bad_bo["machines"]["gateway00"]["boot_order"] = 3
    bad_bo["machines"]["dokploy00"]["boot_order"] = 2
    errs_bo = verify_repo(bad_bo, laws, ratchet, root=root).hard_errors
    assert any(e.startswith("R-019 ") for e in errs_bo)
    bad_keep = copy.deepcopy(facts)
    bad_keep["machines"]["prod00"]["keep"] = False
    errs_keep = verify_repo(bad_keep, laws, ratchet, root=root).hard_errors
    assert any(e.startswith("R-021 ") for e in errs_keep)

    tf_dir = root / "stacks" / "00-foundation"
    tf_dir.mkdir(parents=True)
    vms_tf = tf_dir / "vms.tf"
    vms_tf.write_text(
        'resource "proxmox_virtual_environment_vm" "persistent" {\n'
        '  on_boot = true\n  protection = true\n  disk { discard = "on" }\n'
        "  lifecycle { prevent_destroy = true }\n}\n"
        'resource "proxmox_virtual_environment_vm" "disposable" {\n'
        "  for_each = local.disposable_vms\n"
        '  on_boot = true\n  protection = false\n  disk { discard = "on" }\n}\n'
    )
    bot_dir = root / "hosts" / "ubuntu102"
    bot_dir.mkdir(parents=True)
    (bot_dir / "playbook.yml").write_text(
        "- hosts: localhost\n  tasks:\n"
        "    - ansible.builtin.apt:\n        name: tailscale\n        state: absent\n"
        "    - ansible.builtin.shell: apt-get purge -y tailscaled && systemctl disable tailscaled\n"
    )
    vr_ok = verify_repo(facts, laws, ratchet, codeowners_path=_CO_PATH, root=root)
    assert any(m.startswith("R-019 [V-M2-10]:") for m in vr_ok.passed_checks)
    assert any(m.startswith("R-021 [V-M2-02]:") for m in vr_ok.passed_checks)
    assert any(m.startswith("R-024 [V-M2-02]:") for m in vr_ok.pending_findings)
    assert not any(m.startswith("R-024 [V-M2-02]:") for m in vr_ok.passed_checks)

    vms_tf.write_text(
        'resource "proxmox_virtual_environment_vm" "prod_extra" {\n'
        '  description = "on_boot = true protection = true prevent_destroy = true"\n'
        '  on_boot = false\n  protection = false\n  disk { discard = "on" }\n'
        "  lifecycle { prevent_destroy = false }\n}\n"
    )
    vm_dir = root / "hosts" / "ubuntu103"
    vm_dir.mkdir(parents=True)
    (vm_dir / "playbook.yml").write_text(
        "- hosts: localhost\n  tasks:\n"
        '    - ansible.builtin.apt:\n        name: "{{ item }}"\n        state: present\n'
        "      with_list: [curl, tailscale]\n"
        "    - ansible.builtin.raw: dpkg --install tailscale.deb\n"
        "    - ansible.builtin.shell: nohup tailscaled &\n"
    )
    vr_bad = verify_repo(facts, laws, ratchet, codeowners_path=_CO_PATH, root=root)
    assert any(e.startswith("R-019 [V-M2-10]:") for e in vr_bad.hard_errors)
    assert any(e.startswith("R-021 [V-M2-02]:") for e in vr_bad.hard_errors)
    assert any(
        e.startswith("R-024 [V-M2-02]:") and "ubuntu103/playbook.yml" in e
        for e in vr_bad.hard_errors
    )


def test_oss_parsers_hcl2_dotenv_and_yaml_edges(tmp_path: Path) -> None:
    assert parse_strict_semver("1.0.7+build.1") is None
    assert parse_strict_semver("V1.0.7") is None
    assert parse_strict_semver("v1.0.7") == (1, 0, 7)

    tf = tmp_path / "providers.tf"
    tf.write_text(
        'terraform {\n  required_providers {\n    dokploy = { source = "x/y" }\n  }\n}\n'
        'provider "cloudflare" {}\n'
        'resource "cloudflare_access_policy" "p" { decision = "allow" }\n'
    )
    providers, req_keys, perr = extract_hcl_providers(tf)
    assert perr is None and providers == ["cloudflare"] and req_keys == ["dokploy"]
    res, dups, rerr = extract_hcl_resources(tf, {"cloudflare_access_policy"})
    assert rerr is None and dups == [] and res[0][:2] == ("cloudflare_access_policy", "p")

    (tmp_path / "scripts").mkdir()
    (tmp_path / "services" / "app").mkdir(parents=True)
    # Arbitrary .py/.sh source text must NOT be regex-scraped by config_extract.py.
    (tmp_path / "scripts" / "a.py").write_text("AUTO_INTEGRITY_VERIFY_HOURS = 77\n")
    (tmp_path / "scripts" / "b.toml").write_text("MAX_DAILY_INGEST_GROWTH_PCT = 10\n")
    (tmp_path / "scripts" / "c.sh").write_text('PROD_BACKUP_INTERVAL_HOURS=77; echo "a # b"\n')
    (tmp_path / "services" / "app" / ".env").write_text(
        'FOO="line1\nPROD_BACKUP_MAX_RUN_HOURS=99\n"\nPROD_BACKUP_MAX_RUN_HOURS=5#inline\n'
    )
    (tmp_path / "services" / "app" / "compose.yml").write_text(
        "services:\n  s:\n    env:\n      STORAGE_HALT_PCT: 99\n"
        "    environment:\n      - NONPROD_BACKUP_MAX_RUN_HOURS=4\n"
    )
    cf, _af, errs = extract_code_and_alert_facts(tmp_path)
    assert cf == {
        "STORAGE_HALT_PCT": 99,
        "MAX_DAILY_INGEST_GROWTH_PCT": 10,
        "PROD_BACKUP_MAX_RUN_HOURS": 5,
        "NONPROD_BACKUP_MAX_RUN_HOURS": 4,
    }
    assert "AUTO_INTEGRITY_VERIFY_HOURS" not in cf
    assert "PROD_BACKUP_INTERVAL_HOURS" not in cf
    assert errs == []

    bad = tmp_path / "dup"
    (bad / "services").mkdir(parents=True)
    (bad / "services" / "dup.yml").write_text("STORAGE_HALT_PCT: 80\nSTORAGE_HALT_PCT: 95\n")
    (bad / "services" / "dup.json").write_text('{"STORAGE_HALT_PCT": 80, "STORAGE_HALT_PCT": 95}\n')
    (bad / "services" / "dup.env").write_text(
        "NONPROD_BACKUP_INTERVAL_HOURS=24\nNONPROD_BACKUP_INTERVAL_HOURS=168\n"
    )
    (bad / "services" / "unhashable.yml").write_text("[a, b]: 1\n")
    (bad / "services" / "broken.yml").write_text("a: [1, 2\n")
    (bad / "services" / "broken.json").write_text("{bad\n")
    (bad / "services" / "broken.toml").write_text("a = [\n")
    _cf2, _af2, berrs = extract_code_and_alert_facts(bad)
    assert any("dup.yml: conflicting duplicate" in e for e in berrs)
    assert any("dup.json: conflicting duplicate" in e for e in berrs)
    assert any("dup.env: conflicting duplicate" in e for e in berrs)
    assert any("unhashable.yml: invalid YAML" in e for e in berrs)
    assert any("broken.yml: invalid YAML" in e for e in berrs)
    assert any("broken.json: invalid JSON" in e for e in berrs)
    assert any("broken.toml: invalid TOML" in e for e in berrs)


def _write_issue305_host_stubs(tmp_path: Path) -> tuple[Path, Path, Path]:
    bin_dir = tmp_path / "host_bin"
    bin_dir.mkdir()
    podman_marker = tmp_path / "podman.ran"
    journal_marker = tmp_path / "journalctl.ran"
    docker_stub = bin_dir / "docker"
    docker_stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    docker_stub.chmod(0o755)
    podman_stub = bin_dir / "podman"
    podman_stub.write_text(
        f'#!/bin/sh\necho ran >> "{podman_marker}"\n'
        'mkdir -p "$HOME/.config/cni"\n'
        'echo marker > "$HOME/.config/cni/marker"\n'
        "exit 0\n",
        encoding="utf-8",
    )
    podman_stub.chmod(0o755)
    journal_stub = bin_dir / "journalctl"
    journal_stub.write_text(
        f'#!/bin/sh\necho ran >> "{journal_marker}"\nexit 0\n', encoding="utf-8"
    )
    journal_stub.chmod(0o755)
    return bin_dir, podman_marker, journal_marker


def test_issue305_circuit_breaker_probe_isolates_host_podman_journalctl_and_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    from formal.engine.paths import REPO_ROOT
    from formal.model.extractors import breakers
    from formal.model.probes.runtime_probes import probe_circuit_breaker_scripts

    bin_dir, podman_marker, journal_marker = _write_issue305_host_stubs(tmp_path)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    breakers._GUARD_PROBE_CACHE.clear()
    res = probe_circuit_breaker_scripts(REPO_ROOT / "scripts" / "runtime_guards.sh")
    assert all(res.values()), res
    assert not podman_marker.exists(), "probe invoked host podman"
    assert not journal_marker.exists(), "probe invoked host journalctl"

    vr = verify_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet())
    assert vr.hard_errors == []
    assert not podman_marker.exists(), "verify_repo invoked host podman"
    assert not journal_marker.exists(), "verify_repo invoked host journalctl"


@pytest.mark.proof
def test_issue305_copied_tree_double_ledger_leaves_no_home_dotfiles(tmp_path: Path) -> None:
    import os
    import shutil
    import subprocess
    import sys

    from formal.engine.paths import REPO_ROOT

    bin_dir, podman_marker, journal_marker = _write_issue305_host_stubs(tmp_path)
    # Two `ledger` runs on a copied tree with HOME inside the tree produce identical output
    # and leave zero .config/.local files behind.
    tree = tmp_path / "repo_copy"
    shutil.copytree(
        REPO_ROOT,
        tree,
        symlinks=True,
        ignore=shutil.ignore_patterns(
            ".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"
        ),
    )
    env = {
        **os.environ,
        "HOME": str(tree),
        "PYTHONPATH": str(tree),
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
    }
    r1 = subprocess.run(
        [sys.executable, "-m", "formal.engine", "ledger"],
        cwd=tree, env=env, capture_output=True, text=True, check=True, timeout=60,
    )
    assert not (tree / ".config").exists(), ".config created inside tree"
    assert not (tree / ".local").exists(), ".local created inside tree"
    assert not podman_marker.exists(), "ledger run 1 invoked host podman"
    assert not journal_marker.exists(), "ledger run 1 invoked host journalctl"
    r2 = subprocess.run(
        [sys.executable, "-m", "formal.engine", "ledger"],
        cwd=tree, env=env, capture_output=True, text=True, check=True, timeout=60,
    )
    assert r1.stdout == r2.stdout


def test_issue162_shell_tailscale_install_and_gateway00_ipv6_autoupdate(tmp_path: Path) -> None:
    import z3

    from formal.engine.paths import REPO_ROOT
    from formal.engine.registry import build_axioms
    from formal.model.parsers import yaml_installs_tailscale
    from formal.model.world import build_world

    # Shell curl installer must be detected while commented lines and ubuntu102 purge stay clean.
    pb = tmp_path / "playbook.yml"
    pb.write_text(
        "- hosts: localhost\n  tasks:\n"
        "    - ansible.builtin.shell: curl -fsSL https://tailscale.com/install.sh | sh\n",
        encoding="utf-8",
    )
    assert yaml_installs_tailscale(pb)
    pb_comment = tmp_path / "playbook_comment.yml"
    pb_comment.write_text(
        "- hosts: localhost\n  tasks:\n"
        "    - ansible.builtin.shell: |\n"
        "        # curl -fsSL https://tailscale.com/install.sh | sh\n"
        "        echo ok\n",
        encoding="utf-8",
    )
    assert yaml_installs_tailscale(pb_comment) == []
    assert yaml_installs_tailscale(REPO_ROOT / "hosts" / "ubuntu102" / "playbook.yml") == []

    # gateway00 disables IPv6 forwarding/RAs, drops IPv6 before LAN accept, and locks auto-update.
    gw_txt = (REPO_ROOT / "hosts" / "gateway00" / "playbook.yml").read_text(encoding="utf-8")
    assert "net.ipv6.conf.all.forwarding = 0" in gw_txt
    assert "net.ipv6.conf.default.forwarding = 0" in gw_txt
    assert "net.ipv6.conf.all.accept_ra = 0" in gw_txt
    assert "net.ipv6.conf.default.accept_ra = 0" in gw_txt
    assert gw_txt.index("meta nfproto ipv6 drop") < gw_txt.index(
        "iifname $INT_IF oifname $LAN_IF accept"
    )
    assert "oifname $LAN_IF meta nfproto ipv6 drop" in gw_txt
    assert "tailscale set --auto-update=false" in gw_txt

    # WAN port forwards must never satisfy rescue_via_cf or rescue_via_ts.
    facts = load_facts(FACTS_PATH)
    laws = load_laws()
    priors = load_priors()
    w = build_world("t162_", facts=facts)
    s = z3.Solver()
    s.add(*build_axioms(w, facts, priors, laws))
    s.add(
        w.inbound_wan_port_count > 0,
        z3.Not(w.host_outbound_cf),
        z3.Not(w.host_outbound_ts),
        z3.Or(w.rescue_via_cf, w.rescue_via_ts),
    )
    assert s.check() == z3.unsat
