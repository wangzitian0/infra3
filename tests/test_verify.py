"""Non-Z3 repository conformance tests: L0-L2 checks, ratchet, CODEOWNERS, and PROBE_1..7."""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from formal.engine import (
    compute_backoff_11th_call_sec,
    detect_untracked_ir_literals,
    load_laws,
    load_priors,
    load_ratchet,
    verify_repo,
    verify_stack_plan,
)
from formal.engine import main as formal_cli_main
from formal.engine.hygiene import validate_public_hygiene, validate_workflows
from formal.engine.ledger import compare
from formal.engine.paths import FACTS_PATH, load_facts
from formal.model.ci_gate_ir import _check_workflows_hygiene
from formal.model.extractors import ansible_hosts, ir_phases
from formal.model.extractors.ansible_hosts import (
    extract_ansible_pull_script_errors,
    extract_dokploy_unseal_fact,
    extract_dokploy_unseal_timers,
    extract_host_backup_timer_errors,
    extract_openbao_retry_loop_errors,
)
from formal.model.extractors.base_dns import extract_vm_public_dns_coupling_errors
from formal.model.extractors.compose_and_stack import (
    extract_compose_db_swap_errors,
    extract_non_tmpfs_secret_mount_errors,
)
from formal.model.extractors.monitoring import extract_monitoring_and_watchdog_facts
from formal.model.extractors.openbao_policy import extract_staging_secret_escalation_errors
from formal.model.extractors.release_train import (
    RELEASE_TRAIN_HOOKS,
    extract_release_train_facts,
    extract_staging_reset_sla_sec,
)
from formal.model.ir import build_repo_ir
from formal.model.ir_inventory import (
    RepoIR,
    compute_disk_summary,
    extract_capacity,
    extract_flows,
    validate_production_json,
    vps_canary_allowlist,
)
from formal.model.parsers import extract_hcl_disks, extract_hcl_vm_resources
from formal.model.probes import runtime_probes
from formal.model.probes.runtime_probes import probe_openbao_unseal_behavior
from lib.names import build_names_table
from lib.remote_dev import build_probe_script
from lib.ssot import get_internal_domain
from tests.pinned_copy import pin_canary_to_production

_CO_PATH = Path(__file__).resolve().parents[1] / ".github" / "CODEOWNERS"


@pytest.mark.proof
def test_live_repo_verify_passes() -> None:
    disk = compute_disk_summary(load_facts(FACTS_PATH))
    assert disk["total_disk_gib"] == 1272

    vr = verify_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet())
    assert vr.hard_errors == []
    # Written out here, not imported: a new not-built row has to show up in this diff.
    not_built = {("R-005", "V-M2-05"), ("R-016", "V-M2-10"), ("R-020", "V-M2-10")}
    pending = {(m.split()[0], m.split("[")[1].split("]")[0]) for m in vr.pending_findings}
    assert pending == not_built
    for real_gate in (
        "R-002 [V-M2-07]:",
        "R-005 [V-M2-02]:",
        "R-008 [V-M2-05]:",
        "R-011 [V-M3-00]:",
        "R-012 [V-M1-01]:",
        "R-012 [V-M3-01]:",
        "R-013 [V-M2-03]:",
        "R-015 [V-M2-07]:",
        "R-015 [V-M3-02]:",
        "R-016 [V-M2-07]:",
        "R-018 [V-M1-01]:",
        "R-018 [V-M3-05]:",
        "R-019 [V-M2-01]:",
        "R-019 [V-M2-10]:",
        "R-020 [V-M2-07]:",
        "R-020 [V-M3-04]:",
        "R-021 [V-M2-02]:",
        "R-022 [V-M2-09]:",
        "R-025 [V-M3-07]:",
        "R-026 [V-M2-02]:",
        "R-026 [V-M2-06]:",
        "R-026 [V-M3-03]:",
    ):
        assert any(msg.startswith(real_gate) for msg in vr.passed_checks), f"{real_gate} not PASS"
        assert not any(msg.startswith(real_gate) for msg in vr.assumed_checks)
    for assumed_gate in (
        "R-001 [V-M1-01]:",
        "R-004 [V-M1-01]:",
        "R-005 [V-M2-01]:",
        "R-008 [V-M1-01]:",
        "R-009 [V-M2-01]:",
        "R-009 [V-M3-06]:",
        "R-010 [V-M1-01]:",
        "R-011 [V-M2-01]:",
        "R-013 [V-M2-01]:",
        "R-015 [V-M2-01]:",
        "R-016 [V-M2-04]:",
        "R-017 [V-M1-01]:",
        "R-021 [V-M2-01]:",
        "R-021 [V-M3-03]:",
        "R-022 [V-M1-01]:",
        "R-023 [V-M2-09]:",
        "R-024 [V-M2-02]:",
        "R-026 [V-M2-01]:",
    ):
        assert any(
            msg.startswith(assumed_gate) for msg in vr.assumed_checks
        ), f"{assumed_gate} must report ASSUMED"
        assert not any(
            msg.startswith(assumed_gate) for msg in vr.passed_checks
        ), f"{assumed_gate} must never masquerade as PASS"
    assert {
        "ts_node_count",
        "root_ssh_disabled",
        "iac_token_scoped_to_pool",
        "web_desktop_and_tty_available",
        "vps_offline_days",
    } <= set(vr.assumed_facts)
    # No fact decides one clause of each of these rows, so they read neither proved nor assumed.
    for open_gate in (
        "R-002 [V-M2-08]:",
        "R-003 [V-M2-09]:",
        "R-013 [V-M2-05]:",
        "R-017 [V-M2-05]:",
    ):
        assert any(msg.startswith(open_gate) for msg in vr.unknown_checks), open_gate


def _check_cap(facts: dict) -> list[str]:
    ir = RepoIR(facts=facts, priors=load_priors())
    extract_capacity(ir)
    return [e for msgs in ir.extraction_errors.values() for e in msgs]


def _check_flows(facts: dict) -> list[str]:
    ir = RepoIR(facts=facts, priors=load_priors())
    extract_flows(ir)
    errs = [e for msgs in ir.extraction_errors.values() for e in msgs]
    if not errs:
        errs.extend(
            e
            for e in verify_repo(facts, load_laws(), load_ratchet()).hard_errors
            if e.startswith("R-011 ")
        )
    return errs


@pytest.mark.proof
def test_r003_priors_mutations_fail_closed(tmp_path: Path) -> None:
    laws = load_laws()
    facts = load_facts(FACTS_PATH)
    ratchet = load_ratchet()

    bad_sla = copy.deepcopy(load_priors())
    bad_sla["sla"]["mitigation_min_saved_c_hr"] = 0
    assert any(
        e.startswith("R-003 ")
        for e in verify_repo(facts, laws, ratchet, priors=bad_sla, root=tmp_path).hard_errors
    )

    combined = copy.deepcopy(load_priors())
    combined["rejected_mitigations"][0]["has_cost_or_maint"] = False
    for item in combined["outage_priors"]:
        if item["id"] == "isp_or_ont_fault":
            item["observed_override_c_hr"] = 3500
    r03_errs = [
        e
        for e in verify_repo(facts, laws, ratchet, priors=combined, root=tmp_path).hard_errors
        if e.startswith("R-003 ")
    ]
    assert any("rejected_mitigations_pruned" in e for e in r03_errs), r03_errs
    assert any("baseline_within_budget" in e for e in r03_errs), r03_errs


@pytest.mark.proof
def test_r013_and_r019_unseal_schedule_mutations_fail_closed(tmp_path: Path) -> None:
    laws = load_laws()
    facts = load_facts(FACTS_PATH)
    ratchet = load_ratchet()

    def _make_unseal_root(
        name: str, *, probe: int = 5, initial: int = 5, mult: int = 2, cap: int = 1200
    ) -> Path:
        r = tmp_path / name
        dk = r / "hosts" / "dokploy00"
        dk.mkdir(parents=True)
        (dk / "playbook.yml").write_text(
            "- tasks:\n"
            "    - ansible.builtin.copy:\n"
            "        dest: /etc/openbao/unseal.env\n"
            "        content: |\n"
            f"          UNSEAL_WAN_PROBE_INTERVAL_SEC={probe}\n"
            f"          UNSEAL_BACKOFF_INITIAL_SEC={initial}\n"
            f"          UNSEAL_BACKOFF_MULTIPLIER={mult}\n"
            f"          UNSEAL_BACKOFF_CAP_SEC={cap}\n"
            "    - ansible.builtin.systemd:\n"
            "        name: infra3-openbao-unseal\n"
            "        enabled: true\n",
            encoding="utf-8",
        )
        return r

    # Axiomatized R-013 [V-M2-03] (>10 calls/hr) and R-019 [V-M2-03] (excessive/zero WAN probe)
    # paired across disjoint laws in two end-to-end verify_repo() solves.
    r_cap300 = _make_unseal_root("bad_q_300", mult=2, cap=300)
    timers_300 = extract_dokploy_unseal_timers(r_cap300)
    assert timers_300 is not None and timers_300["UNSEAL_BACKOFF_CAP_SEC"] == 300
    assert compute_backoff_11th_call_sec(5, 2, 300) <= 3600
    for idx, (bad_probe, bad_mult, bad_cap) in enumerate(((30, 2, 1024), (0, 1, 1200))):
        r_combo = _make_unseal_root(
            f"bad_combo_{idx}", probe=bad_probe, mult=bad_mult, cap=bad_cap
        )
        vr_combo = verify_repo(facts, laws, ratchet, _CO_PATH, root=r_combo)
        assert any(
            e.startswith("R-013 [V-M2-03]:") and "backoff quota breach" in e
            for e in vr_combo.hard_errors
        ), vr_combo.hard_errors
        assert any(
            e.startswith("R-019 [V-M2-03]:") and "post_wan_unseal_lag_within_ceiling" in e
            for e in vr_combo.hard_errors
        ), vr_combo.hard_errors

    # Alternative valid schedule (initial=2, mult=3, cap=1500, probe=3) passes without law edits.
    r_alt = _make_unseal_root("alt_valid", probe=3, initial=2, mult=3, cap=1500)
    vr_alt = verify_repo(facts, laws, ratchet, _CO_PATH, root=r_alt)
    assert not any(
        e.startswith(("R-013 [V-M2-03]:", "R-019 [V-M2-03]:")) for e in vr_alt.hard_errors
    ), vr_alt.hard_errors

    # This small root lacks other artifacts, so compare with the errors of a valid schedule.
    baseline = set(vr_alt.hard_errors)
    # Domain-invalid unseal.env values scope strictly to R-013/R-019 [V-M2-03] (no 36-gate blowup).
    for idx, kw in enumerate(({"probe": -1}, {"initial": 0}, {"mult": 0}, {"cap": 0})):
        r_dom = _make_unseal_root(f"bad_dom_{idx}", **kw)
        assert extract_dokploy_unseal_fact(r_dom)[0] == "FAIL", kw
        if idx == 0:
            vr_dom = verify_repo(facts, laws, ratchet, _CO_PATH, root=r_dom)
            new_errors = [e for e in vr_dom.hard_errors if e not in baseline]
            assert new_errors, kw
            assert all(
                e.startswith(("R-013 [V-M2-03]:", "R-019 [V-M2-03]:")) for e in new_errors
            ), new_errors


@pytest.mark.proof
def test_r012_single_point_perturbation(tmp_path: Path) -> None:
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    facts["domain"] = "perturbed.example"
    facts["apps"]["canary"]["domain"] = "own.perturbed.example"
    facts["shared"]["bao"]["port"] = 18200
    facts["apps"]["rustfs"]["port"] = 19000
    facts["networks"]["lan"]["cidr"] = "192.168.88.0/24"
    facts["networks"]["lan"]["reserved"] = {
        "pve_host": "192.168.88.200",
        "gateway00": "192.168.88.201",
        "router": "192.168.88.254",
    }
    facts["machines"]["gateway00"]["lan_ip"] = "192.168.88.201"
    facts["capacity"]["total_ram_gb"] = 90

    assert get_internal_domain(facts) == "in.perturbed.example"
    table = build_names_table(facts)
    assert table["shared"]["bao"]["internal_host"] == "bao.in.perturbed.example"
    # A name follows its one source: the platform domain, or the domain an entry names for itself.
    assert table["instances"]["finance_report:production"]["domain"] == "report.perturbed.example"
    assert table["shared"]["analytics"]["public_host"] == "openpanel.perturbed.example"
    assert table["instances"]["canary:production"]["domain"] == "infra3.own.perturbed.example"
    assert 18200 in vps_canary_allowlist(facts)["dokploy00"]
    assert 19000 in vps_canary_allowlist(facts)["data00"]
    assert "19000" in build_probe_script(facts)
    assert _check_cap(facts) == []

    bad = copy.deepcopy(facts)
    bad["flows"].append({"from": "ubuntu102", "to": "dokploy00", "ports": [18200]})
    bad["flows"].append({"from": "ubuntu100", "to": "data00", "ports": [19000]})
    perturbed_priors = copy.deepcopy(load_priors())
    perturbed_priors["vendor_and_platform_priors"]["proxmox_memory_and_lvm_thin"][
        "host_usable_ram_gb_const"
    ] = 90
    vr = verify_repo(
        bad,
        load_laws(),
        load_ratchet(),
        codeowners_path=_CO_PATH,
        priors=perturbed_priors,
        root=tmp_path,
    )
    assert any("18200" in e and "19000" in e for e in vr.hard_errors)
    assert not any(e.startswith("R-026 ") for e in vr.hard_errors)


@pytest.mark.proof
def test_codeowners_12_paths_owners_and_duplicates_enforced(tmp_path: Path) -> None:
    laws, facts, ratchet = load_laws(), load_facts(FACTS_PATH), load_ratchet()
    co_lines = _CO_PATH.read_text(encoding="utf-8").splitlines()
    assert len(co_lines) == 12
    assert "/formal/__init__.py @wangzitian0" in co_lines
    assert "/formal/intent/ @wangzitian0" in co_lines
    assert "/formal/pinned/ @wangzitian0" in co_lines
    assert "/lib/__init__.py @wangzitian0" in co_lines
    assert "/formal/engine/ @wangzitian0" in co_lines
    assert "/pyproject.toml @wangzitian0" in co_lines

    bad_owner = tmp_path / "CO_owner"
    bad_owner.write_text(
        "\n".join(line.replace("@wangzitian0", "@someone-else") for line in co_lines) + "\n",
        encoding="utf-8",
    )
    assert any(
        "bad_owners" in e
        for e in verify_repo(facts, laws, ratchet, codeowners_path=bad_owner).hard_errors
    )

    extra_path = tmp_path / "CO_extra"
    extra_path.write_text(
        "\n".join([*co_lines, "/README.md @wangzitian0"]) + "\n", encoding="utf-8"
    )
    ir_extra = build_repo_ir(facts, load_priors(), laws, codeowners_path=extra_path)
    assert ir_extra.scalar_bindings["codeowners_locks_trust_root"] is False
    assert "extra=" in ir_extra.fail_context[("R-017", "V-M1-01")]

    dup_path = tmp_path / "CO_dup"
    dup_path.write_text("\n".join([*co_lines, co_lines[0]]) + "\n", encoding="utf-8")
    ir_dup = build_repo_ir(facts, load_priors(), laws, codeowners_path=dup_path)
    assert ir_dup.scalar_bindings["codeowners_locks_trust_root"] is False
    assert "dups=" in ir_dup.fail_context[("R-017", "V-M1-01")]


@pytest.mark.proof
def test_fallback_and_multihop_isolation_checks(tmp_path: Path) -> None:
    laws, limits = load_laws(), load_ratchet()
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    empty_root = tmp_path / "empty"
    empty_root.mkdir()

    bad_facts = copy.deepcopy(facts)
    bad_facts["machines"]["runner00"] = {"tier": "nonprod_app", "ip": "10.73.1.10", "ram_gb": 1}
    bad_prod = tmp_path / "production.json"
    bad_prod.write_text('{"train": "train-0.0.0", "iac": "main", "apps": {}}\n', encoding="utf-8")
    vr_combo = verify_repo(bad_facts, laws, limits, _CO_PATH, bad_prod, root=empty_root)
    assert any(
        e.startswith("R-017 [V-M1-01]:") and "runner00" in e for e in vr_combo.hard_errors
    ), vr_combo.hard_errors
    assert any(e.startswith("R-018 [V-M1-01]:") for e in vr_combo.hard_errors), (
        vr_combo.hard_errors
    )

    full = verify_repo(facts, laws, limits)
    assert full.hard_errors == []
    emptied = verify_repo(facts, laws, limits, _CO_PATH, root=empty_root)
    # A tree without its artifacts loses what it had proved, and the ratchet names the clauses.
    fell_back, _gained = compare(full.obligations, emptied.obligations)
    for law_id, step in (("R-005", "V-M2-02"), ("R-026", "V-M2-02"), ("R-013", "V-M2-03")):
        rows = [line for line in fell_back if line.startswith(f"clause:{law_id}/")]
        assert any(f"[{step}]" in line for line in rows), (law_id, step, rows)

    ratchet = limits
    ssh_pivot = copy.deepcopy(facts)
    ssh_pivot["flows"].append({"from": "ubuntu102", "to": "dokploy00", "ports": [22]})
    assert any(
        e.startswith("R-011 ") and "dokploy00" in e
        for e in verify_repo(ssh_pivot, laws, ratchet, _CO_PATH, root=empty_root).hard_errors
    )
    dk_pivot = copy.deepcopy(facts)
    dk_pivot["flows"].append({"from": "ubuntu102", "to": "ubuntu100", "ports": [3000]})
    assert any(
        e.startswith("R-011 ") and "bot_no_ctrl_multihop" in e
        for e in verify_repo(dk_pivot, laws, ratchet, _CO_PATH, root=empty_root).hard_errors
    )
    dk_ssh_pivot = copy.deepcopy(facts)
    dk_ssh_pivot["flows"].append({"from": "ubuntu102", "to": "ubuntu100", "ports": [22]})
    assert any(
        e.startswith("R-011 ") and "bot_no_ctrl_multihop" in e
        for e in verify_repo(dk_ssh_pivot, laws, ratchet, _CO_PATH, root=empty_root).hard_errors
    )
    all_vms_bad = copy.deepcopy(facts)
    all_vms_bad["flows"].append({"from": "all_vms", "to": "prod00", "ports": [443]})
    assert any("prod00" in e for e in _check_flows(all_vms_bad))


@pytest.mark.proof
def test_probes_1_to_7_regressions(tmp_path: Path) -> None:
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    facts["flows"].extend([
        {"from": "ubuntu102", "to": "gateway00", "ports": [22], "enabled": True},
        {"from": "gateway00", "to": "data00", "ports": [5432], "enabled": True},
        {"from": "data00", "to": "ubuntu102", "ports": [22], "enabled": True},
    ])
    ferrs = _check_flows(facts)
    assert any("gateway" in e and ":22" in e for e in ferrs)
    assert any("reverse flow data00->ubuntu102" in e for e in ferrs)

    ops_and_r7 = copy.deepcopy(load_facts(FACTS_PATH))
    ops_and_r7["machines"]["ops00"] = {
        "tier": "nonprod_app", "ip": "10.73.1.99", "lan_ip": "192.168.1.202",
        "cpu": 4, "ram_gb": 4, "min_ram_gb": 0, "disk_gib": 40, "ipfilter": True,
    }
    ops_and_r7["machines"]["runner01"] = {
        "tier": "nonprod_app", "ip": "10.73.1.10", "cpu": 2, "ram_gb": 1,
        "min_ram_gb": 0, "disk_gib": 10, "ipfilter": True,
    }
    empty_f = tmp_path / "empty_facts"
    empty_f.mkdir()
    vr_ops_r7 = verify_repo(ops_and_r7, load_laws(), load_ratchet(), root=empty_f)
    assert any(e.startswith("R-005 ") and "ops00" in e for e in vr_ops_r7.hard_errors)
    assert any(e.startswith("R-017 ") and "runner01" in e for e in vr_ops_r7.hard_errors)
    missing_disk = copy.deepcopy(load_facts(FACTS_PATH))
    del missing_disk["capacity"]["ops00_disk_gib"]
    vr_md = verify_repo(missing_disk, load_laws(), load_ratchet(), root=empty_f)
    assert any(e.startswith("R-026 ") and "ops00_disk_gib" in e for e in vr_md.hard_errors)
    assert any(e.startswith("R-005 ") and "ops00_disk_gib" in e for e in vr_md.hard_errors)

    tf_dir = tmp_path / "stacks" / "00-foundation"
    tf_dir.mkdir(parents=True)
    tf = tf_dir / "vm.tf"
    tf.write_text(
        'resource "proxmox_virtual_environment_vm" "x" {\n'
        '  disk {\n    # discard = "on"\n    # }\n    iothread = true\n  }\n}\n',
        encoding="utf-8",
    )
    vms, dups, perr = extract_hcl_vm_resources(tf)
    assert perr is None and dups == [] and "discard" not in extract_hcl_disks(vms[0][1])[0]
    (tmp_path / "scripts").mkdir()
    prod = tmp_path / "production.json"
    prod.write_text('{"train":"train-0.0.0","iac":"' + ("1" * 40) + '","apps":{}}\n')
    vr_tf = verify_repo(
        load_facts(FACTS_PATH), load_laws(), load_ratchet(), _CO_PATH, prod, root=tmp_path
    )
    assert any("discard=" in e for e in vr_tf.hard_errors)
    assert any("missing required scripts/ansible_pull_run.sh" in e for e in vr_tf.hard_errors)

    ok_dir = tmp_path / "svc_ok" / "services" / "a"
    ok_dir.mkdir(parents=True)
    (ok_dir / "compose.yaml").write_text(
        "services:\n  db:\n    image: valkey/valkey:8\n"
        "    mem_limit: 2g\n    memswap_limit: 2048m\n"
    )
    bad_dir = tmp_path / "svc_bad" / "services" / "b"
    bad_dir.mkdir(parents=True)
    (bad_dir / "compose.yaml").write_text(
        "services:\n  db:\n    image: mariadb:11\n    mem_limit: 2g\n"
    )
    assert extract_compose_db_swap_errors(tmp_path / "svc_ok") == (True, [])
    has_bad, bad_errs = extract_compose_db_swap_errors(tmp_path / "svc_bad")
    assert has_bad is True and any(":db " in e for e in bad_errs)

    dk_dir = tmp_path / "dk_bad" / "hosts" / "dokploy00"
    dk_dir.mkdir(parents=True)
    (dk_dir / "playbook.yml").write_text(
        "- tasks:\n"
        "    - ansible.builtin.copy:\n"
        "        dest: /etc/openbao/unseal.env\n"
        "        content: |\n"
        "          UNSEAL_BACKOFF_INITIAL_SEC=5\n"
        "          UNSEAL_BACKOFF_MULTIPLIER=2\n"
        "          UNSEAL_BACKOFF_CAP_SEC=300\n"
        "    - ansible.builtin.systemd:\n"
        "        name: infra3-openbao-unseal\n"
        "        enabled: true\n"
    )
    assert extract_dokploy_unseal_fact(tmp_path / "dk_bad")[0] == "FAIL"
    dk_ok = tmp_path / "dk_ok" / "hosts" / "dokploy00"
    dk_ok.mkdir(parents=True)
    (dk_ok / "playbook.yml").write_text(
        "- tasks:\n"
        "    - ansible.builtin.copy:\n"
        "        dest: /etc/openbao/unseal.env\n"
        "        content: |\n"
        "          UNSEAL_WAN_PROBE_INTERVAL_SEC=5\n"
        "          UNSEAL_BACKOFF_INITIAL_SEC=5\n"
        "          UNSEAL_BACKOFF_MULTIPLIER=2\n"
        "          UNSEAL_BACKOFF_CAP_SEC=1200\n"
        "    - ansible.builtin.systemd:\n"
        "        name: infra3-openbao-unseal\n"
        "        enabled: true\n"
    )
    assert extract_dokploy_unseal_fact(tmp_path / "dk_ok")[0] == "PASS"

    dk_force_false = tmp_path / "dk_force_false" / "hosts" / "dokploy00"
    dk_force_false.mkdir(parents=True)
    (dk_force_false / "playbook.yml").write_text(
        "- tasks:\n"
        "    - ansible.builtin.copy:\n"
        "        dest: /etc/openbao/unseal.env\n"
        "        force: false\n"
        "        content: |\n"
        "          UNSEAL_WAN_PROBE_INTERVAL_SEC=5\n"
        "          UNSEAL_BACKOFF_INITIAL_SEC=5\n"
        "          UNSEAL_BACKOFF_MULTIPLIER=2\n"
        "          UNSEAL_BACKOFF_CAP_SEC=1200\n"
        "    - ansible.builtin.systemd:\n"
        "        name: infra3-openbao-unseal\n"
        "        enabled: true\n"
    )
    status_ff, detail_ff = extract_dokploy_unseal_fact(tmp_path / "dk_force_false")
    assert status_ff == "FAIL" and "force: false" in detail_ff

    dk_dup = tmp_path / "dk_dup" / "hosts" / "dokploy00"
    dk_dup.mkdir(parents=True)
    (dk_dup / "playbook.yml").write_text(
        "- tasks:\n"
        "    - ansible.builtin.copy:\n"
        "        dest: /etc/openbao/unseal.env\n"
        "        content: |\n"
        "          UNSEAL_WAN_PROBE_INTERVAL_SEC=5\n"
        "          UNSEAL_BACKOFF_INITIAL_SEC=5\n"
        "          UNSEAL_BACKOFF_MULTIPLIER=2\n"
        "          UNSEAL_BACKOFF_CAP_SEC=1200\n"
        "    - ansible.builtin.systemd:\n"
        "        name: infra3-openbao-unseal\n"
        "        enabled: true\n"
        "    - ansible.builtin.systemd:\n"
        "        name: infra3-openbao-unseal\n"
        "        enabled: false\n"
    )
    assert extract_dokploy_unseal_fact(tmp_path / "dk_dup")[0] == "FAIL"

    dk_disabled = tmp_path / "dk_disabled" / "hosts" / "dokploy00"
    dk_disabled.mkdir(parents=True)
    (dk_disabled / "playbook.yml").write_text(
        "- tasks:\n"
        "    - ansible.builtin.copy:\n"
        "        dest: /etc/openbao/unseal.env\n"
        "        content: |\n"
        "          UNSEAL_WAN_PROBE_INTERVAL_SEC=5\n"
        "          UNSEAL_BACKOFF_INITIAL_SEC=5\n"
        "          UNSEAL_BACKOFF_MULTIPLIER=2\n"
        "          UNSEAL_BACKOFF_CAP_SEC=1200\n"
        "    - ansible.builtin.systemd:\n"
        "        name: infra3-openbao-unseal\n"
        "        enabled: true\n"
        "        state: stopped\n"
    )
    assert extract_dokploy_unseal_fact(tmp_path / "dk_disabled")[0] == "FAIL"

    script = tmp_path / "scripts" / "ansible_pull_run.sh"
    script.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    assert extract_ansible_pull_script_errors(tmp_path) == []

    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text(
        "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: ./.github/actions/evil\n"
    )
    assert any("missing local action manifest" in e for e in validate_workflows(tmp_path))
    act = tmp_path / ".github" / "actions" / "evil"
    act.mkdir(parents=True)
    (act / "action.yml").write_text(
        "runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4\n"
    )
    assert any("unpinned-uses" in e for e in validate_workflows(tmp_path))

    # A called workflow is a file: only a job may name one, and only under .github/workflows.
    (tmp_path / "stray.yml").write_text("on: workflow_call\njobs: {}\n")
    as_job, as_step = "    uses: {}\n", "    steps:\n      - uses: {}\n"
    for form, ref, resolves in (
        (as_job, "./.github/workflows/ci.yml", True),
        (as_step, "./.github/workflows/ci.yml", False),
        (as_job, "./.github/workflows/ghost.yml", False),
        (as_job, "./stray.yml", False),
    ):
        (wf / "caller.yml").write_text("on: push\njobs:\n  c:\n" + form.format(ref))
        errs = validate_workflows(tmp_path)
        assert any("missing local action manifest" in e and ref in e for e in errs) is not resolves
    (wf / "caller.yml").unlink()

    (tmp_path / "broken_link").symlink_to(tmp_path / "nonexistent")
    ts_ula = "fd7a" + ":115c:a1e0::1234"
    padded_ip = "010.073" + ".001.040"
    (tmp_path / "leak.md").write_text(f"addr {ts_ula} and {padded_ip}\n")
    hyg = validate_public_hygiene(tmp_path)
    assert any("broken symlink" in e for e in hyg)
    assert any("Tailscale IPv6 ULA" in e for e in hyg)
    assert any("zero-padded" in e for e in hyg)


def test_production_json_ancestry_check(tmp_path: Path) -> None:
    repo = tmp_path / "r"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "t@users.noreply.github.com"], check=True
    )
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    (repo / "f").write_text("base\n")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "base"], check=True)
    base_sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feature"], check=True)
    (repo / "f").write_text("feat\n")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "feat"], check=True)
    feat_sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    p_feat = tmp_path / "p_feat.json"
    p_feat.write_text(f'{{"train":"train-0.0.0","iac":"{feat_sha}","apps":{{}}}}\n')
    assert any(
        "not an ancestor of refs/heads/main" in e
        for e in validate_production_json(p_feat, repo_root=repo)
    )
    p_base = tmp_path / "p_base.json"
    p_base.write_text(f'{{"train":"train-0.0.0","iac":"{base_sha}","apps":{{}}}}\n')
    assert validate_production_json(p_base, repo_root=repo) == []


@pytest.mark.proof
def test_unseal_probe_interval_above_limit_fails_formal_cli(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    mutated = tmp_path / "repo"
    shutil.copytree(
        repo_root,
        mutated,
        symlinks=True,
        ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__", "*.pyc", ".pytest_cache"),
    )
    pin_canary_to_production(mutated)
    pb_path = mutated / "hosts" / "dokploy00" / "playbook.yml"
    pb_text = pb_path.read_text(encoding="utf-8")
    assert "UNSEAL_WAN_PROBE_INTERVAL_SEC=5" in pb_text
    pb_path.write_text(
        pb_text.replace("UNSEAL_WAN_PROBE_INTERVAL_SEC=5", "UNSEAL_WAN_PROBE_INTERVAL_SEC=30", 1),
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, "-m", "formal.engine", "verify"],
        cwd=str(mutated),
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(mutated)},
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0
    assert "UNSEAL_WAN_PROBE_INTERVAL_SEC=30" in proc.stdout + proc.stderr


@pytest.mark.proof
def test_ci_nonprod_policy_escalation_fails_formal_check_cli(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    mutated = tmp_path / "repo"
    shutil.copytree(
        repo_root,
        mutated,
        symlinks=True,
        ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__", "*.pyc", ".pytest_cache"),
    )
    pin_canary_to_production(mutated)
    prod_tf = mutated / "stacks" / "15-secrets" / "prod" / "main.tf"
    old_text = prod_tf.read_text(encoding="utf-8")
    target = '    path "sys/policies/*" {\n      capabilities = ["deny"]\n    }'
    assert target in old_text
    injected = (
        '    path "sys/policies/acl/infra3-staging-*" {\n'
        '      capabilities = ["create", "read", "update", "delete", "list"]\n'
        "    }\n"
        '    path "auth/approle/role/infra3-staging-*" {\n'
        '      capabilities = ["create", "read", "update", "delete", "list"]\n'
        "    }"
    )
    prod_tf.write_text(old_text.replace(target, injected, 1), encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, "-m", "formal.engine", "verify"],
        cwd=str(mutated),
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(mutated)},
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0
    combined = proc.stdout + proc.stderr
    assert "R-011 [V-M2-01]" in combined
    assert "policy_escalation_write" in combined

    # Verify shortened prefix globs, app-level wildcards, duplicate paths, and nested braces fail.
    anchor = '    path "sys/auth" {\n      capabilities = ["read"]\n    }'
    assert anchor in old_text
    bypass_cases = [
        'path "kv/data/canary/*" { capabilities = ["read", "list"] }',
        'path "kv/data/+/prod*" { capabilities = ["read"] }',
        'path "sys/polic*" { capabilities = ["create", "update"] }',
        'path "auth/approle/*" { capabilities = ["create", "update"] }',
        'path "sys/policies/*" { capabilities = ["create"] }',
        (
            'path "auth/approle/role/*" {\n'
            '      capabilities = ["create"]\n'
            '      allowed_parameters = { "token_policies" = [] }\n'
            "    }"
        ),
    ]
    facts = load_facts(FACTS_PATH)
    for snippet in bypass_cases:
        prod_tf.write_text(
            old_text.replace(anchor, f"{anchor}\n    {snippet}", 1), encoding="utf-8"
        )
        assert extract_staging_secret_escalation_errors(mutated, facts=facts), snippet


@pytest.mark.proof
def test_disabled_or_optional_env_host_backup_timer_fails_r021(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    mutated = tmp_path / "repo"
    shutil.copytree(
        repo_root,
        mutated,
        symlinks=True,
        ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__", "*.pyc", ".pytest_cache"),
    )
    pin_canary_to_production(mutated)
    data_pb = mutated / "hosts" / "data00" / "playbook.yml"
    orig_text = data_pb.read_text(encoding="utf-8")
    live_ratchet = load_ratchet()

    # 1. Optional EnvironmentFile=-/etc/infra3/backup.env (silent skip) must fail R-021 [V-M3-03].
    data_pb.write_text(
        orig_text.replace(
            "EnvironmentFile=/etc/infra3/backup.env",
            "EnvironmentFile=-/etc/infra3/backup.env",
            1,
        ),
        encoding="utf-8",
    )
    vr_opt = verify_repo(load_facts(FACTS_PATH), load_laws(), live_ratchet, root=mutated)
    assert any(
        e.startswith("R-021 [V-M3-03]:") and "EnvironmentFile" in e for e in vr_opt.hard_errors
    )

    # 2. Disabling infra3-backup-verify.timer must fail R-021 [V-M3-03].
    data_pb.write_text(
        orig_text.replace(
            "name: infra3-backup-verify.timer\n        daemon_reload: true\n        enabled: true",
            "name: infra3-backup-verify.timer\n        daemon_reload: true\n        enabled: false",
            1,
        ),
        encoding="utf-8",
    )
    timer_errs = extract_host_backup_timer_errors(mutated)
    assert any("infra3-backup-verify.timer" in e for e in timer_errs), timer_errs


def _copy_pinned_repo(tmp_path: Path) -> tuple[Path, Path, str, str]:
    repo_root = Path(__file__).resolve().parents[1]
    mutated = tmp_path / "repo"
    shutil.copytree(
        repo_root,
        mutated,
        symlinks=True,
        ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__", "*.pyc", ".pytest_cache"),
    )
    prod_path = mutated / "production.json"
    prod_tag, pinned_digest = pin_canary_to_production(mutated)
    return mutated, prod_path, prod_tag, pinned_digest


@pytest.mark.proof
def test_r020_workflow_hooks_and_digest_breakages_fail_closed(tmp_path: Path) -> None:
    """Deliberate mutations to R-020 workflow, hooks, digest, and reset SLA fail closed."""
    mutated, prod_path, prod_tag, pinned_digest = _copy_pinned_repo(tmp_path)
    facts, laws, ratchet = load_facts(FACTS_PATH), load_laws(), load_ratchet()
    orig_prod = prod_path.read_text(encoding="utf-8")
    canary_compose = mutated / "services" / "canary" / "compose.yaml"

    # Baseline copy passes cleanly.
    vr_base = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert vr_base.hard_errors == []

    # 1. R-020: cancel-in-progress: true tears OpenTofu lock / serial lane (extractor check).
    iac_wf = mutated / ".github" / "workflows" / "iac.yml"
    orig_iac = iac_wf.read_text(encoding="utf-8")
    bad_iac = orig_iac.replace("cancel-in-progress: false", "cancel-in-progress: true", 1)
    iac_wf.write_text(bad_iac, encoding="utf-8")
    rt_cancel = extract_release_train_facts(mutated, prod_path)
    assert rt_cancel["errors"] and any("cancel-in-progress" in e for e in rt_cancel["errors"])
    iac_wf.write_text(orig_iac, encoding="utf-8")

    # 2. R-020: stack_converge is honestly writes=True (allowed once on deploy.op);
    # mounting a second writer, empty deploy.op, or any post/audit writer fails closed (#115).
    from formal.model.extractors.release_train import RELEASE_TASKS

    assert RELEASE_TASKS["stack_converge"].writes is True
    assert "dual_mode_triggers_all_envs" not in vr_base.assumed_facts
    assert "preview_ephemeral_destroyed_after_run" not in vr_base.assumed_facts
    assert "red_or_empty_preview_mints_train" not in vr_base.assumed_facts

    two_op_writers = dict(RELEASE_TRAIN_HOOKS)
    two_op_writers[("production", "deploy", "op")] = ("stack_converge", "app_verify")
    rt_two = extract_release_train_facts(mutated, prod_path, hooks=two_op_writers)
    assert rt_two["prod_hook_mutating_task_count"] >= 1
    assert any(
        "Hook(production,deploy,op) mounts mutating task 'app_verify'" in e
        for e in rt_two["errors"]
    )

    empty_op_hooks = dict(RELEASE_TRAIN_HOOKS)
    empty_op_hooks[("production", "deploy", "op")] = ()
    rt_empty_op = extract_release_train_facts(mutated, prod_path, hooks=empty_op_hooks)
    assert rt_empty_op["dual_mode_triggers_all_envs"] is False

    bad_hooks = dict(RELEASE_TRAIN_HOOKS)
    bad_hooks[("production", "deploy", "post")] = ("health_probe", "app_verify")
    rt_bad = extract_release_train_facts(mutated, prod_path, hooks=bad_hooks)
    assert rt_bad["prod_hook_mutating_task_count"] >= 1
    assert any("mounts mutating task 'app_verify'" in e for e in rt_bad["errors"])

    unknown_hooks = dict(RELEASE_TRAIN_HOOKS)
    unknown_hooks[("staging", "deploy", "post")] = ("nonexistent_task",)
    rt_unknown = extract_release_train_facts(mutated, prod_path, hooks=unknown_hooks)
    assert rt_unknown["dual_mode_triggers_all_envs"] is False
    assert rt_unknown["preview_ephemeral_destroyed_after_run"] is False

    orig_canary = canary_compose.read_text(encoding="utf-8")
    bad_canary = (
        f"# spoofed :{prod_tag}@{pinned_digest}\n"
        + orig_canary.replace(f":{prod_tag}@{pinned_digest}", ":v9.9.9@sha256:" + ("b" * 64))
    )
    canary_compose.write_text(bad_canary, encoding="utf-8")
    rt_spoof = extract_release_train_facts(mutated, prod_path)
    assert rt_spoof["train_manifest_digest_identical_across_envs"] is False
    canary_compose.write_text(orig_canary, encoding="utf-8")

    prod_path.write_text(
        orig_prod.replace(pinned_digest, "sha256:" + ("f" * 64), 1),
        encoding="utf-8",
    )
    rt_dig = extract_release_train_facts(mutated, prod_path)
    assert rt_dig["train_manifest_digest_identical_across_envs"] is False
    prod_path.write_text(orig_prod, encoding="utf-8")

    # 3. R-002 + R-020: raising or dynamically overriding RESET_SLA_SECONDS fails both laws.
    reset_sh = mutated / "scripts" / "staging_reset.sh"
    orig_reset = reset_sh.read_text(encoding="utf-8")
    bad_reset = orig_reset.replace("RESET_SLA_SECONDS=300", "RESET_SLA_SECONDS=600", 1)
    reset_sh.write_text(bad_reset, encoding="utf-8")
    assert extract_staging_reset_sla_sec(mutated) == (600, None)

    # Batch all 3 non-overlapping file mutations into one end-to-end verify_repo() solve.
    iac_wf.write_text(bad_iac, encoding="utf-8")
    canary_compose.write_text(bad_canary, encoding="utf-8")
    vr_combo = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert any(
        e.startswith("R-020 [V-M2-07]:") and "no_cancel_in_progress" in e
        for e in vr_combo.hard_errors
    ), vr_combo.hard_errors
    assert any(
        e.startswith("R-020 [V-M2-07]:") and "same_manifest_and_digest_across_envs" in e
        for e in vr_combo.hard_errors
    ), vr_combo.hard_errors
    assert any(e.startswith("R-002 [V-M2-07]:") for e in vr_combo.hard_errors), vr_combo.hard_errors
    assert any(
        e.startswith("R-020 [V-M2-07]:") and "staging_reset" in e
        for e in vr_combo.hard_errors
    ), vr_combo.hard_errors

    iac_wf.write_text(orig_iac, encoding="utf-8")
    canary_compose.write_text(orig_canary, encoding="utf-8")
    reset_sh.write_text(orig_reset + "\nexport RESET_SLA_SECONDS=999\n", encoding="utf-8")
    assert extract_staging_reset_sla_sec(mutated)[1] is not None
    reset_sh.write_text(orig_reset, encoding="utf-8")


def _init_r020_git_probe(
    tmp_path: Path,
) -> tuple[Path, Path, str, str, str, str, str, str]:
    git_dir, git_prod, prod_tag, pinned_digest = _copy_pinned_repo(tmp_path)
    orig_prod = git_prod.read_text(encoding="utf-8")
    orig_canary = (git_dir / "services" / "canary" / "compose.yaml").read_text(encoding="utf-8")
    iac_sha = json.loads(orig_prod)["iac"]
    subprocess.run(["git", "-C", str(git_dir), "init", "-b", "main"], check=True)
    subprocess.run(
        ["git", "-C", str(git_dir), "config", "user.email", "t@users.noreply.github.com"],
        check=True,
    )
    subprocess.run(["git", "-C", str(git_dir), "config", "user.name", "T"], check=True)
    subprocess.run(["git", "-C", str(git_dir), "add", "services/canary/compose.yaml"], check=True)
    subprocess.run(["git", "-C", str(git_dir), "commit", "-m", "iac-pin"], check=True)
    pinned_sha = subprocess.run(
        ["git", "-C", str(git_dir), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    git_prod.write_text(orig_prod.replace(iac_sha, pinned_sha), encoding="utf-8")
    return git_dir, git_prod, orig_prod, orig_canary, prod_tag, pinned_digest, iac_sha, pinned_sha


@pytest.mark.proof
def test_r020_staging_pin_upgrade_downgrade_and_uncommitted_app(tmp_path: Path) -> None:
    """Staging upgrade passes; downgrade and uncommitted prod app fail closed."""
    git_dir, git_prod, orig_prod, orig_canary, prod_tag, pinned_digest, iac_sha, pinned_sha = (
        _init_r020_git_probe(tmp_path)
    )
    facts, laws, ratchet = load_facts(FACTS_PATH), load_laws(), load_ratchet()
    canary_compose = git_dir / "services" / "canary" / "compose.yaml"
    stg_vars = git_dir / "stacks" / "30-apps" / "staging" / "variables.tf"
    orig_stg_vars = stg_vars.read_text(encoding="utf-8")
    next_dig = "sha256:" + ("a" * 64)
    release, patch = prod_tag.rsplit(".", 1)
    newer_tag = f"{release}.{int(patch) + 1}"

    # Non-prod staging upgrade (>= prod_pin) passes without deadlocking production.json.
    canary_compose.write_text(
        orig_canary.replace(f":{prod_tag}@{pinned_digest}", f":{newer_tag}@{next_dig}"),
        encoding="utf-8",
    )
    stg_vars.write_text(
        orig_stg_vars.replace(f'"{prod_tag}"', f'"{newer_tag}"').replace(pinned_digest, next_dig),
        encoding="utf-8",
    )
    vr_stg_bump = verify_repo(facts, laws, ratchet, production_path=git_prod, root=git_dir)
    assert vr_stg_bump.hard_errors == []

    # Downgrading the candidate below the production pin fails red_rollback_ge_prod_pin.
    canary_compose.write_text(
        orig_canary.replace(f":{prod_tag}@{pinned_digest}", f":v4.17.0@{next_dig}"),
        encoding="utf-8",
    )
    stg_vars.write_text(
        orig_stg_vars.replace(f'"{prod_tag}"', '"v4.17.0"').replace(pinned_digest, next_dig),
        encoding="utf-8",
    )
    vr_downgrade = verify_repo(facts, laws, ratchet, production_path=git_prod, root=git_dir)
    assert any(
        e.startswith("R-020 [V-M2-07]:") and "red_rollback_ge_prod_pin" in e
        for e in vr_downgrade.hard_errors
    )

    # Onboarding a new app in production.json without advancing .iac fails closed.
    canary_compose.write_text(orig_canary, encoding="utf-8")
    stg_vars.write_text(orig_stg_vars, encoding="utf-8")
    new_app_dir = git_dir / "services" / "newapp"
    new_app_dir.mkdir(parents=True)
    (new_app_dir / "compose.yaml").write_text(orig_canary, encoding="utf-8")
    git_prod.write_text(
        orig_prod.replace(iac_sha, pinned_sha).replace(
            '"apps": {',
            '"apps": {"newapp": {"version": "v4.18.4", "images": {"app": "'
            + pinned_digest
            + '"}}, ',
            1,
        ),
        encoding="utf-8",
    )
    vr_uncommitted_app = verify_repo(facts, laws, ratchet, production_path=git_prod, root=git_dir)
    assert any(
        e.startswith("R-020 [V-M2-07]:")
        and "same_manifest_and_digest_across_envs" in e
        and "newapp" in e
        for e in vr_uncommitted_app.hard_errors
    ), vr_uncommitted_app.hard_errors


@pytest.mark.proof
def test_r022_sources_and_tf_wiring_breakages_fail_closed(tmp_path: Path) -> None:
    """Deliberate mutations to R-022 sources.json and watchdog.tf wiring fail closed."""
    mutated, prod_path, _prod_tag, _pinned_digest = _copy_pinned_repo(tmp_path)
    facts, laws, ratchet = load_facts(FACTS_PATH), load_laws(), load_ratchet()

    wd_sources = mutated / "services" / "watchdog" / "sources.json"
    orig_sources = wd_sources.read_text(encoding="utf-8")
    mutated_sources = orig_sources.replace('"maxAgeSeconds": 180', '"maxAgeSeconds": 5400', 1)
    assert mutated_sources != orig_sources
    wd_sources.write_text(mutated_sources, encoding="utf-8")
    vr_age = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert any(
        e.startswith("R-022 [V-M2-09]:") and "p0_detect_plus_human_le_recovery" in e
        for e in vr_age.hard_errors
    )
    # A value the Worker's Number() cannot read is a reported violation, not a traceback.
    for idx, (seconds, bad) in enumerate((("180", "null"), ("93600", '"26h"'))):
        old = f'"maxAgeSeconds": {seconds}'
        assert old in orig_sources
        wd_sources.write_text(
            orig_sources.replace(old, f'"maxAgeSeconds": {bad}', 1), encoding="utf-8"
        )
        mon = extract_monitoring_and_watchdog_facts(mutated, facts, production_path=prod_path)
        assert any("must be a non-negative integer" in e for e in mon["errors"]), (
            bad,
            mon["errors"],
        )
        if idx == 0:
            vr_type = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
            assert any(
                e.startswith("R-022 [V-M2-09]:") and "must be a non-negative integer" in e
                for e in vr_type.hard_errors
            ), (bad, vr_type.hard_errors)
    wd_sources.write_text(orig_sources, encoding="utf-8")

    # The Worker binding must stay fed from sources.json, the file the extractor reads.
    wd_tf = mutated / "stacks" / "10-base" / "watchdog.tf"
    orig_tf = wd_tf.read_text(encoding="utf-8")
    for idx, (old, new) in enumerate(
        (
            ('jsondecode(file("${path.module}/../../services/watchdog/sources.json"))', "[]"),
            ("services/watchdog/sources.json", "services/watchdog/other.json"),
            ("text = local.watchdog_heartbeats_json", 'text = "[]"'),
        )
    ):
        assert old in orig_tf
        wd_tf.write_text(orig_tf.replace(old, new, 1), encoding="utf-8")
        mon = extract_monitoring_and_watchdog_facts(mutated, facts, production_path=prod_path)
        assert mon["static_chain_wired"] is False, (new, mon)
        assert any("WATCHDOG_HEARTBEATS_JSON must be" in e for e in mon["errors"]), (
            new,
            mon["errors"],
        )
        if idx == 0:
            vr_wiring = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
            assert any(
                e.startswith("R-022 [V-M2-09]:") and "WATCHDOG_HEARTBEATS_JSON must be" in e
                for e in vr_wiring.hard_errors
            ), (new, vr_wiring.hard_errors)
    wd_tf.write_text(orig_tf, encoding="utf-8")


@pytest.mark.proof
def test_r022_runner_worker_and_report_breakages_fail_closed(tmp_path: Path) -> None:
    """Deliberate mutations to R-022 alert_runner, worker.js, and watchdog_report fail closed."""
    mutated, prod_path, _prod_tag, _pinned_digest = _copy_pinned_repo(tmp_path)
    facts, laws, ratchet = load_facts(FACTS_PATH), load_laws(), load_ratchet()

    runner_py = mutated / "services" / "otlp" / "alert_runner.py"
    orig_runner = runner_py.read_text(encoding="utf-8")
    bad_runner = orig_runner.replace('missing_fields.append("disk_pct")', "pass", 1)
    runner_py.write_text(bad_runner, encoding="utf-8")
    mon_runner = extract_monitoring_and_watchdog_facts(mutated, facts, production_path=prod_path)
    assert mon_runner["missing_or_stale_signal_evaluates_green"] is True
    assert mon_runner["errors"] == []
    runner_py.write_text(orig_runner, encoding="utf-8")

    wd_js = mutated / "services" / "watchdog" / "worker.js"
    orig_wd = wd_js.read_text(encoding="utf-8")
    bad_wd_backdate = (
        orig_wd.replace(
            "function updateOutages(existing, down, nowMs) {",
            "function updateOutages(existing, down, nowMs, prodHb) {",
            1,
        )
        .replace(
            "start: nowMs,",
            "start: prodHb?.ts_ms ? Number(prodHb.ts_ms) : nowMs,",
            1,
        )
        .replace(
            "updateOutages(cronMeta.outages || [], isOutage, nowMs);",
            "updateOutages(cronMeta.outages || [], isOutage, nowMs, prodHb);",
            1,
        )
    )
    wd_js.write_text(bad_wd_backdate, encoding="utf-8")
    mon_bd = extract_monitoring_and_watchdog_facts(mutated, facts, production_path=prod_path)
    assert mon_bd["sla_ledger_backdates_coalesce_window"] is True
    assert mon_bd["errors"] == []

    assert "if (failures.length > 0 && env.ALERT_WEBHOOK_URL)" in orig_wd
    bad_wd_wh = orig_wd.replace(
        "if (failures.length > 0 && env.ALERT_WEBHOOK_URL)",
        "if (env.ALERT_WEBHOOK_URL)",
        1,
    )
    wd_js.write_text(bad_wd_wh, encoding="utf-8")
    mon_wh = extract_monitoring_and_watchdog_facts(mutated, facts, production_path=prod_path)
    assert mon_wh["im_channel_alerts_only_on_real_fault"] is False
    assert mon_wh["errors"] == []

    assert "if (failures.length > 0 && hasFeishu)" in orig_wd
    wd_js.write_text(
        orig_wd.replace("if (failures.length > 0 && hasFeishu)", "if (hasFeishu)", 1),
        encoding="utf-8",
    )
    mon_feishu = extract_monitoring_and_watchdog_facts(mutated, facts, production_path=prod_path)
    assert mon_feishu["im_channel_alerts_only_on_real_fault"] is False
    wd_js.write_text(orig_wd, encoding="utf-8")

    rep_py = mutated / "scripts" / "watchdog_report.py"
    orig_rep = rep_py.read_text(encoding="utf-8")
    bad_rep = orig_rep.replace(
        "safe_codes = sanitize_public_problems(problems)",
        "safe_codes = problems",
        1,
    )
    rep_py.write_text(bad_rep, encoding="utf-8")
    mon_rep = extract_monitoring_and_watchdog_facts(mutated, facts, production_path=prod_path)
    assert mon_rep["monitor_public_surface_leaks_raw_detail"] is True
    assert mon_rep["errors"] == []

    # Combine all 3 orthogonal file mutations into one end-to-end R-022 verify_repo solve.
    runner_py.write_text(bad_runner, encoding="utf-8")
    wd_js.write_text(
        bad_wd_backdate.replace(
            "if (failures.length > 0 && env.ALERT_WEBHOOK_URL)",
            "if (env.ALERT_WEBHOOK_URL)",
            1,
        ),
        encoding="utf-8",
    )
    vr_combo = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    for tag in (
        "tri_state_missing_or_stale_never_green",
        "sla_ledger_no_coalesce_backdating",
        "im_alerts_only_on_real_fault",
        "public_fallback_enum_sanitized",
    ):
        assert any(
            e.startswith("R-022 [V-M2-09]:") and tag in e for e in vr_combo.hard_errors
        ), (tag, vr_combo.hard_errors)


@pytest.mark.proof
def test_r017_and_r025_hygiene_pin_and_glue_breakages_fail_closed(tmp_path: Path) -> None:
    """Deliberate mutations to R-017 action pins/hygiene and R-025 glue ratio fail closed."""
    from formal.model.extractors.common import extract_glue_to_compose_ratio_facts

    mutated, prod_path, _prod_tag, _pinned_digest = _copy_pinned_repo(tmp_path)
    facts, laws, ratchet = load_facts(FACTS_PATH), load_laws(), load_ratchet()

    # Check docker:// unpinned workflow action first in isolation.
    ci_yml = mutated / ".github" / "workflows" / "ci.yml"
    orig_ci = ci_yml.read_text(encoding="utf-8")
    pinned = re.search(r"actions/checkout@[0-9a-f]{40}", orig_ci)
    assert pinned
    ci_yml.write_text(
        orig_ci.replace(pinned.group(0), "docker://alpine:3.20", 1),
        encoding="utf-8",
    )
    werrs: list[str] = []
    assert _check_workflows_hygiene(mutated, werrs)[0] is False and werrs

    # Apply all 4 non-overlapping R-017 / R-025 mutations together after checking extractors.
    bloat_sh = mutated / "stacks" / "bloat_glue.sh"
    bloat_sh.write_text("#!/usr/bin/env bash\n" + ("echo glue\n" * 2000), encoding="utf-8")
    dup_sh = mutated / "scripts" / "app_verify_custom.sh"
    dup_sh.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    gr = extract_glue_to_compose_ratio_facts(mutated, app_task_owners_ok=True)
    assert gr["glue_lines"] > gr["compose_lines"] * 4 and gr["duplicates_app_glue"] is True

    ci_yml.write_text(
        orig_ci.replace(pinned.group(0), "actions/checkout@v4", 1),
        encoding="utf-8",
    )
    werrs_v4: list[str] = []
    assert _check_workflows_hygiene(mutated, werrs_v4)[0] is False and werrs_v4

    leak_doc = mutated / "docs" / "leak.md"
    leak_doc.parent.mkdir(parents=True, exist_ok=True)
    leak_doc.write_text("/" + "home/alice/secret\n", encoding="utf-8")
    assert validate_public_hygiene(mutated, facts=facts)

    vr_combo = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    for prefix, tag in (
        ("R-025 [V-M3-07]:", "glue_to_compose_ratio_le_bound"),
        ("R-025 [V-M3-07]:", "no_duplicate_app_test_glue"),
        ("R-017 [V-M1-01]:", "actions_sha_pinned"),
        ("R-017 [V-M1-01]:", "public_hygiene_clean"),
    ):
        assert any(e.startswith(prefix) and tag in e for e in vr_combo.hard_errors), (
            prefix,
            tag,
            vr_combo.hard_errors,
        )


@pytest.mark.proof
def test_untracked_literal_bypass_fails_closed(tmp_path: Path) -> None:
    # The detector lives in the locked engine and catches direct, folded, branched, update(), and
    # helper dicts across unlocked formal/model extractors (#113).
    assert detect_untracked_ir_literals.__module__ == "formal.engine.registry"
    assert RepoIR.__module__ == "formal.engine.registry"
    assert detect_untracked_ir_literals() == []
    fake_ir = tmp_path / "fake_ir.py"
    fake_ir.write_text(
        "def extract_foo():\n"
        "    return {'present': True, 'always_false_key': False}\n"
        "def f(ir, b, cond):\n"
        "    ir.scalar_bindings['via_attr'] = not False\n"
        "    b.update({'via_update': True})\n"
        "    if cond:\n"
        "        b['same_in_both_branches'] = bool(1)\n"
        "    else:\n"
        "        b['same_in_both_branches'] = True\n",
        encoding="utf-8",
    )
    bypass_errs = "\n".join(detect_untracked_ir_literals((fake_ir,)))
    for expected_tok in (
        "always_false_key",
        "via_attr",
        "forbidden update()",
        "same_in_both_branches",
    ):
        assert expected_tok in bypass_errs, bypass_errs

    # Publishing an internal *.in.<domain> record in stacks/ fails R-012 (real HCL extraction).
    facts, laws, ratchet = load_facts(FACTS_PATH), load_laws(), load_ratchet()
    sdir = tmp_path / "stacks" / "10-base"
    sdir.mkdir(parents=True)
    (tmp_path / "names.json").write_text(
        (Path(__file__).resolve().parents[1] / "names.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (sdir / "bad_dns.tf").write_text(
        'resource "cloudflare_dns_record" "leak" {\n'
        '  zone_id = "z"\n  name = "bao.in.zitian.party"\n  type = "CNAME"\n  content = "x"\n}\n',
        encoding="utf-8",
    )
    vr_dns = verify_repo(facts, laws, ratchet, codeowners_path=_CO_PATH, root=tmp_path)
    assert any(
        e.startswith("R-012 [V-M1-01]:") and "public_internal_dns" in e
        for e in vr_dns.hard_errors
    )


def test_per_stack_plan_verifier_15_secrets_foundation_and_uncovered(
    tmp_path: Path, capsys: object
) -> None:
    import json

    valid_ci_nonprod = (
        'path "kv/data/+/staging/*" '
        '{ capabilities = ["create", "read", "update", "delete", "list"] }\n'
        'path "kv/metadata/+/staging/*" '
        '{ capabilities = ["create", "read", "update", "delete", "list"] }\n'
        'path "sys/mounts" { capabilities = ["read"] }\n'
        'path "sys/mounts/*" { capabilities = ["read"] }\n'
        'path "sys/auth" { capabilities = ["read"] }\n'
        'path "kv/data/+/production/*" { capabilities = ["deny"] }\n'
        'path "kv/metadata/+/production/*" { capabilities = ["deny"] }\n'
        'path "sys/policies/*" { capabilities = ["deny"] }\n'
        'path "auth/approle/role/*" { capabilities = ["deny"] }\n'
    )
    normal_secrets_plan = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "vault_mount.kv",
                        "type": "vault_mount",
                        "name": "kv",
                        "values": {"path": "kv", "type": "kv"},
                    },
                    {
                        "address": "vault_auth_backend.approle",
                        "type": "vault_auth_backend",
                        "name": "approle",
                        "values": {"path": "approle", "type": "approle"},
                    },
                    {
                        "address": "vault_policy.ci_nonprod",
                        "type": "vault_policy",
                        "name": "ci_nonprod",
                        "values": {"name": "infra3-ci-nonprod", "policy": valid_ci_nonprod},
                    },
                    {
                        "address": 'vault_policy.staging_apps["canary:staging"]',
                        "type": "vault_policy",
                        "name": "staging_apps",
                        "index": "canary:staging",
                        "values": {
                            "name": "infra3-staging-canary",
                            "policy": (
                                'path "kv/data/canary/staging/app" { capabilities = ["read"] }\n'
                                'path "kv/data/+/production/*" { capabilities = ["deny"] }\n'
                            ),
                        },
                    },
                    {
                        "address": 'vault_policy.prod_apps["canary:production"]',
                        "type": "vault_policy",
                        "name": "prod_apps",
                        "index": "canary:production",
                        "values": {
                            "name": "infra3-production-canary",
                            "policy": (
                                'path "kv/data/canary/production/app" { capabilities = ["read"] }\n'
                                'path "kv/data/+/staging/*" { capabilities = ["deny"] }\n'
                            ),
                        },
                    },
                ]
            }
        },
        "resource_changes": [],
    }
    res_ok = verify_stack_plan("stacks/15-secrets/prod", normal_secrets_plan)
    assert res_ok.status == "PASS" and res_ok.errors == []

    # Case 1 (#79): plan deletes vault_mount.kv -> rejected by R-021, zero false R-019 error.
    del_mount_plan = copy.deepcopy(normal_secrets_plan)
    del_mount_plan["resource_changes"] = [
        {
            "address": "vault_mount.kv",
            "type": "vault_mount",
            "name": "kv",
            "change": {"actions": ["delete"], "before": {"path": "kv"}, "after": None},
        }
    ]
    res_del = verify_stack_plan("stacks/15-secrets/prod", del_mount_plan)
    assert res_del.status == "FAIL"
    assert any(e.startswith("R-021 [V-M2-02]:") and "vault_mount.kv" in e for e in res_del.errors)
    assert not any(e.startswith("R-019") for e in res_del.errors)

    # Case 2 (#79): plan has a policy with path "*" -> rejected by R-011, zero R-019, zero leak.
    star_plan = copy.deepcopy(normal_secrets_plan)
    secret_canary = "TOP_SECRET_DO_NOT_ECHO_9911"
    star_plan["planned_values"]["root_module"]["resources"].append(
        {
            "address": "vault_policy.backdoor",
            "type": "vault_policy",
            "name": "backdoor",
            "values": {
                "name": "infra3-production-canary",
                "secret_token": secret_canary,
                "policy": (
                    'path "*" { capabilities = ["create", "read", "update", "delete", "sudo"] }'
                ),
            },
        }
    )
    res_star = verify_stack_plan("stacks/15-secrets/prod", star_plan)
    assert res_star.status == "FAIL"
    assert any(e.startswith("R-011 [V-M2-01]:") for e in res_star.errors)
    assert not any(e.startswith("R-019") for e in res_star.errors)
    assert all(secret_canary not in e for e in res_star.errors)

    # Case 2b: audit vectors — label/name swap, cross-app read, /* comment */ "*", AppRole root,
    # and resource_changes create with after=None all fail closed under R-011.
    lbl_swap = copy.deepcopy(normal_secrets_plan)
    lbl_swap["planned_values"]["root_module"]["resources"].append(
        {
            "address": 'vault_policy.prod_apps["canary:staging"]',
            "type": "vault_policy",
            "name": "prod_apps",
            "values": {
                "name": "infra3-staging-canary",
                "policy": 'path "kv/data/canary/production/app" { capabilities = ["read"] }',
            },
        }
    )
    assert verify_stack_plan("stacks/15-secrets/prod", lbl_swap).status == "FAIL"

    cross_app = copy.deepcopy(normal_secrets_plan)
    cross_app["planned_values"]["root_module"]["resources"][4]["values"]["policy"] = (
        'path "kv/data/finance_report/production/app" { capabilities = ["read"] }\n'
    )
    assert verify_stack_plan("stacks/15-secrets/prod", cross_app).status == "FAIL"

    comment_star = copy.deepcopy(normal_secrets_plan)
    comment_star["planned_values"]["root_module"]["resources"][3]["values"]["policy"] = (
        'path /* bypass */ "*" { capabilities = ["create", "read", "sudo"] }\n'
        'path "kv/data/canary/staging/app" { capabilities = ["read"] }\n'
    )
    assert verify_stack_plan("stacks/15-secrets/prod", comment_star).status == "FAIL"

    bad_approle = copy.deepcopy(normal_secrets_plan)
    bad_approle["planned_values"]["root_module"]["resources"].append(
        {
            "address": "vault_approle_auth_backend_role.ci_nonprod",
            "type": "vault_approle_auth_backend_role",
            "name": "ci_nonprod",
            "values": {
                "role_name": "infra3-ci-nonprod",
                "token_policies": ["root", "infra3-production-canary"],
            },
        }
    )
    assert verify_stack_plan("stacks/15-secrets/prod", bad_approle).status == "FAIL"

    after_none = copy.deepcopy(normal_secrets_plan)
    after_none["resource_changes"] = [
        {
            "address": "vault_policy.backdoor",
            "type": "vault_policy",
            "name": "backdoor",
            "change": {"actions": ["create"], "before": None, "after": None},
        }
    ]
    assert verify_stack_plan("stacks/15-secrets/prod", after_none).status == "FAIL"
    assert verify_stack_plan("stacks/99-uncovered", after_none).status == "NOT_COVERED"

    # Case 3 (#79): stack without an extractor reports NOT_COVERED (exit 2), never PASS.
    pfile = tmp_path / "plan.json"
    pfile.write_text(json.dumps(normal_secrets_plan), encoding="utf-8")
    capsys.readouterr()
    assert (
        formal_cli_main(
            ["verify-plan", "--stack", "stacks/15-secrets/prod", "--plan-json", str(pfile)]
        )
        == 0
    )
    assert "PASS:" in capsys.readouterr().out
    assert (
        formal_cli_main(
            ["verify-plan", "--stack", "stacks/99-uncovered", "--plan-json", str(pfile)]
        )
        == 2
    )
    assert "NOT_COVERED:" in capsys.readouterr().out


def test_r020_preview_timeout_over_2h_rejected(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    assert extract_release_train_facts(repo_root, repo_root / "production.json")[
        "preview_teardown_wired"
    ] is True
    shutil.copytree(repo_root / ".github", tmp_path / ".github")
    shutil.copytree(repo_root / "scripts", tmp_path / "scripts")
    iac = tmp_path / ".github" / "workflows" / "iac.yml"
    orig = iac.read_text(encoding="utf-8")
    iac.write_text(
        orig.replace("    timeout-minutes: 15\n", "    timeout-minutes: 180\n", 2),
        encoding="utf-8",
    )
    assert extract_release_train_facts(tmp_path, repo_root / "production.json")[
        "preview_teardown_wired"
    ] is False


def test_r013_non_tmpfs_secret_mount_rejected(tmp_path: Path) -> None:
    svc_dir = tmp_path / "services" / "canary"
    svc_dir.mkdir(parents=True)
    compose = svc_dir / "compose.yaml"
    valid_compose = (
        "services:\n"
        "  app:\n"
        "    volumes:\n"
        "      - sec:/secrets:ro\n"
        "volumes:\n"
        "  sec:\n"
        "    driver: local\n"
        "    driver_opts:\n"
        "      type: tmpfs\n"
        "      device: tmpfs\n"
    )
    compose.write_text(valid_compose, encoding="utf-8")
    assert extract_non_tmpfs_secret_mount_errors(tmp_path) == []

    compose.write_text(valid_compose.replace("type: tmpfs", "type: none"), encoding="utf-8")
    errs = extract_non_tmpfs_secret_mount_errors(tmp_path)
    assert errs and "secret_volume_not_tmpfs" in errs[0]

    compose.write_text(valid_compose.replace("device: tmpfs", "device: /tmp"), encoding="utf-8")
    dev_errs = extract_non_tmpfs_secret_mount_errors(tmp_path)
    assert dev_errs and "secret_volume_not_tmpfs" in dev_errs[0]

    compose.write_text(
        "services:\n"
        "  app:\n"
        "    volumes:\n"
        "      - type: bind\n"
        "        source: sec\n"
        "        target: /secrets\n"
        "volumes:\n"
        "  sec:\n"
        "    driver_opts:\n"
        "      type: tmpfs\n"
        "      device: tmpfs\n",
        encoding="utf-8",
    )
    bind_errs = extract_non_tmpfs_secret_mount_errors(tmp_path)
    assert bind_errs and "non_named_secret_mount" in bind_errs[0]


def test_r019_openbao_retry_loop_guard(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    assert extract_openbao_retry_loop_errors(repo_root) == []

    shutil.copytree(repo_root / "scripts", tmp_path / "scripts")
    shutil.copytree(repo_root / "hosts", tmp_path / "hosts")
    unseal = tmp_path / "scripts" / "openbao_unseal.sh"
    orig = unseal.read_text(encoding="utf-8")

    unseal.write_text(
        orig.replace(
            'UNSEAL_MAX_ATTEMPTS="${UNSEAL_MAX_ATTEMPTS:-0}"',
            'UNSEAL_MAX_ATTEMPTS="${UNSEAL_MAX_ATTEMPTS:-3}"',
        ),
        encoding="utf-8",
    )
    errs = extract_openbao_retry_loop_errors(tmp_path)
    assert any("retry_aborted_during_wan_outage" in e for e in errs), errs

    no_probe = orig.replace('if ! curl -fsSI --max-time 5 "$UNSEAL_WAN_PROBE_URL"', "if false")
    unseal.write_text(no_probe, encoding="utf-8")
    probe_errs = extract_openbao_retry_loop_errors(tmp_path)
    assert any("retry_aborted_during_wan_outage" in e for e in probe_errs), probe_errs


def _failing_python3(bin_dir: Path) -> Path:
    bin_dir.mkdir()
    shim = bin_dir / "python3"
    shim.write_text("#!/bin/sh\necho 'shim: no version is set' >&2\nexit 1\n", encoding="utf-8")
    shim.chmod(0o755)
    return bin_dir


def test_r019_probe_uses_this_interpreter_not_a_broken_shim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    shim_dir = _failing_python3(tmp_path / "bin")
    monkeypatch.setenv("PATH", f"{shim_dir}{os.pathsep}{os.environ['PATH']}")
    assert probe_openbao_unseal_behavior(repo_root / "scripts" / "openbao_unseal.sh") == []


def test_r019_probe_that_cannot_run_is_not_a_violation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    shim_dir = _failing_python3(tmp_path / "bin")
    # Only `python3` is broken here: `bash` and `curl` still resolve.
    monkeypatch.setattr(runtime_probes, "_probe_path", lambda: f"{shim_dir}:/usr/bin:/bin")
    errs = probe_openbao_unseal_behavior(repo_root / "scripts" / "openbao_unseal.sh")
    assert len(errs) == 1 and errs[0].startswith(f"{runtime_probes.PROBE_CANNOT_RUN}:"), errs
    assert "(python3 exited 1: shim: no version is set)" in errs[0]

    ansible_hosts._UNSEAL_PROBE_CACHE.clear()
    try:
        ir = build_repo_ir(load_facts(FACTS_PATH), load_priors(), load_laws())
    finally:
        ansible_hosts._UNSEAL_PROBE_CACHE.clear()
    assert "openbao_boot_retries_until_wan" not in ir.scalar_bindings
    assert ir.extraction_errors[("R-019", "V-M2-01")][0].startswith(
        runtime_probes.PROBE_CANNOT_RUN
    )
    assert ("R-019", "V-M2-01") not in ir.fail_context


def test_r019_probe_does_not_lend_the_verifier_packages(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    script = (repo_root / "scripts" / "openbao_unseal.sh").read_text(encoding="utf-8")
    head, body = script.split("\n", 1)
    needs_z3 = tmp_path / "openbao_unseal.sh"
    needs_z3.write_text(f"{head}\npython3 -c 'import z3' || exit 7\n{body}", encoding="utf-8")
    needs_z3.chmod(0o755)
    errs = probe_openbao_unseal_behavior(needs_z3)
    assert any("rc=7" in e for e in errs), errs


def test_r019_static_violation_survives_a_probe_that_cannot_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    found = ["dokploy_unseal_fact=PENDING:x", f"{runtime_probes.PROBE_CANNOT_RUN}: y"]
    monkeypatch.setattr(ir_phases, "extract_openbao_retry_loop_errors", lambda _root: found)
    ir = build_repo_ir(load_facts(FACTS_PATH), load_priors(), load_laws())
    assert ir.scalar_bindings["openbao_boot_retries_until_wan"] is False
    assert "dokploy_unseal_fact" in ir.fail_context[("R-019", "V-M2-01")]


def test_r023_probe_uses_this_interpreter_not_a_broken_shim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scripts = Path(__file__).resolve().parents[1] / "scripts"
    shim_dir = _failing_python3(tmp_path / "bin")
    monkeypatch.setenv("PATH", f"{shim_dir}{os.pathsep}{os.environ['PATH']}")
    probe = runtime_probes.probe_circuit_breaker_scripts(scripts / "runtime_guards.sh")
    assert probe == {
        "storage_prune_ok": True,
        "mount_ok": True,
        "systemd_ok": True,
        "snap_ok": True,
    }


def test_r024_vm_public_dns_coupling_rejected(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    assert extract_vm_public_dns_coupling_errors(repo_root) == []

    shutil.copytree(repo_root / "stacks", tmp_path / "stacks")
    cf_tf = tmp_path / "stacks" / "10-base" / "cloudflare.tf"
    orig_cf = cf_tf.read_text(encoding="utf-8")
    cf_tf.write_text(
        orig_cf.replace("for_each = local.managed_routes", "for_each = local.facts.machines"),
        encoding="utf-8",
    )
    errs = extract_vm_public_dns_coupling_errors(tmp_path)
    assert any("unsafe_dns_for_each" in e for e in errs), errs

    cf_tf.write_text(orig_cf, encoding="utf-8")
    locals_tf = tmp_path / "stacks" / "10-base" / "locals.tf"
    orig_loc = locals_tf.read_text(encoding="utf-8")
    locals_tf.write_text(
        orig_loc.replace(
            "for k, inst in local.names.instances :",
            "for k, inst in local.facts.machines :",
        ),
        encoding="utf-8",
    )
    loc_errs = extract_vm_public_dns_coupling_errors(tmp_path)
    assert any("managed_routes_tainted_by_machines" in e for e in loc_errs), loc_errs

    extra_tf = tmp_path / "stacks" / "10-base" / "extra_locals.tf"
    extra_tf.write_text("locals {\n  m_alias = local.facts.machines\n}\n", encoding="utf-8")
    locals_tf.write_text(
        orig_loc.replace(
            "managed_routes = merge(local.control_plane_routes, local.enabled_opt_in_routes)",
            "managed_routes = merge(local.control_plane_routes, local.m_alias)",
        ),
        encoding="utf-8",
    )
    alias_errs = extract_vm_public_dns_coupling_errors(tmp_path)
    assert any("managed_routes_tainted_by_machines" in e for e in alias_errs), alias_errs


def _copy_d1_repo(tmp_path: Path) -> None:
    tmp_path.mkdir(parents=True, exist_ok=True)
    repo_root = Path(__file__).resolve().parents[1]
    for rel in (
        "facts.yaml",
        "names.json",
        "production.json",
        "README.md",
        "pyproject.toml",
        ".github",
        ".agents",
        ".claude",
        "formal",
        "lib",
        "hosts",
        "modules",
        "scripts",
        "services",
        "stacks",
    ):
        src = repo_root / rel
        if src.is_dir():
            shutil.copytree(src, tmp_path / rel, symlinks=True)
        else:
            shutil.copy2(src, tmp_path / rel)


def _mutate_text(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text, (path.name, old)
    path.write_text(text.replace(old, new), encoding="utf-8")


@pytest.mark.proof
def test_r022_d1_three_table_baseline_and_plan_verifier(tmp_path: Path) -> None:
    """Real D1 3-table Watchdog proves all 30 R-022 clauses and catches plan-level regressions."""
    from copy import deepcopy

    from formal.engine.verify import verify_stack_plan

    facts = load_facts()
    laws = load_laws()
    priors = load_priors()
    ratchet = deepcopy(load_ratchet())
    _copy_d1_repo(tmp_path)

    vr_ok = verify_repo(
        facts,
        laws,
        ratchet,
        codeowners_path=tmp_path / ".github" / "CODEOWNERS",
        production_path=tmp_path / "production.json",
        root=tmp_path,
        priors=priors,
    )
    assert not [e for e in vr_ok.hard_errors if e.startswith("R-022 [V-M2-09]:")], (
        vr_ok.hard_errors
    )
    assert any(m.startswith("R-022 [V-M2-09]:") for m in vr_ok.passed_checks)

    d1_plan = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "cloudflare_d1_database.watchdog",
                        "type": "cloudflare_d1_database",
                        "name": "watchdog",
                        "values": {"name": "infra3-watchdog"},
                    },
                    {
                        "address": "cloudflare_workers_script.watchdog[0]",
                        "type": "cloudflare_workers_script",
                        "name": "watchdog",
                        "values": {
                            "script_name": "infra3-watchdog",
                            "bindings": [
                                {"type": "d1", "name": "WATCHDOG_DB", "id": "d1"},
                                {
                                    "type": "plain_text",
                                    "name": "WATCHDOG_HEARTBEATS_JSON",
                                    "text": (
                                        '[{"environment":"production",'
                                        '"name":"platform-alerting-probes",'
                                        '"intervalSeconds":60,"missMultiplier":3,'
                                        '"maxAgeSeconds":180}]'
                                    ),
                                },
                            ],
                        },
                    },
                    {
                        "address": "cloudflare_workers_cron_trigger.watchdog[0]",
                        "type": "cloudflare_workers_cron_trigger",
                        "name": "watchdog",
                        "values": {"schedules": [{"cron": "*/5 * * * *"}]},
                    },
                ]
            }
        },
        "resource_changes": [],
    }
    assert verify_stack_plan("stacks/10-base", d1_plan).status == "PASS"
    bad_hb_plan = deepcopy(d1_plan)
    hb_bind = bad_hb_plan["planned_values"]["root_module"]["resources"][1]["values"]["bindings"][1]
    assert '"maxAgeSeconds":180' in hb_bind["text"]
    hb_bind["text"] = hb_bind["text"].replace('"maxAgeSeconds":180', '"maxAgeSeconds":"3m"')
    res_bad_hb = verify_stack_plan("stacks/10-base", bad_hb_plan)
    assert res_bad_hb.status == "FAIL"
    assert any("invalid heartbeat binding" in e for e in res_bad_hb.errors), res_bad_hb.errors
    kv_leak_plan = deepcopy(d1_plan)
    kv_leak_plan["planned_values"]["root_module"]["resources"][1]["values"]["bindings"].append(
        {"type": "kv_namespace", "name": "WATCHDOG_STATE", "namespace_id": "kv"}
    )
    res_leak = verify_stack_plan("stacks/10-base", kv_leak_plan)
    assert res_leak.status == "FAIL"
    assert any("kv_bound=True" in e for e in res_leak.errors), res_leak.errors
    cron_over_plan = deepcopy(d1_plan)
    cron_over_plan["planned_values"]["root_module"]["resources"][2]["values"]["schedules"] = [
        {"cron": "*/5 * * * *"}
    ] * 5
    res_cron = verify_stack_plan("stacks/10-base", cron_over_plan)
    assert res_cron.status == "FAIL"
    assert any("cron_triggers=5" in e for e in res_cron.errors), res_cron.errors


_D1_BREAKAGE_CASES = [
    ("kv_pool", "d1_three_table_decouples_kv_pool"),
    ("hb_closed_loop", "hb_closed_loop_k_under_cron"),
    ("sla_daily_bucket", "sla_hourly_bucket_accounting"),
    ("sla_received_uncapped", "sla_hourly_bucket_accounting"),
    ("sla_bloated_column", "sla_hundred_year_footprint_within_d1"),
    ("email_period", "weekly_email_channel_heartbeat_active"),
    ("email_cap", "weekly_email_channel_heartbeat_active"),
    ("schedule_missing_daily", "schedule_table_governs_ephemeral_reports"),
    ("watchdog_wf_write", "schedule_table_governs_ephemeral_reports"),
    ("extra_sources", "sla_hundred_year_footprint_within_d1"),
]


def _copy_d1_minimal(dst: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    for rel in (
        "facts.yaml",
        "names.json",
        "production.json",
        ".github/workflows/watchdog.yml",
        "services/watchdog/worker.js",
        "services/watchdog/sources.json",
        "services/otlp/alert_runner.py",
        "services/homer/alerts.yaml",
        "scripts/watchdog_report.py",
        "stacks/10-base/watchdog.tf",
        "stacks/20-platform",
    ):
        src = repo_root / rel
        if not src.exists():
            continue
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, target, symlinks=True)
        else:
            shutil.copy2(src, target)


def _apply_d1_breakage(root: Path, case_id: str) -> None:
    wd_tf = root / "stacks" / "10-base" / "watchdog.tf"
    wd_js = root / "services" / "watchdog" / "worker.js"
    wd_sources = root / "services" / "watchdog" / "sources.json"
    wd_yml = root / ".github" / "workflows" / "watchdog.yml"

    if case_id == "kv_pool":
        kv_bind = (
            '  bindings = [\n    {\n      type = "kv_namespace"\n      name = "WATCHDOG_STATE"\n'
            '      namespace_id = "legacy"\n    },\n'
        )
        _mutate_text(wd_tf, "  bindings = [\n", kv_bind)
    elif case_id == "hb_closed_loop":
        _mutate_text(wd_sources, '"intervalSeconds": 60', '"intervalSeconds": 120')
        _mutate_text(wd_sources, '"maxAgeSeconds": 180', '"maxAgeSeconds": 360')
    elif case_id == "sla_daily_bucket":
        _mutate_text(wd_js, "Math.floor(nowSec / 3600)", "Math.floor(nowSec / 86400)")
    elif case_id == "sla_received_uncapped":
        _mutate_text(
            wd_js,
            "MIN(sla_hourly.received + 1, MAX(sla_hourly.expected, excluded.expected))",
            "sla_hourly.received + 1",
        )
    elif case_id == "sla_bloated_column":
        bloated_col = (
            "raw_dump TEXT DEFAULT '" + ("x" * 200) + "', PRIMARY KEY (source, hour_bucket)"
        )
        _mutate_text(wd_js, "PRIMARY KEY (source, hour_bucket)", bloated_col)
    elif case_id == "email_period":
        _mutate_text(
            wd_js,
            "const EMAIL_HEARTBEAT_PERIOD_SEC = 604800;",
            "const EMAIL_HEARTBEAT_PERIOD_SEC = 1209600;",
        )
    elif case_id == "email_cap":
        _mutate_text(
            wd_js, "const EMAIL_DAILY_SEND_CAP = 100;", "const EMAIL_DAILY_SEND_CAP = 150;"
        )
    elif case_id == "schedule_missing_daily":
        _mutate_text(wd_js, '  ["daily_report", 86400],\n', "")
    elif case_id == "watchdog_wf_write":
        _mutate_text(wd_yml, "contents: read", "contents: write")
    elif case_id == "extra_sources":
        data = json.loads(wd_sources.read_text(encoding="utf-8"))
        data.extend(
            {"environment": "production", "name": f"extra-source-{i}", "severity": "P2"}
            for i in range(8)
        )
        wd_sources.write_text(json.dumps(data), encoding="utf-8")
    else:
        raise AssertionError(f"unknown D1 breakage case: {case_id}")


@pytest.mark.proof
def test_r022_d1_three_table_breakage_cases(tmp_path: Path) -> None:
    """Each D1 3-table breakage flips its extractor fact and fails R-022 [V-M2-09] Z3 clauses."""
    from copy import deepcopy

    facts = load_facts()
    laws = load_laws()
    priors = load_priors()
    ratchet = deepcopy(load_ratchet())

    # 1. Verify every case individually against extract_monitoring_and_watchdog_facts.
    base_min = tmp_path / "base_min"
    _copy_d1_minimal(base_min)
    base_mon = extract_monitoring_and_watchdog_facts(
        base_min, facts, production_path=base_min / "production.json"
    )
    assert base_mon["errors"] == []

    for case_id, _want_tag in _D1_BREAKAGE_CASES:
        cdir = tmp_path / f"iso_{case_id}"
        _copy_d1_minimal(cdir)
        _apply_d1_breakage(cdir, case_id)
        mon = extract_monitoring_and_watchdog_facts(
            cdir, facts, production_path=cdir / "production.json"
        )
        assert mon["errors"] == [], (case_id, mon["errors"])
        if case_id == "kv_pool":
            assert mon["monitor_kv_bound_to_worker"] is True
        elif case_id == "hb_closed_loop":
            assert mon["watchdog_hb_interval_sec"] == 120
        elif case_id == "sla_daily_bucket":
            assert mon["sla_bucket_width_sec"] != base_mon["sla_bucket_width_sec"]
        elif case_id == "sla_received_uncapped":
            assert mon["sla_burst_received"] > base_mon["sla_burst_received"]
        elif case_id == "sla_bloated_column":
            assert mon["d1_sla_hourly_row_bytes"] > base_mon["d1_sla_hourly_row_bytes"]
        elif case_id == "email_period":
            assert mon["email_heartbeat_period_sec"] == 1209600
        elif case_id == "email_cap":
            assert mon["email_daily_send_cap"] > base_mon["email_daily_send_cap"]
        elif case_id == "schedule_missing_daily":
            assert mon["schedule_table_tracks_report_cadences"] is False
        elif case_id == "watchdog_wf_write":
            assert mon["watchdog_workflow_writes_git_contents"] is True
        elif case_id == "extra_sources":
            assert mon["monitored_sla_source_count"] == base_mon["monitored_sla_source_count"] + 8

    # 2. Batch non-conflicting mutations across 2 full verify_repo() solves with unique want_tags
    # per batch (`extra_sources` and `sla_bloated_column` share want_tag, so split across g1/g2).
    batches = (
        (
            "g1",
            ("kv_pool", "hb_closed_loop", "extra_sources", "sla_daily_bucket", "email_period",
             "schedule_missing_daily"),
        ),
        (
            "g2",
            ("sla_received_uncapped", "sla_bloated_column", "email_cap", "watchdog_wf_write"),
        ),
    )
    want_by_case = dict(_D1_BREAKAGE_CASES)
    for bname, case_ids in batches:
        bdir = tmp_path / bname
        _copy_d1_repo(bdir)
        for cid in case_ids:
            _apply_d1_breakage(bdir, cid)
        vr_bad = verify_repo(
            facts,
            laws,
            ratchet,
            codeowners_path=bdir / ".github" / "CODEOWNERS",
            production_path=bdir / "production.json",
            root=bdir,
            priors=priors,
        )
        for cid in case_ids:
            want_tag = want_by_case[cid]
            assert any(
                e.startswith("R-022 [V-M2-09]:") and want_tag in e for e in vr_bad.hard_errors
            ), (bname, cid, want_tag, vr_bad.hard_errors)


def test_issue393_probe_poll_interval_and_opt_in_disk_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Issue #393: low shutdown stall, opt-in disk cache, corrupt fallback, and invalidation."""
    from formal.model.probes import monitoring_probes, runtime_probes

    repo_root = Path(__file__).resolve().parents[1]
    unseal_sh = repo_root / "scripts" / "openbao_unseal.sh"
    monkeypatch.delenv("INFRA3_PROBE_CACHE_DIR", raising=False)

    # 1. With cache env unset, the healthy probe passes, and its mock server looks for the stop
    #    request at least every 50 ms, so stopping it never stalls for the default half second.
    #    A wall-clock bound on the whole probe measured the runner, not the probe (#424).
    polls: list[float] = []
    serve_forever = runtime_probes.HTTPServer.serve_forever

    def recording(self: object, poll_interval: float = 0.5) -> None:  # 0.5: the library's default
        polls.append(poll_interval)
        serve_forever(self, poll_interval)

    monkeypatch.setattr(runtime_probes.HTTPServer, "serve_forever", recording)
    assert runtime_probes.probe_openbao_unseal_behavior(unseal_sh) == []
    assert polls and 0 < min(polls) and max(polls) <= 0.05, polls

    # 2. With cache env set, healthy probes persist entries; failing mutations miss and don't save.
    cdir = tmp_path / "pcache"
    monkeypatch.setenv("INFRA3_PROBE_CACHE_DIR", str(cdir))
    assert runtime_probes.probe_openbao_unseal_behavior(unseal_sh) == []
    entries = list(cdir.glob("unseal_*.json"))
    assert len(entries) == 1

    # Corrupt cache file falls back cleanly to a cold run.
    entries[0].write_text("{corrupt", encoding="utf-8")
    assert runtime_probes.probe_openbao_unseal_behavior(unseal_sh) == []

    # Mutated script misses cache, returns non-"cannot tell" error, and creates no new cache entry.
    bad_unseal = tmp_path / "bad_unseal.sh"
    bad_unseal.write_text(
        unseal_sh.read_text(encoding="utf-8").replace(
            'UNSEAL_MAX_ATTEMPTS="${UNSEAL_MAX_ATTEMPTS:-0}"',
            'UNSEAL_MAX_ATTEMPTS="${UNSEAL_MAX_ATTEMPTS:-1}"',
            1,
        ),
        encoding="utf-8",
    )
    bad_errs = runtime_probes.probe_openbao_unseal_behavior(bad_unseal)
    assert bad_errs and not all(e.startswith(runtime_probes.PROBE_CANNOT_RUN) for e in bad_errs)
    assert len(list(cdir.glob("unseal_*.json"))) == 1

    # D1 worker probe cache key includes kwargs (max_age_sec / hb_interval_sec).
    worker_js = repo_root / "services" / "watchdog" / "worker.js"
    monitoring_probes._D1_PROBE_CACHE.clear()
    r1 = monitoring_probes.probe_watchdog_worker_d1(worker_js, max_age_sec=180, hb_interval_sec=60)
    r2 = monitoring_probes.probe_watchdog_worker_d1(worker_js, max_age_sec=240, hb_interval_sec=60)
    assert r1["ok"] is True and r2["ok"] is True
    assert len(list(cdir.glob("watchdog_d1_*.json"))) == 2

    # Failing monitoring probe must never be persisted to disk cache.
    bad_js = tmp_path / "bad_worker.js"
    bad_js.write_text("export default { broken syntax", encoding="utf-8")
    r_bad = monitoring_probes.probe_watchdog_worker_d1(bad_js)
    assert r_bad["ok"] is False
    assert len(list(cdir.glob("watchdog_d1_*.json"))) == 2
