"""Non-Z3 repository conformance tests: L0-L2 checks, ratchet, CODEOWNERS, and PROBE_1..7."""

from __future__ import annotations

import copy
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from formal.engine import (
    detect_untracked_ir_literals,
    load_laws,
    load_priors,
    load_ratchet,
    verify_repo,
    verify_stack_plan,
)
from formal.engine import main as formal_cli_main
from formal.engine.hygiene import validate_public_hygiene, validate_workflows
from formal.engine.paths import FACTS_PATH, load_facts
from formal.model.extractors.ansible_hosts import (
    extract_ansible_pull_script_errors,
    extract_dokploy_unseal_fact,
    extract_openbao_retry_loop_errors,
)
from formal.model.extractors.base_dns import extract_vm_public_dns_coupling_errors
from formal.model.extractors.compose_and_stack import (
    extract_compose_db_swap_errors,
    extract_non_tmpfs_secret_mount_errors,
)
from formal.model.extractors.release_train import (
    RELEASE_TRAIN_HOOKS,
    extract_release_train_facts,
)
from formal.model.ir_inventory import (
    RepoIR,
    compute_disk_summary,
    extract_capacity,
    extract_flows,
    validate_production_json,
    vps_canary_allowlist,
)
from formal.model.parsers import extract_hcl_disks, extract_hcl_vm_resources
from lib.names import build_names_table
from lib.remote_dev import build_probe_script
from lib.ssot import get_internal_domain
from tests.pinned_copy import pin_canary_to_production

_CO_PATH = Path(__file__).resolve().parents[1] / ".github" / "CODEOWNERS"


def test_live_repo_verify_passes_all_ratcheted_gates() -> None:
    disk = compute_disk_summary(load_facts(FACTS_PATH))
    assert disk["total_disk_gib"] == 1272

    vr = verify_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet())
    assert vr.hard_errors == []
    # Written out here, not imported: a new not-built row has to show up in this diff.
    not_built = {("R-005", "V-M2-05"), ("R-016", "V-M2-10"), ("R-020", "V-M2-10")}
    pending = {(m.split()[0], m.split("[")[1].split("]")[0]) for m in vr.pending_findings}
    assert pending == not_built
    assert len(vr.assumed_facts) == vr.max_assumed_facts
    for real_gate in (
        "R-002 [V-M2-07]:",
        "R-005 [V-M2-02]:",
        "R-008 [V-M2-05]:",
        "R-009 [V-M2-01]:",
        "R-009 [V-M3-06]:",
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
        "R-024 [V-M2-02]:",
        "R-025 [V-M3-07]:",
        "R-026 [V-M2-02]:",
        "R-026 [V-M2-06]:",
        "R-026 [V-M3-03]:",
    ):
        assert any(msg.startswith(real_gate) for msg in vr.passed_checks), f"{real_gate} not PASS"
        assert not any(msg.startswith(real_gate) for msg in vr.assumed_checks)
    for assumed_gate in (
        "R-001 [V-M1-01]:",
        "R-003 [V-M2-09]:",
        "R-004 [V-M1-01]:",
        "R-010 [V-M1-01]:",
        "R-011 [V-M2-01]:",
        "R-013 [V-M2-01]:",
        "R-017 [V-M1-01]:",
        "R-021 [V-M2-01]:",
        "R-021 [V-M3-03]:",
        "R-022 [V-M1-01]:",
        "R-022 [V-M2-09]:",
        "R-023 [V-M2-09]:",
        "R-026 [V-M2-01]:",
    ):
        assert any(
            msg.startswith(assumed_gate) for msg in vr.assumed_checks
        ), f"{assumed_gate} must report ASSUMED"
        assert not any(
            msg.startswith(assumed_gate) for msg in vr.passed_checks
        ), f"{assumed_gate} must never masquerade as PASS"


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
def test_r003_and_r013_priors_mutations_fail_closed(tmp_path: Path) -> None:
    laws = load_laws()
    facts = load_facts(FACTS_PATH)
    ratchet = load_ratchet()

    bad_sla = copy.deepcopy(load_priors())
    bad_sla["sla"]["mitigation_min_saved_c_hr"] = 0
    assert any(
        e.startswith("R-003 ")
        for e in verify_repo(facts, laws, ratchet, priors=bad_sla).hard_errors
    )

    no_cost_rej = copy.deepcopy(load_priors())
    no_cost_rej["rejected_mitigations"][0]["has_cost_or_maint"] = False
    assert any(
        e.startswith("R-003 ")
        for e in verify_repo(facts, laws, ratchet, priors=no_cost_rej).hard_errors
    )

    spike = copy.deepcopy(load_priors())
    for item in spike["outage_priors"]:
        if item["id"] == "isp_or_ont_fault":
            item["observed_override_c_hr"] = 3500
    assert any(
        e.startswith("R-003 ") for e in verify_repo(facts, laws, ratchet, priors=spike).hard_errors
    )

    ratchet_m203 = {"ratcheted_gates": ["V-M1-01", "V-M2-03"]}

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

    # Axiomatized R-013 [V-M2-03]: reading real dokploy00 unseal.env rejects >10 calls/hr schedules.
    for idx, (bad_cap, bad_mult) in enumerate(((300, 2), (1024, 2), (1200, 1))):
        r_bad = _make_unseal_root(f"bad_q_{idx}", mult=bad_mult, cap=bad_cap)
        vr = verify_repo(facts, laws, ratchet_m203, _CO_PATH, root=r_bad)
        assert any(
            e.startswith("R-013 [V-M2-03]:") and "backoff quota breach" in e
            for e in vr.hard_errors
        ), vr.hard_errors

    # Alternative valid schedule (initial=2, mult=3, cap=1500, probe=3) passes without law edits.
    r_alt = _make_unseal_root("alt_valid", probe=3, initial=2, mult=3, cap=1500)
    vr_alt = verify_repo(facts, laws, ratchet_m203, _CO_PATH, root=r_alt)
    assert not any(
        e.startswith(("R-013 [V-M2-03]:", "R-019 [V-M2-03]:")) for e in vr_alt.hard_errors
    ), vr_alt.hard_errors

    # Axiomatized R-019 [V-M2-03]: excessive or zero WAN probe fails post-WAN recovery ceiling.
    for bad_probe in (30, 0):
        r_lag = _make_unseal_root(f"bad_lag_{bad_probe}", probe=bad_probe)
        vr_lag = verify_repo(facts, laws, ratchet_m203, _CO_PATH, root=r_lag)
        assert any(
            e.startswith("R-019 [V-M2-03]:") and "post_wan_unseal_lag_within_ceiling" in e
            for e in vr_lag.hard_errors
        ), vr_lag.hard_errors

    # This small root lacks other artifacts, so compare with the errors of a valid schedule.
    baseline = set(verify_repo(facts, laws, ratchet, _CO_PATH, root=r_alt).hard_errors)
    # Domain-invalid unseal.env values scope strictly to R-013/R-019 [V-M2-03] (no 36-gate blowup).
    for idx, kw in enumerate(
        ({"probe": -1}, {"initial": 0}, {"mult": 0}, {"cap": 0})
    ):
        r_dom = _make_unseal_root(f"bad_dom_{idx}", **kw)
        vr_dom = verify_repo(facts, laws, ratchet, _CO_PATH, root=r_dom)
        new_errors = [e for e in vr_dom.hard_errors if e not in baseline]
        assert new_errors, kw
        assert all(
            e.startswith(("R-013 [V-M2-03]:", "R-019 [V-M2-03]:")) for e in new_errors
        ), new_errors


@pytest.mark.proof
def test_r012_single_point_perturbation() -> None:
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
        bad, load_laws(), {"ratcheted_gates": ["V-M1-01", "V-M2-01"]},
        codeowners_path=_CO_PATH, priors=perturbed_priors,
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
    assert any(
        "extra=" in e
        for e in verify_repo(facts, laws, ratchet, codeowners_path=extra_path).hard_errors
    )

    dup_path = tmp_path / "CO_dup"
    dup_path.write_text("\n".join([*co_lines, co_lines[0]]) + "\n", encoding="utf-8")
    assert any(
        "dups=" in e
        for e in verify_repo(facts, laws, ratchet, codeowners_path=dup_path).hard_errors
    )


@pytest.mark.proof
def test_tristate_ratchet_and_multihop_isolation_checks(tmp_path: Path) -> None:
    laws, limits = load_laws(), load_ratchet()
    facts = copy.deepcopy(load_facts(FACTS_PATH))

    def gates(*names: str) -> dict[str, object]:
        return {**limits, "ratcheted_gates": list(names)}

    bad_facts = copy.deepcopy(facts)
    bad_facts["machines"]["runner00"] = {"tier": "nonprod_app", "ip": "10.73.1.10", "ram_gb": 1}
    assert any(
        e.startswith("R-017 [V-M1-01]:") and "runner00" in e
        for e in verify_repo(bad_facts, laws, gates("V-M1-01")).hard_errors
    )

    bad_prod = tmp_path / "production.json"
    bad_prod.write_text('{"train": "train-0.0.0", "iac": "main", "apps": {}}\n', encoding="utf-8")
    assert any(
        e.startswith("R-018 [V-M1-01]:")
        for e in verify_repo(facts, laws, load_ratchet(), _CO_PATH, bad_prod).hard_errors
    )

    assert verify_repo(facts, laws, gates("V-M1-01", "V-M2-01", "V-M2-02")).hard_errors == []
    empty_root = tmp_path / "empty"
    empty_root.mkdir()
    vr_empty = verify_repo(
        facts, laws, gates("V-M1-01", "V-M2-01", "V-M2-02"), _CO_PATH, root=empty_root
    )
    assert any("R-005 [V-M2-02]:" in e for e in vr_empty.hard_errors)
    assert any("R-026 [V-M2-02]:" in e for e in vr_empty.hard_errors)
    assert (
        verify_repo(facts, laws, gates("V-M1-01", "V-M2-01", "V-M2-02", "V-M2-03")).hard_errors
        == []
    )
    assert any(
        "R-013 [V-M2-03]:" in e
        for e in verify_repo(
            facts,
            laws,
            gates("V-M1-01", "V-M2-01", "V-M2-02", "V-M2-03"),
            _CO_PATH,
            root=empty_root,
        ).hard_errors
    )

    ratchet = gates("V-M1-01", "V-M2-01")
    ssh_pivot = copy.deepcopy(facts)
    ssh_pivot["flows"].append({"from": "ubuntu102", "to": "dokploy00", "ports": [22]})
    assert any(
        e.startswith("R-011 ") and "dokploy00" in e
        for e in verify_repo(ssh_pivot, laws, ratchet, _CO_PATH).hard_errors
    )
    dk_pivot = copy.deepcopy(facts)
    dk_pivot["flows"].append({"from": "ubuntu102", "to": "ubuntu100", "ports": [3000]})
    assert any(
        e.startswith("R-011 ") and "bot_no_ctrl_multihop" in e
        for e in verify_repo(dk_pivot, laws, ratchet, _CO_PATH).hard_errors
    )
    dk_ssh_pivot = copy.deepcopy(facts)
    dk_ssh_pivot["flows"].append({"from": "ubuntu102", "to": "ubuntu100", "ports": [22]})
    assert any(
        e.startswith("R-011 ") and "bot_no_ctrl_multihop" in e
        for e in verify_repo(dk_ssh_pivot, laws, ratchet, _CO_PATH).hard_errors
    )
    all_vms_bad = copy.deepcopy(facts)
    all_vms_bad["flows"].append({"from": "all_vms", "to": "prod00", "ports": [443]})
    assert any(
        e.startswith("R-011 ") and "prod00" in e
        for e in verify_repo(all_vms_bad, laws, ratchet, _CO_PATH).hard_errors
    )
    bad_cap = copy.deepcopy(facts)
    bad_cap["machines"]["ubuntu100"]["cpu"] = 16
    bad_cap["machines"]["dokploy00"]["min_ram_gb"] = 1
    assert any(
        e.startswith("R-026 ") for e in verify_repo(bad_cap, laws, ratchet, _CO_PATH).hard_errors
    )
    over_floor = copy.deepcopy(facts)
    over_floor["machines"]["ubuntu100"]["min_ram_gb"] += 1  # pool_min=33 > 32
    assert any(
        e.startswith("R-026 ")
        for e in verify_repo(over_floor, laws, ratchet, _CO_PATH).hard_errors
    )
    over_ceil = copy.deepcopy(facts)
    over_ceil["machines"]["ubuntu100"]["ram_gb"] = 35  # pool_max=70 > 64
    assert any(
        e.startswith("R-026 ") for e in verify_repo(over_ceil, laws, ratchet, _CO_PATH).hard_errors
    )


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

    ops_bad = copy.deepcopy(load_facts(FACTS_PATH))
    ops_bad["machines"]["ops00"] = {
        "tier": "nonprod_app", "ip": "10.73.1.99", "lan_ip": "192.168.1.202",
        "cpu": 4, "ram_gb": 4, "min_ram_gb": 0, "disk_gib": 40, "ipfilter": True,
    }
    assert any(
        e.startswith("R-005 ") and "ops00" in e
        for e in verify_repo(ops_bad, load_laws(), load_ratchet()).hard_errors
    )
    missing_disk = copy.deepcopy(load_facts(FACTS_PATH))
    del missing_disk["capacity"]["ops00_disk_gib"]
    vr_md = verify_repo(missing_disk, load_laws(), load_ratchet())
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
    vr_tf = verify_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet(), root=tmp_path)
    assert any("discard=" in e for e in vr_tf.hard_errors)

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

    r7 = copy.deepcopy(load_facts(FACTS_PATH))
    r7["machines"]["runner01"] = {
        "tier": "nonprod_app", "ip": "10.73.1.10", "cpu": 2, "ram_gb": 1,
        "min_ram_gb": 0, "disk_gib": 10, "ipfilter": True,
    }
    assert any(
        e.startswith("R-017 ") and "runner01" in e
        for e in verify_repo(r7, load_laws(), load_ratchet()).hard_errors
    )

    (tmp_path / "scripts").mkdir()
    prod = tmp_path / "production.json"
    prod.write_text('{"train":"train-0.0.0","iac":"' + ("1" * 40) + '","apps":{}}\n')
    assert any(
        "missing required scripts/ansible_pull_run.sh" in e
        for e in verify_repo(
            load_facts(FACTS_PATH), load_laws(), load_ratchet(), _CO_PATH, prod, root=tmp_path
        ).hard_errors
    )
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
        [sys.executable, "-m", "formal.engine", "check"],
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

    vr = verify_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet(), root=mutated)
    assert any(
        e.startswith("R-011 [V-M2-01]:") and "policy_escalation_write" in e
        for e in vr.hard_errors
    )

    proc = subprocess.run(
        [sys.executable, "-m", "formal.engine", "check"],
        cwd=str(mutated),
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(mutated)},
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0
    assert "R-011 [V-M2-01]" in proc.stdout + proc.stderr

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
    for snippet in bypass_cases:
        prod_tf.write_text(
            old_text.replace(anchor, f"{anchor}\n    {snippet}", 1), encoding="utf-8"
        )
        vr_case = verify_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet(), root=mutated)
        assert any(e.startswith("R-011 [V-M2-01]:") for e in vr_case.hard_errors), snippet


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
    vr_dis = verify_repo(load_facts(FACTS_PATH), load_laws(), live_ratchet, root=mutated)
    assert any(
        e.startswith("R-021 [V-M3-03]:") and "infra3-backup-verify.timer" in e
        for e in vr_dis.hard_errors
    )


@pytest.mark.proof
def test_r020_r022_r025_deliberate_breakages_fail_closed(tmp_path: Path) -> None:
    """Deliberate mutations to R-020, R-022, and R-025 artifacts fail verify_repo."""
    repo_root = Path(__file__).resolve().parents[1]
    mutated = tmp_path / "repo"
    shutil.copytree(
        repo_root,
        mutated,
        symlinks=True,
        ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__", "*.pyc", ".pytest_cache"),
    )
    facts, laws, ratchet = load_facts(FACTS_PATH), load_laws(), load_ratchet()
    prod_path = mutated / "production.json"
    orig_prod = prod_path.read_text(encoding="utf-8")

    canary_compose = mutated / "services" / "canary" / "compose.yaml"
    prod_tag, pinned_digest = pin_canary_to_production(mutated)

    # Baseline copy passes cleanly.
    vr_base = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert vr_base.hard_errors == []

    # 1. R-020: cancel-in-progress: true tears OpenTofu lock / serial lane.
    iac_wf = mutated / ".github" / "workflows" / "iac.yml"
    orig_iac = iac_wf.read_text(encoding="utf-8")
    iac_wf.write_text(
        orig_iac.replace("cancel-in-progress: false", "cancel-in-progress: true", 1),
        encoding="utf-8",
    )
    vr_cancel = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert any(
        e.startswith("R-020 [V-M2-07]:") and "no_cancel_in_progress" in e
        for e in vr_cancel.hard_errors
    )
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
    canary_compose.write_text(
        f"# spoofed :{prod_tag}@{pinned_digest}\n"
        + orig_canary.replace(f":{prod_tag}@{pinned_digest}", ":v9.9.9@sha256:" + ("b" * 64)),
        encoding="utf-8",
    )
    vr_comment_spoof = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert any(
        e.startswith("R-020 [V-M2-07]:") and "same_manifest_and_digest_across_envs" in e
        for e in vr_comment_spoof.hard_errors
    )
    canary_compose.write_text(orig_canary, encoding="utf-8")

    prod_path.write_text(
        orig_prod.replace(pinned_digest, "sha256:" + ("f" * 64), 1),
        encoding="utf-8",
    )
    vr_digest = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert any(
        e.startswith("R-020 [V-M2-07]:") and "same_manifest_and_digest_across_envs" in e
        for e in vr_digest.hard_errors
    )
    prod_path.write_text(orig_prod, encoding="utf-8")

    # 3. R-002 + R-020: raising or dynamically overriding RESET_SLA_SECONDS fails both laws.
    reset_sh = mutated / "scripts" / "staging_reset.sh"
    orig_reset = reset_sh.read_text(encoding="utf-8")
    reset_sh.write_text(
        orig_reset.replace("RESET_SLA_SECONDS=180", "RESET_SLA_SECONDS=300", 1),
        encoding="utf-8",
    )
    vr_reset = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert any(e.startswith("R-002 [V-M2-07]:") for e in vr_reset.hard_errors)
    assert any(e.startswith("R-020 [V-M2-07]:") for e in vr_reset.hard_errors)
    reset_sh.write_text(orig_reset + "\nexport RESET_SLA_SECONDS=999\n", encoding="utf-8")
    vr_reset_dup = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert any(e.startswith("R-002 [V-M2-07]:") for e in vr_reset_dup.hard_errors)
    assert any(e.startswith("R-020 [V-M2-07]:") for e in vr_reset_dup.hard_errors)
    reset_sh.write_text(orig_reset, encoding="utf-8")

    # 3b. R-020: non-prod staging upgrade (>= prod_pin) passes without deadlocking production.json,
    # whereas downgrading staging below production.json fails red_rollback_ge_prod_pin.
    stg_vars = mutated / "stacks" / "30-apps" / "staging" / "variables.tf"
    orig_stg_vars = stg_vars.read_text(encoding="utf-8")
    next_dig = "sha256:" + ("a" * 64)
    canary_compose.write_text(
        orig_canary.replace(f":{prod_tag}@{pinned_digest}", f":v4.19.0@{next_dig}"),
        encoding="utf-8",
    )
    stg_vars.write_text(
        orig_stg_vars.replace(f'"{prod_tag}"', '"v4.19.0"').replace(pinned_digest, next_dig),
        encoding="utf-8",
    )
    # Give mutated a minimal git repo with production.json's .iac snapshot so .iac lookup succeeds.
    iac_sha = json.loads(orig_prod)["iac"]
    git_dir = tmp_path / "git_probe"
    shutil.copytree(mutated, git_dir, symlinks=True)
    (git_dir / "services" / "canary" / "compose.yaml").write_text(orig_canary, encoding="utf-8")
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
    git_prod = git_dir / "production.json"
    git_prod.write_text(orig_prod.replace(iac_sha, pinned_sha), encoding="utf-8")
    (git_dir / "services" / "canary" / "compose.yaml").write_text(
        orig_canary.replace(f":{prod_tag}@{pinned_digest}", f":v4.19.0@{next_dig}"),
        encoding="utf-8",
    )
    vr_stg_bump = verify_repo(facts, laws, ratchet, production_path=git_prod, root=git_dir)
    assert vr_stg_bump.hard_errors == []

    # Downgrading the candidate below the production pin fails red_rollback_ge_prod_pin.
    (git_dir / "services" / "canary" / "compose.yaml").write_text(
        orig_canary.replace(f":{prod_tag}@{pinned_digest}", f":v4.17.0@{next_dig}"),
        encoding="utf-8",
    )
    (git_dir / "stacks" / "30-apps" / "staging" / "variables.tf").write_text(
        orig_stg_vars.replace(f'"{prod_tag}"', '"v4.17.0"').replace(pinned_digest, next_dig),
        encoding="utf-8",
    )
    vr_downgrade = verify_repo(facts, laws, ratchet, production_path=git_prod, root=git_dir)
    assert any(
        e.startswith("R-020 [V-M2-07]:") and "red_rollback_ge_prod_pin" in e
        for e in vr_downgrade.hard_errors
    )

    # Onboarding a new app in production.json without advancing .iac fails closed.
    (git_dir / "services" / "canary" / "compose.yaml").write_text(orig_canary, encoding="utf-8")
    staging_tf = git_dir / "stacks" / "30-apps" / "staging" / "variables.tf"
    staging_tf.write_text(orig_stg_vars, encoding="utf-8")  # undo the downgrade above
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
    canary_compose.write_text(orig_canary, encoding="utf-8")
    stg_vars.write_text(orig_stg_vars, encoding="utf-8")

    # 4. R-022: decoupled topological monitoring deliberate breakages fail closed.
    wd_sources = mutated / "services" / "watchdog" / "sources.json"
    orig_sources = wd_sources.read_text(encoding="utf-8")
    mutated_sources = orig_sources.replace('"maxAgeSeconds": 900', '"maxAgeSeconds": 5400', 1)
    assert mutated_sources != orig_sources
    wd_sources.write_text(mutated_sources, encoding="utf-8")
    vr_age = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert any(
        e.startswith("R-022 [V-M2-09]:") and "p0_detect_plus_human_le_recovery" in e
        for e in vr_age.hard_errors
    )
    # A value the Worker's Number() cannot read is a reported violation, not a traceback.
    for seconds, bad in (("900", "null"), ("93600", '"26h"')):
        old = f'"maxAgeSeconds": {seconds}'
        assert old in orig_sources
        wd_sources.write_text(
            orig_sources.replace(old, f'"maxAgeSeconds": {bad}', 1), encoding="utf-8"
        )
        vr_type = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
        assert any(
            e.startswith("R-022 [V-M2-09]:") and "must be a non-negative integer" in e
            for e in vr_type.hard_errors
        ), (bad, vr_type.hard_errors)
    wd_sources.write_text(orig_sources, encoding="utf-8")

    # The Worker binding must stay fed from sources.json, the file the extractor reads.
    wd_tf = mutated / "stacks" / "10-base" / "watchdog.tf"
    orig_tf = wd_tf.read_text(encoding="utf-8")
    for old, new in (
        ('jsondecode(file("${path.module}/../../services/watchdog/sources.json"))', "[]"),
        ("services/watchdog/sources.json", "services/watchdog/other.json"),
        ("text = local.watchdog_heartbeats_json", 'text = "[]"'),
    ):
        assert old in orig_tf
        wd_tf.write_text(orig_tf.replace(old, new, 1), encoding="utf-8")
        vr_wiring = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
        assert any(
            e.startswith("R-022 [V-M2-09]:") and "WATCHDOG_HEARTBEATS_JSON must be" in e
            for e in vr_wiring.hard_errors
        ), (new, vr_wiring.hard_errors)
    wd_tf.write_text(orig_tf, encoding="utf-8")

    runner_py = mutated / "services" / "otlp" / "alert_runner.py"
    orig_runner = runner_py.read_text(encoding="utf-8")
    runner_py.write_text(
        orig_runner.replace('missing_fields.append("disk_pct")', "pass", 1),
        encoding="utf-8",
    )
    vr_missing = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert any(
        e.startswith("R-022 [V-M2-09]:") and "tri_state_missing_or_stale_never_green" in e
        for e in vr_missing.hard_errors
    )
    runner_py.write_text(orig_runner, encoding="utf-8")

    wd_js = mutated / "services" / "watchdog" / "worker.js"
    orig_wd = wd_js.read_text(encoding="utf-8")
    wd_js.write_text(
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
            "updateOutages(kvState.outages || [], isOutage, nowMs);",
            "updateOutages(kvState.outages || [], isOutage, nowMs, prodHb);",
            1,
        ),
        encoding="utf-8",
    )
    vr_backdate = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert any(
        e.startswith("R-022 [V-M2-09]:") and "sla_ledger_no_coalesce_backdating" in e
        for e in vr_backdate.hard_errors
    )
    wd_js.write_text(
        orig_wd.replace(
            "if (failures.length > 0 && env.ALERT_WEBHOOK_URL)",
            "if (env.ALERT_WEBHOOK_URL)",
            1,
        ),
        encoding="utf-8",
    )
    vr_wh_storm = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert any(
        e.startswith("R-022 [V-M2-09]:") and "im_alerts_only_on_real_fault" in e
        for e in vr_wh_storm.hard_errors
    )
    wd_js.write_text(
        orig_wd.replace(
            "if (failures.length > 0 && env.FEISHU_APP_ID",
            "if (env.FEISHU_APP_ID",
            1,
        ),
        encoding="utf-8",
    )
    vr_feishu_storm = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert any(
        e.startswith("R-022 [V-M2-09]:") and "im_alerts_only_on_real_fault" in e
        for e in vr_feishu_storm.hard_errors
    )
    wd_js.write_text(orig_wd, encoding="utf-8")

    rep_py = mutated / "scripts" / "watchdog_report.py"
    orig_rep = rep_py.read_text(encoding="utf-8")
    rep_py.write_text(
        orig_rep.replace(
            "safe_codes = sanitize_public_problems(problems)",
            "safe_codes = problems",
            1,
        ),
        encoding="utf-8",
    )
    vr_leak = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert any(
        e.startswith("R-022 [V-M2-09]:") and "public_fallback_enum_sanitized" in e
        for e in vr_leak.hard_errors
    )
    rep_py.write_text(orig_rep, encoding="utf-8")

    # 5. R-025: bloating glue in stacks/ or scripts/ above 3:1 or adding app test glue fails.
    bloat_sh = mutated / "stacks" / "bloat_glue.sh"
    bloat_sh.write_text("#!/usr/bin/env bash\n" + ("echo glue\n" * 2000), encoding="utf-8")
    vr_bloat = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert any(
        e.startswith("R-025 [V-M3-07]:") and "glue_to_compose_ratio_le_bound" in e
        for e in vr_bloat.hard_errors
    )
    bloat_sh.unlink()

    # 6. R-017: tag-pinned workflow action and leaked local path fail R-017.
    ci_yml = mutated / ".github" / "workflows" / "ci.yml"
    orig_ci = ci_yml.read_text(encoding="utf-8")
    # Whatever commit is pinned today, so that an action bump cannot make the mutation a no-op.
    pinned = re.search(r"actions/checkout@[0-9a-f]{40}", orig_ci)
    assert pinned
    ci_yml.write_text(
        orig_ci.replace(pinned.group(0), "actions/checkout@v4", 1),
        encoding="utf-8",
    )
    vr_unpin = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert any(
        e.startswith("R-017 [V-M1-01]:") and "actions_sha_pinned" in e
        for e in vr_unpin.hard_errors
    )
    ci_yml.write_text(
        orig_ci.replace(pinned.group(0), "docker://alpine:3.20", 1),
        encoding="utf-8",
    )
    vr_docker = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert any(
        e.startswith("R-017 [V-M1-01]:") and "actions_sha_pinned" in e
        for e in vr_docker.hard_errors
    )
    ci_yml.write_text(orig_ci, encoding="utf-8")

    leak_doc = mutated / "docs" / "leak.md"
    leak_doc.parent.mkdir(parents=True, exist_ok=True)
    leak_doc.write_text("/" + "home/alice/secret\n", encoding="utf-8")
    vr_leak = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert any(
        e.startswith("R-017 [V-M1-01]:") and "public_hygiene_clean" in e
        for e in vr_leak.hard_errors
    )
    leak_doc.unlink()

    dup_sh = mutated / "scripts" / "app_verify_custom.sh"
    dup_sh.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    vr_dup = verify_repo(facts, laws, ratchet, production_path=prod_path, root=mutated)
    assert any(
        e.startswith("R-025 [V-M3-07]:") and "no_duplicate_app_test_glue" in e
        for e in vr_dup.hard_errors
    )
    dup_sh.unlink()


@pytest.mark.proof
def test_assumed_ratchet_and_untracked_literal_bypass_fail_closed(tmp_path: Path) -> None:
    facts, laws, ratchet = load_facts(FACTS_PATH), load_laws(), load_ratchet()

    # 1. Exceeding max_assumed_facts via real ratchet.yaml schema & load_ratchet fails closed.
    from formal.engine import validate_law_files

    ratchet_file = tmp_path / "ratchet.yaml"
    ratchet_file.write_text(
        f"schema_version: 1\nratcheted_gates:\n  - V-M1-01\n"
        f"max_assumed_facts: {ratchet['max_assumed_facts'] - 1}\n",
        encoding="utf-8",
    )
    assert validate_law_files(ratchet_path=ratchet_file) == []
    tight_ratchet = load_ratchet(ratchet_file)
    assert tight_ratchet["max_assumed_facts"] == ratchet["max_assumed_facts"] - 1
    vr_tight = verify_repo(facts, laws, tight_ratchet)
    assert any(e.startswith("ASSUMED_RATCHET:") for e in vr_tight.hard_errors)

    # 2. Untracked literal detector lives in locked engine and catches direct, folded, branched,
    # update(), and helper dicts across unlocked formal/model extractors (#113).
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

    # 3. Publishing an internal *.in.<domain> record in stacks/ fails R-012 (real HCL extraction).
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


_SYNTHETIC_D1_WORKER_JS = """
const EMAIL_PERIOD = __EMAIL_PERIOD__;
const EMAIL_CAP = __EMAIL_CAP__;
const BUCKET_SEC = __BUCKET_SEC__;
const INCLUDE_SCHEDULES = __INCLUDE_SCHEDULES__;
const CAP_RECEIVED = __CAP_RECEIVED__;
let emailDay = "";
let emailsToday = 0;
let emailFault = false;
let targetFault = false;

async function initSchema(db) {
  await db.exec(`
    CREATE TABLE IF NOT EXISTS heartbeats (
      source TEXT PRIMARY KEY,
      interval_sec INTEGER NOT NULL,
      miss_limit INTEGER NOT NULL,
      last_seen_sec INTEGER NOT NULL,
      last_ok INTEGER NOT NULL,
      summary_json TEXT
    );
    CREATE TABLE IF NOT EXISTS sla_hourly (
      source TEXT NOT NULL,
      hour_bucket INTEGER NOT NULL,
      expected INTEGER NOT NULL,
      received INTEGER NOT NULL,
      healthy INTEGER NOT NULL,__EXTRA_SLA_COL__
      PRIMARY KEY (source, hour_bucket)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS schedules (
      name TEXT PRIMARY KEY,
      period_sec INTEGER NOT NULL,
      last_sent_sec INTEGER NOT NULL
    );
  `);
  const seeds = INCLUDE_SCHEDULES
    ? [
        ["daily_report", 86400],
        ["weekly_report", 604800],
        ["monthly_report", 2592000],
        ["weekly_email_heartbeat", EMAIL_PERIOD],
      ]
    : [["weekly_email_heartbeat", EMAIL_PERIOD]];
  for (const [n, p] of seeds) {
    await db
      .prepare("INSERT OR IGNORE INTO schedules (name, period_sec, last_sent_sec) VALUES (?, ?, ?)")
      .bind(n, p, Math.floor(Date.now() / 1000))
      .run();
  }
}

export default {
  async scheduled(_ev, env, ctx) {
    ctx.waitUntil((async () => {
      const db = env.WATCHDOG_DB;
      await initSchema(db);
      const nowSec = Math.floor(Date.now() / 1000);
      const bucket = Math.floor(nowSec / BUCKET_SEC) * BUCKET_SEC;
      await db
        .prepare(
          "INSERT OR IGNORE INTO sla_hourly (source, hour_bucket, expected, received, healthy) " +
          "VALUES (?, ?, 60, 0, 0)"
        )
        .bind("production:platform-alerting-probes", bucket)
        .run();
      const row = await db
        .prepare("SELECT period_sec, last_sent_sec FROM schedules WHERE name = ?")
        .bind("weekly_email_heartbeat")
        .first();
      const targetUrl = String(env.WATCHDOG_TARGETS || "").split(",")[0].trim();
      if (targetUrl) {
        const probeResp = await fetch(targetUrl, { method: "GET" });
        targetFault = !probeResp.ok;
        if (targetFault) {
          if (env.ALERT_WEBHOOK_URL) {
            await fetch(env.ALERT_WEBHOOK_URL, { method: "POST" });
          }
          if (env.FEISHU_APP_ID && env.FEISHU_CHAT_ID) {
            await fetch("https://open.feishu.cn/open-apis/im/v1/messages", { method: "POST" });
          }
        }
      }
      const day = new Date(Date.now()).toISOString().slice(0, 10);
      if (day !== emailDay) { emailDay = day; emailsToday = 0; }
      if (row && nowSec - Number(row.last_sent_sec) >= Number(row.period_sec)) {
        if (emailsToday < EMAIL_CAP) {
          emailsToday += 1;
          const r = await fetch("https://api.resend.com/emails", { method: "POST" });
          if (r.ok) {
            emailFault = false;
            await db
              .prepare("UPDATE schedules SET last_sent_sec = ? WHERE name = ?")
              .bind(nowSec, "weekly_email_heartbeat")
              .run();
          } else {
            emailFault = true;
          }
        }
      }
    })());
  },
  async fetch(req, env) {
    const url = new URL(req.url);
    const db = env.WATCHDOG_DB;
    await initSchema(db);
    if (url.pathname === "/heartbeat" && req.method === "POST") {
      const b = await req.json();
      const nowSec = Math.floor(Date.now() / 1000);
      const bucket = Math.floor(nowSec / BUCKET_SEC) * BUCKET_SEC;
      const src = `${b.environment}:${b.name}`;
      await db
        .prepare(
          "INSERT OR IGNORE INTO sla_hourly (source, hour_bucket, expected, received, healthy) " +
          "VALUES (?, ?, 60, 0, 0)"
        )
        .bind(src, bucket)
        .run();
      await db
        .prepare(
          CAP_RECEIVED
            ? "UPDATE sla_hourly SET received = MIN(expected, received + 1), " +
              "healthy = MIN(expected, healthy + ?) WHERE source = ? AND hour_bucket = ?"
            : "UPDATE sla_hourly SET received = received + 1, " +
              "healthy = healthy + ? WHERE source = ? AND hour_bucket = ?"
        )
        .bind(b.ok ? 1 : 0, src, bucket)
        .run();
      await db
        .prepare(
          "INSERT INTO heartbeats (source, interval_sec, miss_limit, last_seen_sec, last_ok, " +
          "summary_json) VALUES (?, 60, 3, ?, ?, '{}') " +
          "ON CONFLICT(source) DO UPDATE SET last_seen_sec = excluded.last_seen_sec, " +
          "last_ok = excluded.last_ok"
        )
        .bind(src, nowSec, b.ok ? 1 : 0)
        .run();
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }
    if (url.pathname === "/status") {
      if ((req.headers.get("Authorization") || "") !== `Bearer ${env.WATCHDOG_STATUS_TOKEN}`) {
        return new Response("{}", { status: 401 });
      }
      const hb = await db.prepare("SELECT last_seen_sec, last_ok FROM heartbeats LIMIT 1").first();
      const tri =
        emailFault || targetFault || (hb && hb.last_ok === 0)
          ? "FAULT"
          : !hb
            ? "UNKNOWN"
            : "OK";
      return new Response(JSON.stringify({ ok: tri === "OK", tri_state: tri }), { status: 200 });
    }
    if (url.pathname === "/outages") {
      return new Response(JSON.stringify({ outages: [] }), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  },
};
"""


def _write_d1_watchdog_tf(
    path: Path,
    *,
    cron: str = "*/5 * * * *",
    hb_interval: int = 60,
    hb_mult: int = 3,
    include_kv: bool = False,
    extra_hb_sources: int = 0,
) -> None:
    kv_bind = (
        '    {\n      type = "kv_namespace"\n      name = "WATCHDOG_STATE"\n'
        '      namespace_id = "legacy"\n    },\n'
        if include_kv
        else ""
    )
    sources = [
        {
            "environment": "production", "name": "platform-alerting-probes",
            "intervalSeconds": hb_interval, "missMultiplier": hb_mult,
            "maxAgeSeconds": hb_interval * hb_mult, "severity": "P0",
        },
        {
            "environment": "production", "name": "ops-checks-scheduler",
            "maxAgeSeconds": 93600, "minWriteIntervalSeconds": 43200,
            "statusChangeWritesPerDay": 2, "severity": "P0",
        },
        *(
            {"environment": "production", "name": f"extra-source-{i}", "severity": "P2"}
            for i in range(extra_hb_sources)
        ),
    ]
    sources_path = path.parents[2] / "services" / "watchdog" / "sources.json"
    sources_path.parent.mkdir(parents=True, exist_ok=True)
    sources_path.write_text(json.dumps(sources), encoding="utf-8")
    path.write_text(
        f"""
locals {{
  watchdog_heartbeats_json = jsonencode(
    jsondecode(file("${{path.module}}/../../services/watchdog/sources.json"))
  )
}}
resource "cloudflare_d1_database" "watchdog" {{
  account_id = "acct"
  name       = "infra3-watchdog"
}}
resource "cloudflare_workers_script" "watchdog" {{
  account_id  = "acct"
  script_name = "infra3-watchdog"
  bindings = [
{kv_bind}    {{
      type        = "d1"
      name        = "WATCHDOG_DB"
      database_id = cloudflare_d1_database.watchdog.id
    }},
    {{
      type = "plain_text"
      name = "WATCHDOG_TARGETS"
      text = "https://${{local.control_plane_routes.home_health.hostname}}/"
    }},
    {{
      type = "plain_text"
      name = "WATCHDOG_HEARTBEATS_JSON"
      text = local.watchdog_heartbeats_json
    }},
  ]
}}
resource "cloudflare_workers_cron_trigger" "watchdog" {{
  account_id  = "acct"
  script_name = "infra3-watchdog"
  schedules   = [{{ cron = "{cron}" }}]
}}
""",
        encoding="utf-8",
    )


def _render_d1_worker(
    path: Path,
    *,
    email_period: int = 604800,
    email_cap: int = 100,
    bucket_sec: int = 3600,
    include_schedules: bool = True,
    cap_received: bool = True,
    extra_sla_col_sql: str = "",
) -> None:
    src = (
        _SYNTHETIC_D1_WORKER_JS
        .replace("__EMAIL_PERIOD__", str(email_period))
        .replace("__EMAIL_CAP__", str(email_cap))
        .replace("__BUCKET_SEC__", str(bucket_sec))
        .replace("__INCLUDE_SCHEDULES__", "true" if include_schedules else "false")
        .replace("__CAP_RECEIVED__", "true" if cap_received else "false")
        .replace("__EXTRA_SLA_COL__", extra_sla_col_sql)
    )
    path.write_text(src, encoding="utf-8")


@pytest.mark.proof
def test_r022_d1_three_table_closed_loop_convergence_and_breakages(tmp_path: Path) -> None:
    """Valid D1 3-table Watchdog proves all 30 R-022 clauses; each breakage fails closed."""
    from copy import deepcopy

    from formal.engine.verify import verify_stack_plan

    repo_root = Path(__file__).resolve().parents[1]
    # The synthetic watchdog below probes no public route; tests/test_public_routes.py covers
    # that, and `formal.engine check` proves it on the real tree.
    facts = {**load_facts(), "public_routes": []}
    laws = load_laws()
    priors = load_priors()
    ratchet = deepcopy(load_ratchet())
    ratchet["undecided_clauses"] = [
        c for c in ratchet["undecided_clauses"] if not c.startswith("R-022:")
    ]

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
            shutil.copytree(src, tmp_path / rel)
        else:
            shutil.copy2(src, tmp_path / rel)

    wd_tf = tmp_path / "stacks" / "10-base" / "watchdog.tf"
    wd_js = tmp_path / "services" / "watchdog" / "worker.js"
    _write_d1_watchdog_tf(wd_tf)
    _render_d1_worker(wd_js)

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

    wd_yml = tmp_path / ".github" / "workflows" / "watchdog.yml"
    orig_wd_yml = wd_yml.read_text(encoding="utf-8")
    bloated_col = "\n      raw_dump TEXT DEFAULT '" + ("x" * 200) + "',"
    cases = [
        (
            "d1_three_table_decouples_kv_pool",
            lambda: _write_d1_watchdog_tf(wd_tf, include_kv=True),
            lambda: _render_d1_worker(wd_js),
        ),
        (
            "hb_closed_loop_k_under_cron",
            lambda: _write_d1_watchdog_tf(wd_tf, hb_interval=120, hb_mult=3),
            lambda: _render_d1_worker(wd_js),
        ),
        (
            "sla_hourly_bucket_accounting",
            lambda: _write_d1_watchdog_tf(wd_tf),
            lambda: _render_d1_worker(wd_js, bucket_sec=86400),
        ),
        (
            "sla_hourly_bucket_accounting",
            lambda: _write_d1_watchdog_tf(wd_tf),
            lambda: _render_d1_worker(wd_js, cap_received=False),
        ),
        (
            "sla_hundred_year_footprint_within_d1",
            lambda: _write_d1_watchdog_tf(wd_tf),
            lambda: _render_d1_worker(wd_js, extra_sla_col_sql=bloated_col),
        ),
        (
            "weekly_email_channel_heartbeat_active",
            lambda: _write_d1_watchdog_tf(wd_tf),
            lambda: _render_d1_worker(wd_js, email_period=14 * 86400),
        ),
        (
            "weekly_email_channel_heartbeat_active",
            lambda: _write_d1_watchdog_tf(wd_tf),
            lambda: _render_d1_worker(wd_js, email_cap=150),
        ),
        (
            "schedule_table_governs_ephemeral_reports",
            lambda: _write_d1_watchdog_tf(wd_tf),
            lambda: _render_d1_worker(wd_js, include_schedules=False),
        ),
        (
            "schedule_table_governs_ephemeral_reports",
            lambda: wd_yml.write_text(
                orig_wd_yml.replace("contents: read", "contents: write", 1), encoding="utf-8"
            ),
            lambda: _render_d1_worker(wd_js),
        ),
        (
            "sla_hundred_year_footprint_within_d1",
            lambda: (
                wd_yml.write_text(orig_wd_yml, encoding="utf-8"),
                _write_d1_watchdog_tf(wd_tf, extra_hb_sources=8),
            ),
            lambda: _render_d1_worker(wd_js),
        ),
    ]
    for want_tag, mut_tf, mut_js in cases:
        wd_yml.write_text(orig_wd_yml, encoding="utf-8")
        mut_tf()
        mut_js()
        vr_bad = verify_repo(
            facts,
            laws,
            ratchet,
            codeowners_path=tmp_path / ".github" / "CODEOWNERS",
            production_path=tmp_path / "production.json",
            root=tmp_path,
            priors=priors,
        )
        assert any(
            e.startswith("R-022 [V-M2-09]:") and want_tag in e for e in vr_bad.hard_errors
        ), (want_tag, vr_bad.hard_errors)

    # Restore valid D1 artifacts and check plan-level D1 + KV leak rejection.
    wd_yml.write_text(orig_wd_yml, encoding="utf-8")
    _write_d1_watchdog_tf(wd_tf)
    _render_d1_worker(wd_js)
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
                                {"type": "d1", "name": "WATCHDOG_DB", "database_id": "d1"},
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
