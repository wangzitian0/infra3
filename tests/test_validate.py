from __future__ import annotations

import copy
from pathlib import Path

from lib.names import FACTS_PATH, load_facts
from lib.validate import (
    validate_all,
    validate_capacity,
    validate_flows,
    validate_public_hygiene,
    validate_skill_mirrors,
    validate_workflows,
)


def test_repo_validates_clean() -> None:
    assert validate_all() == []


def test_capacity_catches_ram_and_disk_overflow() -> None:
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    facts["machines"]["ubuntu100"]["ram_gb"] = 12
    assert any("RAM allocation" in e for e in validate_capacity(facts))

    facts2 = copy.deepcopy(load_facts(FACTS_PATH))
    facts2["machines"]["prod00"]["disk_gib"] = 300
    assert any("Disk allocation" in e for e in validate_capacity(facts2))


def test_capacity_requires_keep_ipfilter_and_prod_pin_invariants() -> None:
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    facts["machines"]["ubuntu102"]["keep"] = False
    facts["machines"]["gateway00"]["ipfilter"] = True
    facts["machines"]["prod00"]["follow"] = "main"
    facts["machines"]["ubuntu100"]["ip"] = facts["networks"]["reserved_egress_vm"]
    facts["machines"]["vps00"]["wg_ip"] = facts["networks"]["wireguard"]["reserved"]["vps01"]
    errors = validate_capacity(facts)
    assert any("ubuntu102" in e and "keep" in e for e in errors)
    assert any("gateway00" in e and "ipfilter" in e for e in errors)
    assert any("prod00" in e and "follow" in e for e in errors)
    assert any("reserved_egress_vm" in e for e in errors)
    assert any("reserved WireGuard IP" in e for e in errors)


def test_flows_reject_isolation_violations() -> None:
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    facts["flows"].append({"from": "ubuntu102", "to": "prod00", "ports": [5432]})
    facts["flows"].append({"from": "ubuntu100", "to": "data00", "ports": [9000]})
    facts["flows"].append({"from": "all_vms", "to": "prod00", "ports": [443]})
    facts["flows"].append({"from": "vps00", "to": "runner00", "ports": [22]})
    facts["flows"].append(
        {"from": "vps00", "to": "dokploy00", "ports": [3000], "phase": "m3_8_canary"}
    )
    facts["flows"].append({"from": "ubuntu100", "to": "data00", "ports": ["9000"]})
    facts["flows"].append({"from": "prod00", "to": "192.168.1.200", "ports": [8006]})
    errors = validate_flows(facts)
    assert any("ubuntu102" in e and "prod00" in e for e in errors)
    assert any("ubuntu100" in e and "9000" in e for e in errors)
    assert any("all_vms" in e and "prod00" in e for e in errors)
    assert any("vps00" in e for e in errors)
    assert any("dokploy00" in e and "allowlist" in e for e in errors)
    assert any("ports must be a non-empty list of valid integer ports" in e for e in errors)
    assert any("192.168.1.200" in e for e in errors)


def test_public_hygiene_catches_leaks(tmp_path: Path) -> None:
    (tmp_path / "secret.tfstate").write_text("{}", encoding="utf-8")
    (tmp_path / ".env").write_text("FOO=bar\n", encoding="utf-8")
    fake_email = "alice" + "@" + "example.com"
    fake_rescue = "pve" + ".zitian.party"
    fake_home = "/Users" + "/someone/secret"
    fake_pub_ip = "1.1" + ".1.1"
    (tmp_path / "notes.md").write_text(
        f"contact {fake_email} or http://{fake_rescue} or {fake_home} "
        f"or 10.73.1.40 or {fake_pub_ip}\n",
        encoding="utf-8",
    )
    errors = validate_public_hygiene(tmp_path)
    assert any("secret.tfstate" in e for e in errors)
    assert any(".env" in e for e in errors)
    assert any("email_address" in e for e in errors)
    assert any("rescue_host" in e for e in errors)
    assert any("local_home_path" in e for e in errors)
    assert any("10.73.1.40" in e for e in errors)
    assert any("public IPv4 address" in e for e in errors)


def test_workflows_reject_unpinned_actions(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows" / "test.yml"
    wf.parent.mkdir(parents=True)
    wf.write_text(
        "jobs:\n  build:\n    steps:\n      - { uses: actions/checkout@v4 }\n",
        encoding="utf-8",
    )
    assert any("unpinned workflow action" in e for e in validate_workflows(tmp_path))


def test_skill_mirror_catches_drift(tmp_path: Path) -> None:
    src = tmp_path / ".agents" / "skills" / "demo" / "SKILL.md"
    dst = tmp_path / ".claude" / "skills" / "demo" / "SKILL.md"
    src.parent.mkdir(parents=True)
    dst.parent.mkdir(parents=True)
    src.write_text("v1\n", encoding="utf-8")
    dst.write_text("v2\n", encoding="utf-8")
    assert any("skill mirror drift" in e for e in validate_skill_mirrors(tmp_path))
