"""Regression tests closing PROBE_1..PROBE_8 and transitive hygiene/trust-root gaps."""

from __future__ import annotations

import copy
import subprocess
from pathlib import Path

import z3

from lib.formal import (
    build_world,
    check_laws,
    check_repo,
    load_laws,
    load_priors,
    load_ratchet,
    prove_fault_survival,
    validate_law_graph,
    validate_priors,
)
from lib.formal.domains._parsers import extract_hcl_disks, extract_hcl_vm_resources
from lib.formal.domains.capacity_ssot import _check_compose_db_swap
from lib.formal.domains.secrets_storage import _check_dokploy_playbook
from lib.formal.domains.sovereignty import check_r018
from lib.formal.faults import _prove_non_vacuous
from lib.formal.world import RepoCheckContext
from lib.ssot import FACTS_PATH, load_facts
from lib.validate import (
    validate_capacity,
    validate_flows,
    validate_production_json,
    validate_public_hygiene,
    validate_workflows,
)

REPO = Path(__file__).resolve().parents[1]


def test_probe1_gateway_ssh_pivot_multihop_data_and_reverse_flow_blocked() -> None:
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    facts["flows"].append({"from": "ubuntu102", "to": "gateway00", "ports": [22], "enabled": True})
    facts["flows"].append({"from": "gateway00", "to": "data00", "ports": [5432], "enabled": True})
    facts["flows"].append({"from": "data00", "to": "ubuntu102", "ports": [22], "enabled": True})

    ferrs = validate_flows(facts)
    assert any("gateway" in e and ":22" in e for e in ferrs)
    assert any("reverse flow data00->ubuntu102" in e for e in ferrs)

    gb = check_repo(facts, load_laws(), load_ratchet())
    r11 = [e for e in gb.hard_errors if e.startswith("R-011 ")]
    assert r11
    assert any("gateway:gateway00:22" in e for e in r11)
    assert any("non-telemetry ports [5432]" in e for e in r11)
    assert any("reverse flow data00->ubuntu102" in e for e in r11)


def test_probe2_ops00_in_machines_non_gw_lan_ip_and_missing_disk_blocked() -> None:
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    facts["machines"]["ops00"] = {
        "tier": "nonprod_app",
        "ip": "10.73.1.99",
        "lan_ip": "192.168.1.202",
        "cpu": 4,
        "ram_gb": 4,
        "min_ram_gb": 0,
        "disk_gib": 40,
        "ipfilter": True,
    }
    cap_errs = validate_capacity(facts)
    assert any("ops00" in e and "out-of-pool" in e for e in cap_errs)
    assert any("non-gateway" in e and "ops00" in e for e in cap_errs)

    gb = check_repo(facts, load_laws(), load_ratchet())
    assert any(e.startswith("R-005 ") and "ops00" in e for e in gb.hard_errors)

    missing_disk = copy.deepcopy(load_facts(FACTS_PATH))
    del missing_disk["capacity"]["ops00_disk_gib"]
    assert any("ops00_disk_gib" in e for e in validate_capacity(missing_disk))
    gb_missing = check_repo(missing_disk, load_laws(), load_ratchet())
    assert any(
        e.startswith("R-026 ") and "ops00_disk_gib" in e for e in gb_missing.hard_errors
    )
    assert any(
        e.startswith("R-005 ") and "ops00_disk_gib" in e for e in gb_missing.hard_errors
    )


def test_probe3_hcl_comment_and_nested_brace_disk_blocks(tmp_path: Path) -> None:
    tf_dir = tmp_path / "stacks" / "00-foundation"
    tf_dir.mkdir(parents=True)
    tf = tf_dir / "vm.tf"
    tf.write_text(
        'resource "proxmox_virtual_environment_vm" "x" {\n'
        + '  disk {\n    # discard = "on"\n    # }\n'
        + "    iothread = true\n  }\n}\n",
        encoding="utf-8",
    )
    vms, dups, perr = extract_hcl_vm_resources(tf)
    assert perr is None and dups == [] and len(vms) == 1
    disks = extract_hcl_disks(vms[0][1])
    assert len(disks) == 1
    assert "discard" not in disks[0]

    gb = check_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet(), root=tmp_path)
    assert any("discard=" in e for e in gb.hard_errors)


def test_probe3b_compose_db_swap_normalizes_units_and_aliases(tmp_path: Path) -> None:
    ok_compose = tmp_path / "compose_ok.yaml"
    ok_compose.write_text(
        "services:\n  db:\n    image: valkey/valkey:8\n"
        + "    mem_limit: 2g\n    memswap_limit: 2048m\n",
        encoding="utf-8",
    )
    assert _check_compose_db_swap([ok_compose]) == []

    bad_compose = tmp_path / "compose_bad.yaml"
    bad_compose.write_text(
        "services:\n  db:\n    image: mariadb:11\n    mem_limit: 2g\n",
        encoding="utf-8",
    )
    assert any("mariadb" in e or ":db " in e for e in _check_compose_db_swap([bad_compose]))


def test_probe4_r013_yaml_strings_and_backoff_param_floors(tmp_path: Path) -> None:
    pb = tmp_path / "playbook.yml"
    pb.write_text(
        "- name: disable backoff\n  tasks:\n    - name: run openbao\n"
        + '      shell: echo "openbao # comment"\n',
        encoding="utf-8",
    )
    assert _check_dokploy_playbook(pb).status == "FAIL"

    pb_ok = tmp_path / "playbook_ok.yml"
    pb_ok.write_text(
        "- tasks:\n    - shell: |\n        openbao-unseal --backoff-cap 1200\n",
        encoding="utf-8",
    )
    assert _check_dokploy_playbook(pb_ok).status == "PASS"

    bad_priors = copy.deepcopy(load_priors())
    bad_priors["vendor_and_platform_priors"]["onepassword_individual_quota"][
        "unseal_backoff_initial_sec"
    ] = 4
    bad_priors["vendor_and_platform_priors"]["onepassword_individual_quota"][
        "unseal_backoff_cap_sec"
    ] = 2000
    gb = check_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet(), priors=bad_priors)
    assert any(e.startswith("R-013 ") and "backoff quota breach" in e for e in gb.hard_errors)


def test_probe5_renamed_runner_and_probe6_comment_ansible_pull(tmp_path: Path) -> None:
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    facts["machines"]["runner01"] = {
        "tier": "nonprod_app",
        "ip": "10.73.1.10",
        "cpu": 2,
        "ram_gb": 1,
        "min_ram_gb": 0,
        "disk_gib": 10,
        "ipfilter": True,
    }
    assert any("retired CI runner" in e for e in validate_capacity(facts))
    gb_r7 = check_repo(facts, load_laws(), load_ratchet())
    assert any(e.startswith("R-007 ") and "runner01" in e for e in gb_r7.hard_errors)

    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "ansible_pull_run.sh").write_text(
        '#!/bin/bash\n# [0-9a-f]{40}\n# checkout --quiet "$iac_ref" -- facts.yaml\n'
        + "exec ansible-pull -C main -o --verify-commit play.yml\n",
        encoding="utf-8",
    )
    prod = tmp_path / "production.json"
    prod.write_text('{"train":"train-0.0.0","iac":"' + ("1" * 40) + '","apps":{}}\n')
    gb_r18 = check_repo(
        load_facts(FACTS_PATH),
        load_laws(),
        load_ratchet(),
        production_path=prod,
        root=tmp_path,
    )
    assert any(e.startswith("R-018 ") for e in gb_r18.hard_errors)


def test_probe7_local_composite_action_and_hygiene_edges(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text(
        "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
        + "      - uses: ./.github/actions/evil\n",
        encoding="utf-8",
    )
    assert any("missing local action manifest" in e for e in validate_workflows(tmp_path))

    act = tmp_path / ".github" / "actions" / "evil"
    act.mkdir(parents=True)
    (act / "action.yml").write_text(
        "runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4\n",
        encoding="utf-8",
    )
    assert any("unpinned-uses" in e for e in validate_workflows(tmp_path))

    # Hygiene: broken symlink, Tailscale IPv6 ULA, and zero-padded private IPv4.
    (tmp_path / "broken_link").symlink_to(tmp_path / "nonexistent")
    ts_ula = "fd7a" + ":115c:a1e0::1234"
    padded_ip = "010.073" + ".001.040"
    (tmp_path / "leak.md").write_text(f"addr {ts_ula} and {padded_ip}\n", encoding="utf-8")
    hyg = validate_public_hygiene(tmp_path)
    assert any("broken symlink" in e for e in hyg)
    assert any("Tailscale IPv6 ULA" in e for e in hyg)
    assert any("zero-padded" in e for e in hyg)


def test_probe8_dead_weight_law_detection_and_all_theorems_necessary() -> None:
    laws = load_laws()
    proofs = prove_fault_survival(laws)
    for tid, info in proofs.items():
        assert info["proven"] is True, f"{tid} failed: {info}"
        assert info["vacuous"] is False, f"{tid} vacuous"
        assert info["dead_weight_laws"] == [], f"{tid} dead weight: {info['dead_weight_laws']}"

    # Inject a dead-weight law and confirm _prove_non_vacuous rejects it.
    w = build_world("dw_")
    res = _prove_non_vacuous(
        [
            ("R-A", w.gw_up),
            ("R-B", w.cf_up),
        ],
        ("neg", z3.Not(w.gw_up)),
        required_laws={"R-A", "R-B"},
    )
    assert res["proven"] is False
    assert res["dead_weight_laws"] == ["R-B"]


def test_priors_cross_field_and_engine_graph_guards(tmp_path: Path) -> None:
    bad_priors = copy.deepcopy(load_priors())
    bad_priors["sla"]["annual_downtime_budget_c_hr"] = 5000
    bad_priors["vendor_and_platform_priors"]["proxmox_memory_and_lvm_thin"][
        "host_measured_usable_ram_gib"
    ] = "not-a-float"
    perrs = validate_priors(bad_priors)
    assert any("derived budget" in e for e in perrs)
    assert any("parse as float" in e for e in perrs)

    bad_laws = copy.deepcopy(load_laws())
    bad_laws.append(
        {
            "id": "R-007",
            "title": "Duplicate",
            "status": "Deprecated",
            "superseded_by": "R-999",
            "enforced_by": ["MOD-99"],
            "predicate": "r007_no_pool_runner",
            "clauses": ["Dup."],
        }
    )
    gerrs = validate_law_graph(bad_laws)
    assert any("duplicate law id" in e for e in gerrs)

    dep_laws = copy.deepcopy(load_laws())
    dep_laws[4]["superseded_by"] = "R-999"
    dep_laws[4]["enforced_by"] = ["MOD-99"]
    dep_laws[4]["status"] = "Deprecated-Pending"
    derrs = validate_law_graph(dep_laws)
    assert any("superseded_by" in e for e in derrs)
    assert any("MOD-99" in e for e in derrs)

    ga_pending = check_laws(
        [
            {**law, "status": "Deprecated-Pending"} if law["id"] == "R-007" else law
            for law in load_laws()
        ]
    )
    assert ga_pending.consistent is True
    assert any("Deprecated-Pending law R-007" in n for n in ga_pending.advisory_notices)

    # Verify origin/main ancestry preference in validate_production_json.
    repo = tmp_path / "r"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "t@users.noreply.github.com"], check=True
    )
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    (repo / "f").write_text("base\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "base"], check=True)
    base_sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feature"], check=True)
    (repo / "f").write_text("feat\n", encoding="utf-8")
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


def test_r018_rejects_head_checkout_and_earlier_only_if_changed(tmp_path: Path) -> None:
    (tmp_path / "scripts").mkdir()
    prod_path = tmp_path / "production.json"
    prod_path.write_text(
        '{"train":"train-0.0.0","iac":"' + ("a" * 40) + '","apps":{}}\n', encoding="utf-8"
    )
    script = tmp_path / "scripts" / "ansible_pull_run.sh"
    script.write_text(
        "#!/usr/bin/env bash\n"
        're="^[0-9a-f]{40}$"\n'
        "git checkout HEAD -- facts.yaml lib/__init__.py lib/ssot.py\n"
        "ansible-pull -o -U https://example.invalid/repo.git\n"
        "exec ansible-pull --full --clean -U https://example.invalid/repo.git\n",
        encoding="utf-8",
    )
    ctx = RepoCheckContext(
        facts=load_facts(FACTS_PATH),
        priors=load_priors(),
        laws_by_id={},
        ratcheted=set(),
        codeowners_paths=set(),
        codeowners_owners={},
        production_path=prod_path,
        root=tmp_path,
    )
    findings = check_r018(ctx)
    assert len(findings) == 1
    assert findings[0].status == "FAIL"
    assert "from $iac_ref" in findings[0].detail
    assert "must not pass -o/--only-if-changed" in findings[0].detail
