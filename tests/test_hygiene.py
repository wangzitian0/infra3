from __future__ import annotations

from pathlib import Path

import pytest

from lib.hygiene import (
    cjk_file_stats,
    validate_harness_links,
    validate_host_playbooks,
    validate_public_hygiene,
    validate_workflows,
)
from lib.ssot import FACTS_PATH, load_facts


def test_public_hygiene_catches_leaks(tmp_path: Path) -> None:
    (tmp_path / "secret.tfstate").write_text("{}", encoding="utf-8")
    (tmp_path / ".env").write_text("FOO=bar\n", encoding="utf-8")
    fake_email = "alice" + "@" + "example.com"
    fake_rescue = "pve" + ".zitian.party"
    fake_ops_rescue = "ops00" + ".zitian.party"
    fake_cat_rescue = "cat01" + ".zitian.party"
    fake_ap_rescue = "ap1" + ".zitian.party"
    fake_alias_rescue = "pve" + ".in.xiaozai.win"
    fake_home = "/Users" + "/someone/secret"
    fake_pub_ip = "1.1" + ".1.1"
    fake_ts_ip = "100.76" + ".20.101"
    fake_op_uuid = "ab3defghij" + "4klmnop5" + "qrstuvwx"
    fake_op_ref = "op://" + fake_op_uuid + "/item/field"
    fake_op_tok = "ops_" + ("a1B2c3D4e5" * 3)
    (tmp_path / "notes.md").write_text(
        f"contact {fake_email} or http://{fake_rescue} or {fake_ops_rescue} "
        f"or {fake_cat_rescue} or {fake_ap_rescue} or {fake_home} "
        f"or 10.73.1.40 or {fake_pub_ip} or {fake_ts_ip} or {fake_op_ref} or {fake_op_tok}\n",
        encoding="utf-8",
    )
    ts_file = tmp_path / "tailscale.md"
    ts_file.write_text(f"node {fake_ts_ip}\n", encoding="utf-8")
    errors = validate_public_hygiene(tmp_path)
    assert any("secret.tfstate" in e for e in errors)
    assert any(".env" in e for e in errors)
    assert any("gitleaks secret scan failed" in e for e in errors)
    assert any("email_address" in e for e in errors)
    assert any("rescue_host" in e for e in errors)
    assert any("op_reference" in e for e in errors)
    assert any("op_uuid" in e for e in errors)
    assert any("local_home_path" in e for e in errors)
    assert any("10.73.1.40" in e for e in errors)
    assert any("public IPv4 address" in e for e in errors)
    assert any("Tailscale IPv4 address" in e for e in errors)

    for host in (fake_ops_rescue, fake_cat_rescue, fake_ap_rescue, fake_alias_rescue):
        probe = tmp_path / f"{host}.md"
        probe.write_text(f"https://{host}\n", encoding="utf-8")
        assert any("rescue_host" in e and host in e for e in validate_public_hygiene(tmp_path))


@pytest.mark.parametrize(
    "made_up",
    [
        "sk-ant-" + "api03-" + "a1B2c3D4e5" * 9,
        "sk-ant-" + "oat01-" + "a1B2c3D4e5" * 9,
        "tskey-" + "auth-" + "kA1B2c3CNTRL-" + "a1B2c3D4e5" * 3,
        "ci@pve" + "!bot=" + "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
        "PVEAPIToken=" + "root@pam" + "!ops=" + "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
    ],
    ids=["anthropic-api", "anthropic-oauth", "tailscale", "pve", "pve-header"],
)
def test_public_hygiene_catches_more_token_forms(tmp_path: Path, made_up: str) -> None:
    (tmp_path / "notes.md").write_text(f"value {made_up}\n", encoding="utf-8")
    errors = validate_public_hygiene(tmp_path)
    assert any("gitleaks secret scan failed" in e for e in errors)


def test_cjk_per_file_five_percent_threshold(tmp_path: Path) -> None:
    over = tmp_path / "over_5pct.md"
    over.write_text("\u4e2d\u6587\u6d4b\u8bd5\uff1a\u3002" + ("a" * 94), encoding="utf-8")
    assert cjk_file_stats(over) == (6, 100)

    exact = tmp_path / "at_5pct.md"
    exact.write_text("\u4e2d\u6587\u6d4b\u8bd5\uff1a" + ("a" * 95), encoding="utf-8")
    assert cjk_file_stats(exact) == (5, 100)

    occasional = tmp_path / "occasional.md"
    english_prefix = "Display label note " * 6
    occasional_text = english_prefix + "\u4e2d\u6587" + " end"
    occasional.write_text(occasional_text, encoding="utf-8")
    occ_cjk, occ_total = cjk_file_stats(occasional)
    assert occ_cjk == 2
    assert occ_total == 120

    empty = tmp_path / "empty.md"
    empty.write_text("", encoding="utf-8")
    assert cjk_file_stats(empty) == (0, 0)

    binary = tmp_path / "binary.bin"
    binary.write_bytes(b"\x89PNG\r\n\x1a\n\xff\xfe")
    assert cjk_file_stats(binary) == (0, 0)

    nul = tmp_path / "nul.dat"
    nul.write_bytes(b"BIN\x00" + "\u4e2d\u6587".encode("utf-8") * 20)
    assert cjk_file_stats(nul) == (0, 0)

    ext_b = tmp_path / "ext_b.md"
    ext_b.write_text("\U00020000" * 6 + ("a" * 94), encoding="utf-8")
    assert cjk_file_stats(ext_b) == (6, 100)

    errors = validate_public_hygiene(tmp_path)
    assert any(
        "single-file CJK character ratio 6/100 (6.0%) must not exceed 5%: over_5pct.md" in e
        for e in errors
    )
    assert any("ext_b.md" in e for e in errors)
    for allowed in ("at_5pct.md", "occasional.md", "empty.md", "binary.bin", "nul.dat"):
        assert not any(allowed in e for e in errors)

    # Non-ASCII/CJK filename in a git repo must not be C-escaped and skipped by ls-files.
    import subprocess

    cjk_repo = tmp_path / "cjk_git"
    cjk_repo.mkdir()
    subprocess.run(["git", "-C", str(cjk_repo), "init", "-b", "main"], check=True)
    cjk_name = "\u4e2d\u6587\u7b14\u8bb0.md"
    (cjk_repo / cjk_name).write_text(
        "\u4e2d\u6587\u6d4b\u8bd5\uff1a\u3002" + ("a" * 94), encoding="utf-8"
    )
    assert any(cjk_name in e for e in validate_public_hygiene(cjk_repo))


def test_workflows_reject_unpinned_actions(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows" / "test.yml"
    wf.parent.mkdir(parents=True)
    wf.write_text(
        "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
        + "    steps:\n      - uses: actions/checkout@v4\n",
        encoding="utf-8",
    )
    assert any("unpinned-uses" in e for e in validate_workflows(tmp_path))


def test_workflows_reject_invalid_yaml_missing_on_zizmor_cfg_and_ignore(tmp_path: Path) -> None:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    wf = wf_dir / "ci.yml"
    valid = (
        "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      # uses: ./nonexistent\n"
        "      - run: echo ok\n"
    )
    wf.write_text(valid, encoding="utf-8")
    assert validate_workflows(tmp_path) == []

    # Invalid YAML fails closed.
    wf.write_text("on: [push\n", encoding="utf-8")
    assert any("invalid workflow/action YAML" in e for e in validate_workflows(tmp_path))

    # Missing 'on:' fails closed via actionlint.
    wf.write_text("jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n")
    assert any('"on" section is missing' in e for e in validate_workflows(tmp_path))

    # Inline zizmor ignore comment and zizmor.yml config are rejected.
    wf.write_text(valid + "      # zizmor: ignore[unpinned-uses]\n", encoding="utf-8")
    cfg = tmp_path / ".github" / "zizmor.yml"
    cfg.write_text("rules: {}\n", encoding="utf-8")
    errs = validate_workflows(tmp_path)
    assert any("inline zizmor ignore comment disallowed" in e for e in errs)
    assert any("zizmor config file disallowed" in e for e in errs)


def test_harness_links_catch_broken_symlinks(tmp_path: Path) -> None:
    skill = tmp_path / ".agents" / "skills" / "demo" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("v1\n", encoding="utf-8")
    (tmp_path / "AGENTS.md").write_text("rules\n", encoding="utf-8")
    (tmp_path / ".claude").mkdir()
    skills_link = tmp_path / ".claude" / "skills"
    claude_md = tmp_path / "CLAUDE.md"

    # Missing links, copies instead of links, and wrong targets all fail.
    assert len(validate_harness_links(tmp_path)) == 2
    skills_link.mkdir()
    claude_md.write_text("copy\n", encoding="utf-8")
    assert any("must be a symlink" in e for e in validate_harness_links(tmp_path))
    skills_link.rmdir()
    claude_md.unlink()
    skills_link.symlink_to("../elsewhere")
    claude_md.symlink_to("AGENTS.md")
    errs = validate_harness_links(tmp_path)
    assert any(".claude/skills must point to ../.agents/skills" in e for e in errs)
    claude_md.unlink()
    claude_md.symlink_to("missing.md")
    assert any("CLAUDE.md must point to AGENTS.md" in e for e in validate_harness_links(tmp_path))
    claude_md.unlink()
    claude_md.symlink_to("AGENTS.md")

    # Correct links pass; a symlinked or missing SKILL.md source fails.
    skills_link.unlink()
    skills_link.symlink_to("../.agents/skills")
    assert validate_harness_links(tmp_path) == []
    skill.unlink()
    skill.symlink_to(tmp_path / "AGENTS.md")
    assert any("physical SKILL.md" in e for e in validate_harness_links(tmp_path))


def test_host_playbooks_validate_yaml_and_ip_hygiene(tmp_path: Path) -> None:
    pb_dir = tmp_path / "hosts" / "node00"
    pb_dir.mkdir(parents=True)
    pb = pb_dir / "playbook.yml"
    pb.write_text("- hosts: localhost\n  tasks: []\n", encoding="utf-8")
    assert validate_host_playbooks(tmp_path) == []

    pb.write_text("", encoding="utf-8")
    assert any("empty host playbook YAML" in e for e in validate_host_playbooks(tmp_path))

    pb.write_text("hosts: [unclosed\n", encoding="utf-8")
    assert any("invalid host playbook YAML" in e for e in validate_host_playbooks(tmp_path))

    # Hosts directory no longer exempt from hardcoded internal/LAN IP hygiene.
    pb.write_text("- hosts: localhost\n  vars:\n    ip: 10.73.1.20\n", encoding="utf-8")
    assert any("hosts/node00/playbook.yml" in e for e in validate_public_hygiene(tmp_path))

    # 4-part digest-pinned image tags pass hygiene while bare global IPv4 addresses still fail.
    svc = tmp_path / "services" / "demo.yaml"
    svc.parent.mkdir(parents=True)
    svc.write_text(
        "image: clickhouse/clickhouse-server:24.8.14.39@sha256:" + ("e" * 64) + "\n",
        encoding="utf-8",
    )
    pb.write_text("- hosts: localhost\n  tasks: []\n", encoding="utf-8")
    assert validate_public_hygiene(tmp_path) == []
    svc.write_text("endpoint: http://24.8.14.39:8123\n", encoding="utf-8")
    assert any("public IPv4 address 24.8.14.39" in e for e in validate_public_hygiene(tmp_path))
    svc.write_text("smuggle: 10.73.1.40@sha256:" + ("e" * 64) + "\n", encoding="utf-8")
    assert any(
        "hardcoded internal/LAN IP 10.73.1.40" in e for e in validate_public_hygiene(tmp_path)
    )
    svc.write_text("smuggle: 24.8.14.39@sha256:" + ("e" * 64) + "\n", encoding="utf-8")
    assert any("public IPv4 address 24.8.14.39" in e for e in validate_public_hygiene(tmp_path))


def test_check_sh_fails_closed_when_external_tools_missing(tmp_path: Path) -> None:
    import shutil
    import subprocess

    repo_root = Path(__file__).resolve().parents[1]
    stub_bin = tmp_path / "bin"
    stub_bin.mkdir()
    for name in ("python", "ruff", "pytest"):
        p = stub_bin / name
        p.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        p.chmod(0o755)
    # Minimal PATH containing only shell basics (never shellcheck/tofu/ansible-playbook).
    min_bin = tmp_path / "minbin"
    min_bin.mkdir()
    for util in ("bash", "dirname", "env"):
        found = shutil.which(util)
        assert found, util
        (min_bin / util).symlink_to(found)
    base_env = {
        "PATH": str(min_bin),
        "PYTHON": str(stub_bin / "python"),
        "RUFF": str(stub_bin / "ruff"),
        "PYTEST": str(stub_bin / "pytest"),
    }

    # Without --python-only, missing shellcheck must fail non-zero ("cannot tell").
    res = subprocess.run(
        [str(min_bin / "bash"), str(repo_root / "scripts" / "check.sh")],
        env=base_env,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "cannot tell" in res.stderr and "shellcheck" in res.stderr

    # With --python-only, missing external tools are explicitly marked SKIPPED and exit 0.
    res_py = subprocess.run(
        [str(min_bin / "bash"), str(repo_root / "scripts" / "check.sh"), "--python-only"],
        env=base_env,
        capture_output=True,
        text=True,
    )
    assert res_py.returncode == 0, res_py.stderr
    assert "SKIPPED (--python-only): shellcheck" in res_py.stdout
    assert "SKIPPED (--python-only): tofu" in res_py.stdout
    assert "SKIPPED (--python-only): ansible-playbook" in res_py.stdout


def test_check_sh_pre_mode_and_fast_before_slow_ordering(tmp_path: Path) -> None:
    import shutil
    import subprocess

    repo_root = Path(__file__).resolve().parents[1]
    call_log = tmp_path / "calls.log"
    stub_bin = tmp_path / "bin"
    stub_bin.mkdir()
    for name in ("python", "ruff", "pytest", "shellcheck", "tofu", "ansible-playbook"):
        p = stub_bin / name
        p.write_text(
            f'#!/usr/bin/env bash\necho "{name} $*" >> "{call_log}"\nexit 0\n',
            encoding="utf-8",
        )
        p.chmod(0o755)
    for util in ("bash", "dirname", "env", "find", "mktemp", "rm", "mkdir", "chmod", "sort"):
        found = shutil.which(util)
        if found and not (stub_bin / util).exists():
            (stub_bin / util).symlink_to(found)
    base_env = {
        "PATH": str(stub_bin),
        "PYTHON": str(stub_bin / "python"),
        "RUFF": str(stub_bin / "ruff"),
        "PYTEST": str(stub_bin / "pytest"),
        "ANSIBLE_PLAYBOOK": str(stub_bin / "ansible-playbook"),
    }

    # Contradictory flags fail with exit 2.
    for bad_flags in (("--pre", "--full"), ("--pre", "--fix")):
        r_bad = subprocess.run(
            ["bash", str(repo_root / "scripts" / "check.sh"), *bad_flags],
            env=base_env,
            capture_output=True,
            text=True,
        )
        assert r_bad.returncode == 2, (bad_flags, r_bad.returncode, r_bad.stderr)

    # --pre runs fast checks only and skips hygiene, tofu, ansible, and pytest.
    call_log.unlink(missing_ok=True)
    r_pre = subprocess.run(
        ["bash", str(repo_root / "scripts" / "check.sh"), "--pre"],
        env=base_env,
        capture_output=True,
        text=True,
    )
    assert r_pre.returncode == 0, r_pre.stderr
    pre_calls = call_log.read_text(encoding="utf-8").splitlines()
    assert any("graph.py --check" in ln for ln in pre_calls)
    assert any("lib.names --check" in ln for ln in pre_calls)
    assert any(ln.startswith("shellcheck ") for ln in pre_calls)
    assert not any("hygiene" in ln for ln in pre_calls)
    assert not any(ln.startswith(("tofu ", "ansible-playbook ", "pytest ")) for ln in pre_calls)

    # --pre without shellcheck fails closed unless --python-only is passed.
    (stub_bin / "shellcheck").unlink()
    r_miss = subprocess.run(
        ["bash", str(repo_root / "scripts" / "check.sh"), "--pre"],
        env=base_env,
        capture_output=True,
        text=True,
    )
    assert (
        r_miss.returncode != 0
        and "cannot tell" in r_miss.stderr
        and "shellcheck" in r_miss.stderr
    )
    r_pre_py = subprocess.run(
        ["bash", str(repo_root / "scripts" / "check.sh"), "--pre", "--python-only"],
        env=base_env,
        capture_output=True,
        text=True,
    )
    assert r_pre_py.returncode == 0 and "SKIPPED (--python-only): shellcheck" in r_pre_py.stdout

    # Default mode runs shellcheck, tofu fmt-check and ansible-playbook before tofu validate-all.
    sc = stub_bin / "shellcheck"
    sc.write_text(f'#!/usr/bin/env bash\necho "shellcheck $*" >> "{call_log}"\nexit 0\n')
    sc.chmod(0o755)
    call_log.unlink(missing_ok=True)
    r_def = subprocess.run(
        ["bash", str(repo_root / "scripts" / "check.sh")],
        env=base_env,
        capture_output=True,
        text=True,
    )
    assert r_def.returncode == 0, r_def.stderr
    lines = call_log.read_text(encoding="utf-8").splitlines()
    idx_sc = next(i for i, ln in enumerate(lines) if ln.startswith("shellcheck "))
    idx_fmt = next(i for i, ln in enumerate(lines) if ln.startswith("tofu fmt"))
    idx_ans = next(i for i, ln in enumerate(lines) if ln.startswith("ansible-playbook "))
    idx_val = next(i for i, ln in enumerate(lines) if ln.startswith("tofu ") and "validate" in ln)
    assert idx_sc < idx_fmt < idx_ans < idx_val, lines


def test_issue306_upstream_dns_and_ubuntu102_swap_derive_from_facts() -> None:
    import ipaddress

    repo_root = Path(__file__).resolve().parents[1]
    facts = load_facts(FACTS_PATH)
    octets_list = facts["networks"]["upstream_dns_octets"]
    assert len(octets_list) == 2
    for octets in octets_list:
        assert len(octets) == 4
        ipaddress.IPv4Address(".".join(str(o) for o in octets))

    u102_txt = (repo_root / "hosts" / "ubuntu102" / "playbook.yml").read_text(encoding="utf-8")
    assert "infra3_facts.machines.ubuntu102.swap_gib" in u102_txt
    assert "creates: /swapfile" not in u102_txt

    gw_txt = (repo_root / "hosts" / "gateway00" / "playbook.yml").read_text(encoding="utf-8")
    assert 'facts["networks"]["upstream_dns_octets"]' in gw_txt

    locals_txt = (repo_root / "stacks" / "00-foundation" / "locals.tf").read_text(encoding="utf-8")
    assert "local.facts.networks.upstream_dns_octets" in locals_txt
