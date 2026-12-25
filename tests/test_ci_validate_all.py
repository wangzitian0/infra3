"""Tests for dynamic OpenTofu stack discovery (`validate-all`) and host playbook syntax checks."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_validate_all_discovers_all_stacks_and_fails_on_bad_hcl(tmp_path: Path) -> None:
    script_src = ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh"
    script_text = script_src.read_text(encoding="utf-8")
    validate_section = script_text.split("validate-all)", 1)[1].split(";;", 1)[0]
    assert "-not -path '*/.terraform/*'" in validate_section
    assert "stacks/00-foundation" not in validate_section

    if shutil.which("tofu") is None:
        pytest.skip("tofu CLI not installed")

    # Exercise `run_iac_stack.sh validate-all` end-to-end on a tree containing a broken stack
    # plus a `.terraform` directory that must be pruned.
    fake_repo = tmp_path / "repo"
    copied_script = fake_repo / ".github" / "actions" / "iac" / "run_iac_stack.sh"
    copied_script.parent.mkdir(parents=True)
    shutil.copy2(script_src, copied_script)
    copied_script.chmod(0o755)

    good_stack = fake_repo / "stacks" / "00-foundation"
    good_stack.mkdir(parents=True)
    (good_stack / "main.tf").write_text('resource "terraform_data" "ok" {}\n', encoding="utf-8")
    ignored_tf = good_stack / ".terraform" / "modules" / "m"
    ignored_tf.mkdir(parents=True)
    (ignored_tf / "broken.tf").write_text("invalid {{{ hcl\n", encoding="utf-8")

    runner_env = {
        k: v for k, v in os.environ.items() if k != "REPO_ROOT"
    }
    runner_env["GITHUB_WORKSPACE"] = str(tmp_path / "ambient-runner-workspace")

    ok_res = subprocess.run(
        ["bash", str(copied_script), "validate-all"],
        capture_output=True,
        text=True,
        env=runner_env,
    )
    assert ok_res.returncode == 0, ok_res.stdout + ok_res.stderr
    assert "==> validating stacks/00-foundation" in ok_res.stdout

    # Out-of-tree copy (such as $RUNNER_TEMP/run_iac_stack.sh) falls back to GITHUB_WORKSPACE.
    out_of_tree = tmp_path / "runner_temp" / "run_iac_stack.sh"
    out_of_tree.parent.mkdir(parents=True)
    shutil.copy2(script_src, out_of_tree)
    out_of_tree.chmod(0o755)
    oot_res = subprocess.run(
        ["bash", str(out_of_tree), "validate-all"],
        capture_output=True,
        text=True,
        env={**runner_env, "GITHUB_WORKSPACE": str(fake_repo)},
    )
    assert oot_res.returncode == 0, oot_res.stdout + oot_res.stderr
    assert "==> validating stacks/00-foundation" in oot_res.stdout

    bad_stack = fake_repo / "stacks" / "99-broken"
    bad_stack.mkdir(parents=True)
    (bad_stack / "main.tf").write_text(
        'resource "terraform_data" "bad" { nonexistent_arg = 1 }\n',
        encoding="utf-8",
    )
    bad_res = subprocess.run(
        ["bash", str(copied_script), "validate-all"],
        capture_output=True,
        text=True,
        env=runner_env,
    )
    assert bad_res.returncode != 0
    assert "==> validating stacks/99-broken" in bad_res.stdout


def test_ansible_syntax_check_passes_live_and_rejects_unknown_module(tmp_path: Path) -> None:
    ansible_bin = shutil.which("ansible-playbook")
    if ansible_bin is None:
        pytest.skip("ansible-playbook CLI not installed")
    playbooks = sorted((ROOT / "hosts").glob("*/playbook.yml"))
    assert len(playbooks) == 7
    for pb in playbooks:
        ok = subprocess.run(
            [ansible_bin, "-i", "localhost,", "--syntax-check", str(pb)],
            capture_output=True,
            text=True,
        )
        assert ok.returncode == 0, f"syntax-check failed for {pb}:\n{ok.stderr}"

    bad_pb = tmp_path / "bad_play.yml"
    bad_pb.write_text(
        "- name: bad\n  hosts: localhost\n  tasks:\n"
        "    - name: unknown\n      ansible.builtin.nonexistent_module_xyz: {}\n",
        encoding="utf-8",
    )
    bad = subprocess.run(
        [ansible_bin, "-i", "localhost,", "--syntax-check", str(bad_pb)],
        capture_output=True,
        text=True,
    )
    assert bad.returncode != 0
