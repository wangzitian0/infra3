"""Regression tests for #325: data00, prod00, and dokploy00 mount / and /srv/rustfs with noatime."""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def _load_tasks(host: str) -> list[dict]:
    pb = ROOT / "hosts" / host / "playbook.yml"
    doc = yaml.safe_load(pb.read_text(encoding="utf-8"))
    return doc[0]["tasks"]


@pytest.mark.parametrize("host", ["data00", "prod00", "dokploy00"])
def test_issue325_playbook_configures_root_noatime(host: str) -> None:
    tasks = _load_tasks(host)
    matching = [
        t
        for t in tasks
        if t.get("name") == "Ensure root filesystem (/) is mounted with noatime"
    ]
    assert len(matching) == 1
    script = matching[0]["ansible.builtin.shell"]
    assert "noatime" in script
    assert "mount -o remount,noatime /" in script


def test_issue325_data00_configures_rustfs_noatime() -> None:
    tasks = _load_tasks("data00")
    fstab_task = next(
        t
        for t in tasks
        if t.get("name") == "Ensure dedicated RustFS XFS volume is persisted in /etc/fstab"
    )
    assert "defaults,noatime,nofail,discard" in fstab_task["ansible.builtin.lineinfile"]["line"]
    mount_task = next(t for t in tasks if t.get("name") == "Mount /srv/rustfs with noatime")
    assert "mount -o remount,noatime /srv/rustfs" in mount_task["ansible.builtin.shell"]


def test_issue325_fstab_rewrite_script_is_idempotent(tmp_path: Path) -> None:
    tasks = _load_tasks("prod00")
    shell_src = next(
        t for t in tasks if t.get("name") == "Ensure root filesystem (/) is mounted with noatime"
    )["ansible.builtin.shell"]
    py_start = shell_src.index("from pathlib import Path")
    py_end = shell_src.index("\nPY\n")
    py_body = textwrap.dedent(shell_src[py_start:py_end])

    fstab = tmp_path / "fstab"
    fstab.write_text(
        "# cloud-init fstab\n"
        "LABEL=cloudimg-rootfs / ext4 discard,errors=remount-ro 0 1\n"
        "UUID=1234 /boot/efi vfat umask=0077 0 1\n"
        "/swapfile none swap sw 0 0\n",
        encoding="utf-8",
    )
    patched = py_body.replace('Path("/etc/fstab")', f"Path({str(fstab)!r})")
    env = dict(os.environ)

    first = subprocess.run([sys.executable, "-c", patched], env=env, capture_output=True, text=True)
    assert first.returncode == 0, first.stderr
    assert "fstab_updated" in first.stdout
    content1 = fstab.read_text(encoding="utf-8")
    assert "LABEL=cloudimg-rootfs / ext4 discard,errors=remount-ro,noatime 0 1" in content1
    assert "/boot/efi vfat umask=0077 0 1" in content1
    assert "/swapfile none swap sw 0 0" in content1

    second = subprocess.run(
        [sys.executable, "-c", patched], env=env, capture_output=True, text=True
    )
    assert second.returncode == 0, second.stderr
    assert "fstab_updated" not in second.stdout
    assert fstab.read_text(encoding="utf-8") == content1
