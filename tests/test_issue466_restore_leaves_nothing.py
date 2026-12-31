"""A test child process reaches no ambient container daemon (#466)."""

from __future__ import annotations

import subprocess

import pytest


@pytest.mark.parametrize(
    "env", [None, {"PATH": "/usr/bin:/bin"}], ids=["inherited", "built-from-nothing"]
)
def test_a_child_of_a_test_reaches_no_container_daemon(env: dict[str, str] | None) -> None:
    # `docker info` is how backup/export scripts discover containers. `info` changes nothing.
    probe = "docker info >/dev/null 2>&1 || podman info >/dev/null 2>&1"
    res = subprocess.run(
        ["sh", "-c", f'printf %s "$BACKUP_AUTO_DISCOVER_PG"; {probe}'],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert res.stdout == "0"
