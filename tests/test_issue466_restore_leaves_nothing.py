"""A restore check leaves no copy of the database, and a test reaches no real container (#466)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

BACKUP_SH = Path(__file__).resolve().parents[1] / "scripts" / "backup_and_verify.sh"


def _volume_docker(bin_dir: Path, volumes: Path, restored_counts: str) -> None:
    """A docker stub: `run` gives the container a volume, and only `rm -v` removes it."""
    bin_dir.mkdir()
    volumes.mkdir()
    stub = bin_dir / "docker"
    stub.write_text(
        f"""#!/usr/bin/env python3
import pathlib, sys

volumes = pathlib.Path({str(volumes)!r})
cmd, args = sys.argv[1], sys.argv[2:]
if cmd == "run":
    (volumes / args[args.index("--name") + 1]).touch()
elif cmd == "rm":
    short = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
    if "v" in short or "--volumes" in args:
        (volumes / args[-1]).unlink(missing_ok=True)
elif cmd == "exec":
    if "pg_dump" in args:
        print("CREATE TABLE items (id int);")
    elif "-Atc" in args:
        restored = any((volumes / a).exists() for a in args)
        print({restored_counts!r} if restored else "items:1")
""",
        encoding="utf-8",
    )
    stub.chmod(0o755)


@pytest.mark.parametrize(
    ("restored_counts", "passes"),
    [("items:1", True), ("items:2", False)],
    ids=["check-passes", "check-fails-in-the-exit-trap"],
)
def test_restore_check_removes_the_volume_of_its_container(
    tmp_path: Path, restored_counts: str, passes: bool
) -> None:
    bin_dir, volumes = tmp_path / "bin", tmp_path / "volumes"
    _volume_docker(bin_dir, volumes, restored_counts)
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "BACKUP_PASSPHRASE": "unit-test-passphrase-only",
        "BACKUP_DEST": str(tmp_path / "dest"),
        "BACKUP_REQUIRE_MOUNTPOINT": "0",
        "BACKUP_AUTO_DISCOVER_PG": "0",
        "BACKUP_PG_CONTAINER": "source-postgres",
        "BACKUP_STATUS_FILE": str(tmp_path / "status.json"),
    }

    res = subprocess.run(
        ["bash", str(BACKUP_SH), "scheduled-run"], env=env, capture_output=True, text=True
    )

    assert (res.returncode == 0) is passes, res.stderr
    # The restore check ran: it restored into the stub container and compared the row counts.
    assert ("RESTORE_VERIFY_OK" in res.stdout) is passes, res.stdout
    assert passes or f"+{restored_counts}" in res.stdout, res.stdout
    assert [v.name for v in volumes.iterdir()] == []


@pytest.mark.parametrize(
    "env", [None, {"PATH": "/usr/bin:/bin"}], ids=["inherited", "built-from-nothing"]
)
def test_a_child_of_a_test_reaches_no_container_daemon(env: dict[str, str] | None) -> None:
    # `docker info` is how the script decides to discover containers. `info` changes nothing.
    probe = "docker info >/dev/null 2>&1 || podman info >/dev/null 2>&1"
    res = subprocess.run(
        ["sh", "-c", f'printf %s "$BACKUP_AUTO_DISCOVER_PG"; {probe}'],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert res.stdout == "0"
