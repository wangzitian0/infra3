"""Behavioral tests for fail-closed empty backup detection and --expect-store (#293)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BACKUP_SH = ROOT / "scripts" / "backup_and_verify.sh"
PASSPHRASE = "unit-test-passphrase-only"


def _make_stub_docker(
    bin_dir: Path,
    pg_containers: list[str],
    redis_bytes: bytes = b"",
) -> Path:
    """Create a stub docker binary for pg discovery, pg_dump, psql, and redis RDB export."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    stub = bin_dir / "docker"
    containers_repr = repr(pg_containers)
    redis_hex = redis_bytes.hex()
    stub.write_text(
        f"""#!/usr/bin/env python3
import pathlib, sys

args = sys.argv[1:]
cmd = args[0] if args else ""
pg_containers = {containers_repr}
redis_bytes = bytes.fromhex({redis_hex!r})

if cmd == "info":
    sys.exit(0)
if cmd == "ps":
    for name in pg_containers:
        print(name)
    sys.exit(0)
if cmd == "exec":
    idx = 1
    while idx < len(args) and args[idx].startswith("-"):
        idx += 1
    cname = args[idx] if idx < len(args) else ""
    rest = args[idx + 1 :]
    joined = " ".join(rest)
    if "pg_dump" in rest:
        print(f"-- dump for {{cname}}\\nCREATE TABLE items (id int);")
        sys.exit(0)
    if "psql" in rest:
        print("items:1")
        sys.exit(0)
    if "POSTGRES_USER" in joined:
        print("appuser", end="")
        sys.exit(0)
    if "POSTGRES_DB" in joined:
        print("appdb", end="")
        sys.exit(0)
    if "redis-cli" in joined or "rm" in rest:
        sys.exit(0)
    sys.exit(0)
if cmd == "cp":
    dst = pathlib.Path(args[2])
    dst.write_bytes(redis_bytes)
    sys.exit(0)
sys.exit(0)
""",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return stub


def _make_stub_rclone(bin_dir: Path) -> Path:
    """Create a tiny stub rclone binary supporting copy/copyto/sync for local tests."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    stub = bin_dir / "rclone"
    stub.write_text(
        """#!/usr/bin/env python3
import pathlib, sys

args = [a for a in sys.argv[1:] if a != "--"]
if not args:
    sys.exit(0)
cmd = args[0]
if cmd == "copyto":
    sys.exit(4)
if cmd == "sync":
    dst = pathlib.Path(args[-1])
    if ":" not in args[-1]:
        dst.mkdir(parents=True, exist_ok=True)
        (dst / "obj.bin").write_bytes(b"s3-object-payload")
sys.exit(0)
""",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return stub


def _base_env(bin_dir: Path) -> dict[str, str]:
    return {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "BACKUP_PASSPHRASE": PASSPHRASE,
        "BACKUP_REQUIRE_MOUNTPOINT": "0",
        "BACKUP_EPHEMERAL_PG_VERIFY": "0",
    }


def _find_manifests(dest: Path) -> list[Path]:
    return sorted(dest.glob("infra3-backup-*.restic.json"))


def test_scheduled_run_zero_sources_fails_closed(tmp_path: Path) -> None:
    """Reproduces #293: no containers, no dirs, no S3 must exit non-zero and write no status."""
    bin_dir = tmp_path / "bin"
    _make_stub_docker(bin_dir, pg_containers=[])
    _make_stub_rclone(bin_dir)

    dest = tmp_path / "dest"
    status_file = tmp_path / "status" / "backup-status.json"
    env = {
        **_base_env(bin_dir),
        "BACKUP_DEST": str(dest),
        "BACKUP_AUTO_DISCOVER_PG": "1",
        "BACKUP_REQUIRE_OFFSITE": "1",
        "BACKUP_R2_DEST": "r2:bucket/host",
        "BACKUP_DRIVE_DEST": "drive:host",
        "BACKUP_STATUS_FILE": str(status_file),
    }

    res = subprocess.run(
        ["bash", str(BACKUP_SH), "scheduled-run"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode != 0
    assert "zero data sources" in res.stderr
    assert "BACKUP_OK" not in res.stdout
    assert "SCHEDULED_BACKUP_OK" not in res.stdout
    assert _find_manifests(dest) == []
    assert not (dest / "restic-repo").exists()
    assert not status_file.exists()


def test_expected_store_missing_leaves_status_untouched(tmp_path: Path) -> None:
    """Missing expected store fails before manifest creation and preserves existing status file."""
    bin_dir = tmp_path / "bin"
    _make_stub_docker(bin_dir, pg_containers=["app1-postgres"])

    dest = tmp_path / "dest"
    status_file = tmp_path / "backup-status.json"
    sentinel = json.dumps({"last_success_unix": 1700000000, "archive": "/old/manifest.json"})
    status_file.write_text(sentinel, encoding="utf-8")

    env = {
        **_base_env(bin_dir),
        "BACKUP_DEST": str(dest),
        "BACKUP_AUTO_DISCOVER_PG": "1",
        "BACKUP_EXPECTED_STORES": "pg:app1-postgres,pg:app2-postgres",
        "BACKUP_STATUS_FILE": str(status_file),
    }
    res = subprocess.run(
        ["bash", str(BACKUP_SH), "scheduled-run"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode != 0
    assert "pg:app2-postgres" in res.stderr
    assert _find_manifests(dest) == []
    assert not (dest / "restic-repo").exists()
    assert status_file.read_text(encoding="utf-8") == sentinel

    # Repeatable --expect-store flags on direct backup command also fail closed.
    res_direct = subprocess.run(
        [
            "bash",
            str(BACKUP_SH),
            "backup",
            "--dest",
            str(dest),
            "--auto-discover-pg",
            "--expect-store",
            "pg:app1-postgres",
            "--expect-store",
            "pg:app2-postgres",
        ],
        env=_base_env(bin_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_direct.returncode != 0
    assert "pg:app2-postgres" in res_direct.stderr
    assert _find_manifests(dest) == []


def test_scheduled_run_matching_expected_pg_store_succeeds(tmp_path: Path) -> None:
    """Matching expected store exits 0, records collected_stores, and updates status file."""
    bin_dir = tmp_path / "bin"
    _make_stub_docker(bin_dir, pg_containers=["app1-postgres"])

    dest = tmp_path / "dest"
    status_file = tmp_path / "backup-status.json"
    env = {
        **_base_env(bin_dir),
        "BACKUP_DEST": str(dest),
        "BACKUP_AUTO_DISCOVER_PG": "1",
        "BACKUP_EXPECTED_STORES": "pg:app1-postgres",
        "BACKUP_STATUS_FILE": str(status_file),
    }
    res = subprocess.run(
        ["bash", str(BACKUP_SH), "scheduled-run"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "BACKUP_OK" in res.stdout
    assert "RESTORE_VERIFY_OK" in res.stdout
    assert "SCHEDULED_BACKUP_OK" in res.stdout

    status = json.loads(status_file.read_text(encoding="utf-8"))
    manifest_path = Path(status["archive"])
    assert manifest_path.is_file()
    assert isinstance(status["last_success_unix"], int)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["collected_stores"] == ["pg:app1-postgres"]


def test_all_store_types_normalization_and_restore_verify(tmp_path: Path) -> None:
    """Verify pg, redis, data (trailing slash normalized), and s3 specs end-to-end."""
    bin_dir = tmp_path / "bin"
    _make_stub_docker(bin_dir, pg_containers=["app1-postgres"], redis_bytes=b"REDIS0009data")
    _make_stub_rclone(bin_dir)

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "payload.txt").write_text("hello", encoding="utf-8")

    dest = tmp_path / "dest"
    env = _base_env(bin_dir)

    expected_csv = f"pg:app1-postgres,redis:cache1,data:{data_dir}/,s3"
    r_bkp = subprocess.run(
        [
            "bash",
            str(BACKUP_SH),
            "backup",
            "--dest",
            str(dest),
            "--auto-discover-pg",
            "--redis-container",
            "cache1",
            "--data-dir",
            f"{data_dir}/",
            "--s3-source",
            "s3:my-bucket",
            "--expect-store",
            expected_csv,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    archive = next(
        line.split("file=", 1)[1] for line in r_bkp.stdout.splitlines() if "BACKUP_OK" in line
    )
    manifest = json.loads(Path(archive).read_text(encoding="utf-8"))
    assert manifest["collected_stores"] == [
        "pg:app1-postgres",
        "redis:cache1",
        f"data:{data_dir}",
        "s3:s3:my-bucket",
    ]

    r_ver = subprocess.run(
        [
            "bash",
            str(BACKUP_SH),
            "restore-verify",
            "--archive",
            archive,
            "--expect-store",
            f"pg:app1-postgres redis:cache1 data:{data_dir} s3:s3:my-bucket",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "RESTORE_VERIFY_OK" in r_ver.stdout

    # Generic "s3" matches "s3:s3:my-bucket"; a mismatched source fails closed.
    subprocess.run(
        ["bash", str(BACKUP_SH), "restore-verify", "--archive", archive, "--expect-store", "s3"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    r_bad_s3 = subprocess.run(
        [
            "bash",
            str(BACKUP_SH),
            "restore-verify",
            "--archive",
            archive,
            "--expect-store",
            "s3:other-bucket",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_bad_s3.returncode != 0


def test_restore_verify_rejects_missing_forged_and_empty_stores(tmp_path: Path) -> None:
    """Reject missing/forged stores and empty collected_stores; preserve legacy compat."""
    bin_dir = tmp_path / "bin"
    _make_stub_docker(bin_dir, pg_containers=["app1-postgres"])

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "item.txt").write_text("value", encoding="utf-8")

    dest = tmp_path / "dest"
    env = _base_env(bin_dir)
    r_bkp = subprocess.run(
        [
            "bash",
            str(BACKUP_SH),
            "backup",
            "--dest",
            str(dest),
            "--auto-discover-pg",
            "--data-dir",
            str(data_dir),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    archive = Path(
        next(
            line.split("file=", 1)[1] for line in r_bkp.stdout.splitlines() if "BACKUP_OK" in line
        )
    )
    base_manifest = json.loads(archive.read_text(encoding="utf-8"))

    def _write_manifest(name: str, payload: dict) -> str:
        p = tmp_path / f"{name}.restic.json"
        p.write_text(json.dumps(payload), encoding="utf-8")
        return str(p)

    # Missing expected store in manifest.
    r_miss = subprocess.run(
        [
            "bash",
            str(BACKUP_SH),
            "restore-verify",
            "--archive",
            str(archive),
            "--expect-store",
            "pg:app1-postgres,pg:app2-postgres",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_miss.returncode != 0

    # Forged manifest entries absent from the actual restic snapshot.
    forged_cases = [
        ("forged-pg", "pg:ghost-postgres", {"collected_stores": ["pg:ghost-postgres"]}),
        ("forged-redis", "redis:ghost", {"collected_stores": ["redis:ghost"]}),
        (
            "forged-data",
            f"data:{tmp_path / 'absent'}",
            {"collected_stores": [f"data:{tmp_path / 'absent'}"]},
        ),
    ]
    for name, spec, patch in forged_cases:
        forged_path = _write_manifest(name, {**base_manifest, **patch})
        res = subprocess.run(
            [
                "bash",
                str(BACKUP_SH),
                "restore-verify",
                "--archive",
                forged_path,
                "--expect-store",
                spec,
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode != 0, f"{name} should fail closed"

    # Empty collected_stores fails even without --expect-store.
    empty_cs = _write_manifest("empty-cs", {**base_manifest, "collected_stores": []})
    r_empty = subprocess.run(
        ["bash", str(BACKUP_SH), "restore-verify", "--archive", empty_cs],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_empty.returncode != 0

    # Legacy manifest lacking collected_stores passes without --expect-store and fails with it.
    legacy_payload = {k: v for k, v in base_manifest.items() if k != "collected_stores"}
    legacy_path = _write_manifest("legacy", legacy_payload)
    r_legacy_ok = subprocess.run(
        ["bash", str(BACKUP_SH), "restore-verify", "--archive", legacy_path],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "RESTORE_VERIFY_OK" in r_legacy_ok.stdout

    r_legacy_fail = subprocess.run(
        [
            "bash",
            str(BACKUP_SH),
            "restore-verify",
            "--archive",
            legacy_path,
            "--expect-store",
            "pg:app1-postgres",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_legacy_fail.returncode != 0


@pytest.mark.parametrize("bad_spec", ["foo:bar", "openbao", "pg:", "redis:", "data:", "s3:"])
def test_unknown_or_empty_expect_store_spec_exits_2(tmp_path: Path, bad_spec: str) -> None:
    """Unknown spec prefixes or empty targets exit 2 on both backup and restore-verify."""
    env = {**os.environ, "BACKUP_PASSPHRASE": PASSPHRASE}
    manifest = tmp_path / "m.restic.json"
    manifest.write_text("{}", encoding="utf-8")

    r_bkp = subprocess.run(
        [
            "bash",
            str(BACKUP_SH),
            "backup",
            "--dest",
            str(tmp_path / "dest"),
            "--expect-store",
            bad_spec,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_bkp.returncode == 2

    r_ver = subprocess.run(
        [
            "bash",
            str(BACKUP_SH),
            "restore-verify",
            "--archive",
            str(manifest),
            "--expect-store",
            bad_spec,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_ver.returncode == 2


def test_openbao_data_dir_flag_rejected_after_raft_retirement(tmp_path: Path) -> None:
    """#296 retired --openbao-data-dir from backup_and_verify.sh; passing it must exit 2."""
    env = {**os.environ, "BACKUP_PASSPHRASE": PASSPHRASE}
    res = subprocess.run(
        [
            "bash",
            str(BACKUP_SH),
            "backup",
            "--dest",
            str(tmp_path / "dest"),
            "--openbao-data-dir",
            str(tmp_path / "old-openbao"),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 2
    assert "unknown option" in res.stderr


def test_show_policy_unchanged() -> None:
    """show-policy output values remain untouched."""
    res = subprocess.run(
        ["bash", str(BACKUP_SH), "show-policy"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert res.stdout.strip().splitlines() == [
        "PROD_BACKUP_INTERVAL_HOURS=24",
        "PROD_BACKUP_MAX_RUN_HOURS=2",
        "NONPROD_BACKUP_INTERVAL_HOURS=168",
        "NONPROD_BACKUP_MAX_RUN_HOURS=6",
        "AUTO_INTEGRITY_VERIFY_HOURS=24",
    ]
