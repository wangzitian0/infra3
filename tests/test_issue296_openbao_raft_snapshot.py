"""Behavioral and syntax tests for OpenBao Raft snapshot backup (#296, #299)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import time
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SNAP_SH = ROOT / "hosts" / "dokploy00" / "files" / "openbao_raft_snapshot.sh"
BACKUP_SH = ROOT / "scripts" / "backup_and_verify.sh"
PLAYBOOK = ROOT / "hosts" / "dokploy00" / "playbook.yml"
FAKE_PUBKEY = "age1" + "q" * 58


def _build_snapshot_tar_bytes(
    *,
    raft_index: int = 42,
    tamper_sums: bool = False,
    pad_bytes: int = 0,
) -> bytes:
    """Create a valid (or deliberately tampered/oversized) Raft snapshot tar.gz."""
    state_bytes = b"raft-state-payload" + (os.urandom(pad_bytes) if pad_bytes else b"")
    meta_bytes = json.dumps({"index": raft_index, "term": 3}).encode("utf-8")
    sealed_bytes = b"sealed-signature-placeholder"
    entries = {
        "state.bin": state_bytes,
        "meta.json": meta_bytes,
        "SHA256SUMS.sealed": sealed_bytes,
    }
    sums_lines = [
        f"{hashlib.sha256(state_bytes).hexdigest()}  state.bin",
        f"{hashlib.sha256(meta_bytes).hexdigest()}  meta.json",
    ]
    if tamper_sums:
        sums_lines[0] = f"{'0' * 64}  state.bin"
    entries["SHA256SUMS"] = ("\n".join(sums_lines) + "\n").encode("utf-8")

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _make_hermetic_env(
    tmp_path: Path,
    *,
    kv_state: dict[str, dict[str, object]],
    acl_state: dict[str, str],
    snap_bytes: bytes,
    rclone_bad_size: bool = False,
) -> tuple[dict[str, str], Path, Path, Path, Path]:
    """Build fake bao, age, and rclone binaries backed by local directories."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    remote_dir = tmp_path / "remote_r2"
    remote_dir.mkdir(exist_ok=True)
    run_dir = tmp_path / "run"
    run_dir.mkdir(exist_ok=True)
    state_dir = tmp_path / "state"
    state_dir.mkdir(exist_ok=True)
    bao_log = tmp_path / "bao.log"
    snap_file = tmp_path / "fixture.snap"
    snap_file.write_bytes(snap_bytes)

    kv_file = tmp_path / "kv.json"
    kv_file.write_text(json.dumps(kv_state), encoding="utf-8")
    acl_file = tmp_path / "acl.json"
    acl_file.write_text(json.dumps(acl_state), encoding="utf-8")

    trig_tok = tmp_path / "trigger.token"
    trig_tok.write_text("tok-trigger\n", encoding="utf-8")
    snap_tok = tmp_path / "snapshot.token"
    snap_tok.write_text("tok-snapshot\n", encoding="utf-8")
    env_file = tmp_path / "snapshot.env"
    env_file.write_text(
        "\n".join(
            [
                f"BACKUP_AGE_PUBKEY={FAKE_PUBKEY}",
                "OWNER_R2_BUCKET=test-r2-bucket",
                "OWNER_R2_S3_ENDPOINT=https://127.0.0.1:9000",
                "OWNER_R2_ACCESS_KEY=test-ak",
                "OWNER_R2_SECRET_KEY=test-sk",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    bao_stub = bin_dir / "bao"
    bao_stub.write_text(
        f"""#!/usr/bin/env python3
import json, os, pathlib, sys

args = sys.argv[1:]
tok = os.environ.get("VAULT_TOKEN", "")
with pathlib.Path({str(bao_log)!r}).open("a", encoding="utf-8") as fh:
    fh.write(f"tok={{tok}} args={{' '.join(args)}}\\n")

if any("kv/data" in a for a in args):
    sys.stderr.write("forbidden kv/data access\\n")
    sys.exit(9)

kv = json.loads(pathlib.Path({str(kv_file)!r}).read_text(encoding="utf-8"))
acl = json.loads(pathlib.Path({str(acl_file)!r}).read_text(encoding="utf-8"))

if args[:2] == ["list", "-format=json"]:
    assert tok == "tok-trigger", f"expected trigger token, got {{tok}}"
    path = args[2]
    if path == "sys/policies/acl":
        print(json.dumps(sorted(acl.keys())))
        sys.exit(0)
    if path == "kv/metadata" or path.startswith("kv/metadata/"):
        prefix = path[len("kv/metadata"):].lstrip("/")
        if prefix and not prefix.endswith("/"):
            prefix += "/"
        children = set()
        for k in kv:
            if k.startswith(prefix):
                rem = k[len(prefix):]
                children.add(rem.split("/", 1)[0] + "/" if "/" in rem else rem)
        if not children:
            sys.stderr.write("No value found\\n")
            sys.exit(2)
        print(json.dumps(sorted(children)))
        sys.exit(0)

if args[:2] == ["read", "-format=json"]:
    assert tok == "tok-trigger", f"expected trigger token, got {{tok}}"
    path = args[2]
    if path.startswith("kv/metadata/"):
        key = path[len("kv/metadata/"):]
        print(json.dumps({{"data": kv[key]}}))
        sys.exit(0)
    if path.startswith("sys/policies/acl/"):
        name = path[len("sys/policies/acl/"):]
        print(json.dumps({{"data": {{"name": name, "policy": acl[name]}}}}))
        sys.exit(0)

if args[:4] == ["operator", "raft", "snapshot", "save"]:
    assert tok == "tok-snapshot", f"expected snapshot token, got {{tok}}"
    out_path = pathlib.Path(args[4])
    out_path.write_bytes(pathlib.Path({str(snap_file)!r}).read_bytes())
    sys.exit(0)

sys.stderr.write(f"unexpected bao args: {{args}}\\n")
sys.exit(3)
""",
        encoding="utf-8",
    )
    bao_stub.chmod(0o755)

    age_stub = bin_dir / "age"
    age_stub.write_text(
        """#!/usr/bin/env python3
import pathlib, re, sys

args = sys.argv[1:]
recipient = args[args.index("-r") + 1]
out_path = pathlib.Path(args[args.index("-o") + 1])
in_path = pathlib.Path(args[-1])
if not re.fullmatch(r"age1[0-9a-z]+", recipient):
    sys.stderr.write(f"invalid age recipient: {recipient}\\n")
    sys.exit(1)
payload = in_path.read_bytes()
out_path.write_bytes(f"age-encryption.org/v1\\n-> X25519 {recipient}\\n---\\n".encode() + payload)
""",
        encoding="utf-8",
    )
    age_stub.chmod(0o755)

    rclone_log = tmp_path / "rclone.log"
    rclone_stub = bin_dir / "rclone"
    rclone_stub.write_text(
        f"""#!/usr/bin/env python3
import json, os, pathlib, shutil, sys

args = sys.argv[1:]
remote_root = pathlib.Path({str(remote_dir)!r})
with pathlib.Path({str(rclone_log)!r}).open("a", encoding="utf-8") as fh:
    fh.write(
        json.dumps(
            {{
                "args": args,
                "cfg_provider": os.environ.get("RCLONE_CONFIG_S3_PROVIDER"),
                "s3_provider": os.environ.get("RCLONE_S3_PROVIDER"),
                "cfg_ncb": os.environ.get("RCLONE_CONFIG_S3_NO_CHECK_BUCKET"),
                "s3_ncb": os.environ.get("RCLONE_S3_NO_CHECK_BUCKET"),
            }}
        )
        + "\\n"
    )

def _resolve(target: str) -> pathlib.Path:
    assert target.startswith(":s3:test-r2-bucket/"), f"unexpected target: {{target}}"
    return remote_root / target[len(":s3:test-r2-bucket/"):]

if args[0] == "copyto":
    assert "--immutable" in args
    src = pathlib.Path(args[-2])
    dst = _resolve(args[-1])
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)
    sys.exit(0)
if args[0] == "lsjson":
    dst = _resolve(args[-1])
    sz = dst.stat().st_size + (1 if {rclone_bad_size!r} else 0)
    print(json.dumps([{{"Path": dst.name, "Size": sz}}]))
    sys.exit(0)
sys.exit(3)
""",
        encoding="utf-8",
    )
    rclone_stub.chmod(0o755)

    env = {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "HOME": os.environ.get("HOME", "/tmp"),
        "OPENBAO_ADDR": "http://127.0.0.1:8200",
        "TRIGGER_TOKEN_FILE": str(trig_tok),
        "SNAPSHOT_TOKEN_FILE": str(snap_tok),
        "SNAPSHOT_ENV_FILE": str(env_file),
        "STATE_DIR": str(state_dir),
        "RUN_DIR": str(run_dir),
    }
    return env, remote_dir, run_dir, state_dir, bao_log


def test_no_pebbledb_or_openbao_data_dir_refs() -> None:
    pattern = re.compile(r"pebbledb|openbao-data-dir")
    for path in (PLAYBOOK, BACKUP_SH):
        hits = [
            f"{path.name}:{idx}: {line}"
            for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
            if pattern.search(line)
        ]
        assert hits == [], f"unexpected legacy references: {hits}"


def test_syntax_shellcheck_and_ansible_check() -> None:
    subprocess.run(["bash", "-n", str(SNAP_SH), str(BACKUP_SH)], check=True)
    subprocess.run(["shellcheck", str(SNAP_SH), str(BACKUP_SH)], check=True)
    subprocess.run(
        ["ansible-playbook", "--syntax-check", str(PLAYBOOK)],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )


def test_unmigrated_store_keeps_its_storage_backup_job_and_files() -> None:
    tasks = yaml.safe_load(PLAYBOOK.read_text(encoding="utf-8"))[0]["tasks"]
    gate = "openbao_raft_guard.rc | default(1) == 0"
    touches = re.compile(
        r"/etc/openbao/openbao\.hcl|/etc/infra3/backup\.env|/srv/backups"
        r"|/usr/local/sbin/infra3-backup-verify|infra3-backup-verify\.(service|timer)"
        r"|infra3-openbao-digest-watch"
    )
    guard = next(i for i, task in enumerate(tasks) if task.get("register") == "openbao_raft_guard")
    changing = [
        (i, task)
        for i, task in enumerate(tasks)
        if task.keys() & {"ansible.builtin.copy", "ansible.builtin.file", "ansible.builtin.systemd"}
        and touches.search(json.dumps(task, default=str))
    ]
    assert len(changing) == 8, [task["name"] for _, task in changing]
    for i, task in changing:
        assert i > guard and task.get("when") == gate, task["name"]


def test_guard_migration_fail_closed_and_pass_cases(tmp_path: Path) -> None:
    empty_old = tmp_path / "empty_old"
    empty_old.mkdir()
    missing_old = tmp_path / "missing_old"
    populated_old = tmp_path / "populated_old"
    populated_old.mkdir()
    (populated_old / "MANIFEST-000001").write_text("x", encoding="utf-8")

    empty_raft = tmp_path / "empty_raft"
    empty_raft.mkdir()
    missing_raft = tmp_path / "missing_raft"
    populated_raft = tmp_path / "populated_raft"
    populated_raft.mkdir()
    (populated_raft / "vault.db").write_bytes(b"db")

    # Populated old + missing/empty raft must fail closed.
    for raft_dir in (missing_raft, empty_raft):
        res = subprocess.run(
            [
                "bash",
                str(SNAP_SH),
                "guard-migration",
                "--old-dir",
                str(populated_old),
                "--raft-dir",
                str(raft_dir),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 1

    # Absent/empty old OR populated raft must exit 0.
    for old_dir, raft_dir in (
        (missing_old, missing_raft),
        (empty_old, empty_raft),
        (populated_old, populated_raft),
    ):
        subprocess.run(
            [
                "bash",
                str(SNAP_SH),
                "guard-migration",
                "--old-dir",
                str(old_dir),
                "--raft-dir",
                str(raft_dir),
            ],
            check=True,
            capture_output=True,
            text=True,
        )


def test_run_digest_skip_and_change_trigger_and_cleanup(tmp_path: Path) -> None:
    kv_state: dict[str, dict[str, object]] = {
        "infra3/production/app": {"current_version": 1, "updated_time": "2026-12-30T00:00:00Z"},
    }
    acl_state = {"default": 'path "auth/token/lookup-self" { capabilities = ["read"] }'}
    env, remote_dir, run_dir, state_dir, bao_log = _make_hermetic_env(
        tmp_path,
        kv_state=kv_state,
        acl_state=acl_state,
        snap_bytes=_build_snapshot_tar_bytes(raft_index=17),
    )

    first = subprocess.run(
        ["bash", str(SNAP_SH), "run"], env=env, capture_output=True, text=True, check=True
    )
    assert "SNAPSHOT_OK" in first.stdout
    status = json.loads((state_dir / "backup-status.json").read_text(encoding="utf-8"))
    assert status["archive"].startswith("openbao/openbao-")
    assert status["raft_index"] == 17
    uploaded = remote_dir / status["archive"]
    assert uploaded.is_file()
    assert uploaded.read_bytes().startswith(b"age-encryption.org/v1\n")
    assert list(run_dir.rglob("*.snap")) == []
    assert list(run_dir.rglob("*.snap.age")) == []
    assert "kv/data" not in bao_log.read_text(encoding="utf-8")

    # Verify rclone received both RCLONE_CONFIG_S3_* and RCLONE_S3_* provider/no_check_bucket flags.
    rclone_entries = [
        json.loads(line)
        for line in (tmp_path / "rclone.log").read_text(encoding="utf-8").splitlines()
    ]
    assert rclone_entries[0]["cfg_provider"] == "Cloudflare"
    assert rclone_entries[0]["s3_provider"] == "Cloudflare"
    assert rclone_entries[0]["cfg_ncb"] == "true"
    assert rclone_entries[0]["s3_ncb"] == "true"

    # Unchanged KV metadata + ACL policies within 22h -> SKIP_UNCHANGED.
    skip = subprocess.run(
        ["bash", str(SNAP_SH), "run"], env=env, capture_output=True, text=True, check=True
    )
    assert "SKIP_UNCHANGED" in skip.stdout

    # Old backup-status (> 22h) forces a snapshot even when digest matches.
    old_status = {**status, "last_success_unix": int(time.time()) - 80000}
    (state_dir / "backup-status.json").write_text(json.dumps(old_status), encoding="utf-8")
    stale_run = subprocess.run(
        ["bash", str(SNAP_SH), "run"], env=env, capture_output=True, text=True, check=True
    )
    assert "SNAPSHOT_OK" in stale_run.stdout

    # Changing KV metadata version triggers a new snapshot even within 22h.
    kv_state["infra3/production/app"]["current_version"] = 2
    (tmp_path / "kv.json").write_text(json.dumps(kv_state), encoding="utf-8")
    kv_changed = subprocess.run(
        ["bash", str(SNAP_SH), "run"], env=env, capture_output=True, text=True, check=True
    )
    assert "SNAPSHOT_OK" in kv_changed.stdout
    assert list(run_dir.rglob("*.snap")) == []
    assert list(run_dir.rglob("*.snap.age")) == []


@pytest.mark.parametrize(
    ("case", "snap_kwargs", "bad_size"),
    [
        ("tampered_sums", {"raft_index": 5, "tamper_sums": True}, False),
        ("zero_index", {"raft_index": 0}, False),
        ("oversized", {"raft_index": 5, "pad_bytes": 1100000}, False),
        ("remote_size_mismatch", {"raft_index": 5}, True),
    ],
)
def test_run_integrity_and_size_failures_clean_run_dir(
    tmp_path: Path, case: str, snap_kwargs: dict[str, object], bad_size: bool
) -> None:
    env, _remote_dir, run_dir, state_dir, _bao_log = _make_hermetic_env(
        tmp_path,
        kv_state={"a/b": {"current_version": 1, "updated_time": "2026-12-30T00:00:00Z"}},
        acl_state={"default": "path \"sys/health\" { capabilities = [\"read\"] }"},
        snap_bytes=_build_snapshot_tar_bytes(**snap_kwargs),  # type: ignore[arg-type]
        rclone_bad_size=bad_size,
    )
    res = subprocess.run(
        ["bash", str(SNAP_SH), "run"], env=env, capture_output=True, text=True, check=False
    )
    assert res.returncode != 0, case
    assert not (state_dir / "backup-status.json").exists()
    assert list(run_dir.rglob("*.snap")) == []
    assert list(run_dir.rglob("*.snap.age")) == []


@pytest.mark.parametrize(
    ("mode", "key", "val"),
    [
        ("env", "AGE_IDENTITY", "/tmp/key.txt"),
        ("env", "AGE_SECRET_KEY", "placeholder"),
        ("env", "CUSTOM_KEY", "AGE-SECRET-" + "KEY-SYNTHETIC"),
        ("env", "DRIVE_TOKEN", "placeholder"),
        ("env", "GDRIVE_REMOTE", "drive:"),
        ("file", "AGE_IDENTITY", "/tmp/key.txt"),
        ("file", "DRIVE_TOKEN", "placeholder"),
        ("file", "EXTRA", "AGE-SECRET-" + "KEY-SYNTHETIC"),
    ],
)
def test_run_refuses_private_age_key_and_drive_creds(
    tmp_path: Path, mode: str, key: str, val: str
) -> None:
    env, _remote_dir, _run_dir, _state_dir, _bao_log = _make_hermetic_env(
        tmp_path,
        kv_state={},
        acl_state={},
        snap_bytes=_build_snapshot_tar_bytes(raft_index=1),
    )
    if mode == "env":
        env[key] = val
    else:
        env_file = Path(env["SNAPSHOT_ENV_FILE"])
        env_file.write_text(
            env_file.read_text(encoding="utf-8") + f"{key}={val}\n", encoding="utf-8"
        )
    res = subprocess.run(
        ["bash", str(SNAP_SH), "run"], env=env, capture_output=True, text=True, check=False
    )
    assert res.returncode == 1
    assert "forbidden" in res.stderr


def test_snapshot_agent_has_no_kv_data_and_backup_env_agent_is_scoped() -> None:
    pb = PLAYBOOK.read_text(encoding="utf-8")
    snap_idx = pb.index("dest: /etc/openbao/snapshot-agent.hcl")
    env_idx = pb.index("dest: /etc/openbao/backup-env-agent.hcl")
    trig_idx = pb.index("dest: /etc/openbao/trigger-agent.hcl")
    snap_block = pb[snap_idx:env_idx]
    env_block = pb[env_idx:trig_idx]
    assert "kv/data/" not in snap_block
    assert 'source      = "/etc/openbao/backup-env.ctmpl"' in env_block
    assert 'secret "kv/data/backup/production/dokploy00"' in env_block
    assert "{{- end" not in env_block
    assert "<<-EOT" not in env_block
    assert "/var/lib/openbao/raft/vault.db" in pb
    assert "ExecStartPre=/usr/bin/bao agent -config=/etc/openbao/backup-env-agent.hcl" in pb
