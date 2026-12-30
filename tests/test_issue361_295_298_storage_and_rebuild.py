"""Hermetic tests for storage_backup.py (#361, #295) and rebuild_dokploy00.sh (#298)."""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
STORAGE_PY = REPO_ROOT / "scripts" / "storage_backup.py"
REBUILD_SH = REPO_ROOT / "scripts" / "rebuild_dokploy00.sh"
FAKE_AGE_PUB = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"


def _write_exec(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _make_fake_rclone(bin_dir: Path, store_root: Path) -> Path:
    """Create a local-directory-backed fake rclone supporting named remotes."""
    return _write_exec(
        bin_dir / "rclone",
        f"""#!/usr/bin/env python3
import json, os, shutil, sys
from pathlib import Path

STORE = Path({str(store_root)!r})
args = sys.argv[1:]
while args and args[0] == "--config":
    conf = Path(args[1])
    mode = conf.stat().st_mode & 0o777
    assert mode == 0o600, f"insecure rclone.conf mode: {{oct(mode)}}"
    text = conf.read_text("utf-8")
    assert "scope=drive.file" in text or "scope = drive.file" in text
    args = args[2:]

cmd = args[0]
rest = [a for a in args[1:] if not a.startswith("-")]
flags = [a for a in args[1:] if a.startswith("-")]

def map_remote(spec: str) -> Path:
    remote, rel = spec.split(":", 1)
    assert remote in ("OWNER", "LOCAL", "gdrive"), f"unexpected remote: {{remote}}"
    if remote in ("OWNER", "LOCAL"):
        assert os.environ.get(f"RCLONE_CONFIG_{{remote}}_TYPE") == "s3"
    return STORE / remote / rel.lstrip("/")

if cmd == "copyto":
    if ":" in rest[1]:
        assert "--immutable" in flags, "remote uploads must use --immutable"
        src, dst = Path(rest[0]), map_remote(rest[1])
        fail_match = os.environ.get("FAKE_RCLONE_FAIL_UPLOAD")
        if fail_match and fail_match in rest[1]:
            sys.exit(7)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    else:
        src, dst = map_remote(rest[0]), Path(rest[1])
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    sys.exit(0)
if cmd == "lsjson":
    target = map_remote(rest[0])
    if target.is_file():
        sz = target.stat().st_size
        if os.environ.get("FAKE_RCLONE_BAD_SIZE") and os.environ["FAKE_RCLONE_BAD_SIZE"] in rest[0]:
            sz += 1
        print(json.dumps([{{"Path": target.name, "Size": sz, "ModTime": "2026-12-30T10:00:00Z"}}]))
        sys.exit(0)
    if target.is_dir():
        rows = []
        for fp in sorted(target.rglob("*")):
            if fp.is_file():
                rel = fp.relative_to(target).as_posix()
                mt = "2026-12-28T00:00:00Z" if "old" in fp.name else "2026-12-30T10:00:00Z"
                rows.append({{"Path": rel, "Size": fp.stat().st_size, "ModTime": mt}})
        print(json.dumps(rows))
        sys.exit(0)
    print("[]")
    sys.exit(0)
sys.exit(9)
""",
    )


def _make_fake_age(bin_dir: Path) -> Path:
    """Create a deterministic fake age binary using a reversible header."""
    return _write_exec(
        bin_dir / "age",
        """#!/usr/bin/env python3
import sys
from pathlib import Path

HDR = b"FAKE-AGE-V1\\n"
args = sys.argv[1:]
decrypt = "-d" in args
out_path = None
pos = []
i = 0
while i < len(args):
    if args[i] in ("-r", "-i"):
        i += 2
    elif args[i] == "-o":
        out_path = Path(args[i + 1])
        i += 2
    elif args[i] == "-d":
        i += 1
    else:
        pos.append(args[i])
        i += 1

data = Path(pos[0]).read_bytes() if pos else sys.stdin.buffer.read()
if decrypt:
    assert data.startswith(HDR), "not fake age ciphertext"
    result = data[len(HDR):]
else:
    result = HDR + data
if out_path:
    out_path.write_bytes(result)
else:
    sys.stdout.buffer.write(result)
""",
    )


def _make_fake_ssh(bin_dir: Path, payload_map: dict[str, bytes]) -> Path:
    return _write_exec(
        bin_dir / "ssh",
        f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

PAYLOADS = {json.dumps({k: base64.b64encode(v).decode() for k, v in payload_map.items()})!r}
import base64
target = [a for a in sys.argv[1:] if "@" in a][0]
host = target.split("@", 1)[1]
if os.environ.get("FAKE_SSH_EMPTY_HOST") == host:
    sys.exit(0)
if os.environ.get("FAKE_SSH_OVERRIDE_FILE"):
    sys.stdout.buffer.write(Path(os.environ["FAKE_SSH_OVERRIDE_FILE"]).read_bytes())
    sys.exit(0)
raw = json.loads(PAYLOADS).get(host)
if raw is None:
    sys.exit(255)
sys.stdout.buffer.write(base64.b64decode(raw))
""",
    )


def _make_fake_op(bin_dir: Path, fixture: dict[str, list[dict]]) -> Path:
    return _write_exec(
        bin_dir / "op",
        f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

DATA = json.loads({json.dumps(fixture)!r})
log = os.environ.get("FAKE_OP_LOG")
if log:
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(" ".join(sys.argv[1:]) + "\\n")
args = sys.argv[1:]
if args[:2] == ["item", "list"]:
    vid = args[args.index("--vault") + 1]
    print(json.dumps([{{"id": it["id"]}} for it in DATA.get(vid, [])]))
    sys.exit(0)
if args[:2] == ["item", "get"]:
    iid = args[2]
    vid = args[args.index("--vault") + 1]
    for it in DATA.get(vid, []):
        if it["id"] == iid:
            clean = {{k: v for k, v in it.items() if k not in ("_doc_bytes", "_att_bytes")}}
            print(json.dumps(clean))
            sys.exit(0)
    sys.exit(1)
if args[:2] == ["document", "get"]:
    iid = args[2]
    vid = args[args.index("--vault") + 1]
    for it in DATA.get(vid, []):
        if it["id"] == iid:
            if os.environ.get("FAKE_OP_EMPTY_DOC") == "1":
                sys.exit(0)
            sys.stdout.buffer.write(it.get("_doc_bytes", "").encode())
            sys.exit(0)
    sys.exit(1)
if args[0] == "read":
    if os.environ.get("FAKE_OP_EMPTY_ATT") == "1":
        sys.exit(0)
    ref = args[1]
    for vid, items in DATA.items():
        for it in items:
            if ref in it.get("_att_bytes", {{}}):
                sys.stdout.buffer.write(it["_att_bytes"][ref].encode())
                sys.exit(0)
    sys.exit(1)
sys.exit(2)
""",
    )


def _start_heartbeat_server() -> tuple[http.server.HTTPServer, list[dict]]:
    received: list[dict] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args: object) -> None:
            pass

        def do_POST(self) -> None:
            if self.path != "/heartbeat":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            received.append(
                {
                    "auth": self.headers.get("Authorization", ""),
                    "body": json.loads(raw.decode("utf-8")),
                }
            )
            self.send_response(200)
            self.end_headers()

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, received


def _run_py(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(STORAGE_PY), *args],
        env=env,
        capture_output=True,
        text=True,
    )


def test_line_budgets_and_immutable_rclone_hygiene() -> None:
    py_text = STORAGE_PY.read_text("utf-8")
    sh_text = REBUILD_SH.read_text("utf-8")
    assert len(py_text.splitlines()) <= 220
    assert len(sh_text.splitlines()) <= 95
    assert not re.search(r"(?<!aws):s3:", py_text)
    assert not re.search(r"(?<!aws):s3:", sh_text)
    assert not re.search(r'["\'](?:delete|deletefile|sync|purge)["\']', py_text)


def test_setup_dry_run_idempotency_and_lock_days_refusal(tmp_path: Path) -> None:
    fake_bin = tmp_path / "fake-rustfs"
    fake_bin.write_bytes(b"rustfs-1.1.0-binary")
    sha = hashlib.sha256(fake_bin.read_bytes()).hexdigest()
    cfg = {
        "rustfs_version": "1.1.0",
        "rustfs_sha256": sha,
        "lock_days": 3,
        "rustfs_port": 9100,
        "bind_host": "127.0.0.1",
        "data_dir": str(tmp_path / "rustfs-data"),
        "local_bucket": "storage-immutable",
        "rustfs_binary_src": str(fake_bin),
        "install_path": str(tmp_path / "bin" / "rustfs"),
        "unit_dir": str(tmp_path / "systemd"),
        "policy_dir": str(tmp_path / "policies"),
    }
    cfg_p = tmp_path / "cfg.json"
    cfg_p.write_text(json.dumps(cfg), "utf-8")
    env = dict(os.environ)

    r1 = _run_py(["setup", "--config", str(cfg_p), "--dry-run"], env)
    r2 = _run_py(["setup", "--config", str(cfg_p), "--dry-run"], env)
    assert r1.returncode == 0 and r2.returncode == 0
    assert r1.stdout == r2.stdout
    assert not (tmp_path / "systemd").exists()
    plan = json.loads(r1.stdout)
    assert plan["object_lock"]["mode"] == "COMPLIANCE"
    assert plan["object_lock"]["days"] == 3
    assert "s3:DeleteBucket" in plan["policies"]["bucket"]["Statement"][0]["Action"]
    assert "s3:ForceDeleteBucket" in plan["policies"]["operator"]["Statement"][0]["Action"]

    cfg_bad = dict(cfg, lock_days=2)
    cfg_bad_p = tmp_path / "cfg-bad.json"
    cfg_bad_p.write_text(json.dumps(cfg_bad), "utf-8")
    r_bad = _run_py(["setup", "--config", str(cfg_bad_p), "--dry-run"], env)
    assert r_bad.returncode == 2
    assert "lock_days" in r_bad.stderr

    r_apply = _run_py(["setup", "--config", str(cfg_p)], env)
    assert r_apply.returncode == 0
    assert (tmp_path / "bin" / "rustfs").read_bytes() == b"rustfs-1.1.0-binary"
    assert (tmp_path / "systemd" / "infra3-storage-backup.timer").is_file()


def test_daily_run_stale_clock_non_nesting_disk_alert_and_restore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir, store = tmp_path / "bin", tmp_path / "store"
    bin_dir.mkdir()
    _make_fake_rclone(bin_dir, store)
    _make_fake_age(bin_dir)
    _make_fake_ssh(bin_dir, {"prod00": b"prod-cipher-payload-v1"})

    # Seed OWNER: with old + new objects and a keep/ package that must never nest.
    owner_root = store / "OWNER" / "owner-bkt"
    for rel, body in (
        ("tfstate/stacks/10-base/20261228T000000Z-old.tfstate", b"old-tfstate"),
        ("tfstate/stacks/10-base/20261230T100000Z-new.tfstate", b"new-tfstate"),
        ("tfstate/stacks/20-platform/20261230T100000Z-new.tfstate", b"plat-tfstate"),
        ("d1-ledger/20261230T100000Z-sla.sql.gz", b"d1-bytes"),
        ("openbao/20261230T100000Z-raft.age", b"bao-bytes"),
        ("1password/vaults-20261230T100000Z.json.zst.age", b"op-bytes"),
        ("keep/package-20261229T000000Z.tar.age", b"must-never-nest"),
    ):
        fp = owner_root / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_bytes(body)

    # Create a real tiny git repo for git bundle.
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    subprocess.run(["git", "-C", str(repo_dir), "init", "-b", "main"], check=True)
    (repo_dir / "README.md").write_text("hello\n", "utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "README.md"], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(repo_dir),
            "-c",
            "user.name=test",
            "-c",
            "user.email=local-test",
            "commit",
            "-m",
            "init",
        ],
        check=True,
        capture_output=True,
    )

    srv, heartbeats = _start_heartbeat_server()
    port = srv.server_address[1]
    state_file = tmp_path / "state.json"
    keyfile = tmp_path / "identity.txt"
    keyfile.write_text("dummy-offline-identity\n", "utf-8")

    cfg = {
        "age_pubkey": FAKE_AGE_PUB,
        "local_endpoint": "http://127.0.0.1:9000",
        "local_access_key": "local-ak",
        "local_secret_key": "local-sk",
        "local_bucket": "local-bkt",
        "owner_r2_endpoint": "https://owner.example.invalid",
        "owner_r2_access_key": "owner-ak",
        "owner_r2_secret_key": "owner-sk",
        "owner_r2_bucket": "owner-bkt",
        "drive_root_folder_id": "folder123",
        "drive_token_json": {"access_token": "tok-test"},
        "sources": [{"name": "prod00", "host": "prod00", "user": "infra3-export", "ssh_key": "/k"}],
        "repo_path": str(repo_dir),
        "state_file": str(state_file),
        "data_dir": str(tmp_path),
        "watchdog_url": f"http://127.0.0.1:{port}",
        "heartbeat_token": "hb-secret-tok",
        "heartbeat_name": "storage-backup",
        "now_utc": "2026-12-30T10:00:00Z",
    }
    cfg_p = tmp_path / "daily.json"
    cfg_p.write_text(json.dumps(cfg), "utf-8")
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}

    # AGE-SECRET-KEY- in env must be refused.
    r_sec = _run_py(["daily-run", "--config", str(cfg_p)], {**env, "LEAK": "AGE-SECRET-KEY-1ABC"})
    assert r_sec.returncode == 2

    # First daily run succeeds.
    r1 = _run_py(["daily-run", "--config", str(cfg_p)], env)
    assert r1.returncode == 0, r1.stderr + r1.stdout
    out1 = json.loads(r1.stdout)
    assert out1["ok"] is True
    assert out1["alerts"] == []
    assert (store / "gdrive" / "keep" / "package-20261230T100000Z.tar.age").is_file()
    assert (store / "OWNER" / "owner-bkt" / "keep" / "package-20261230T100000Z.tar.age").is_file()
    assert heartbeats[-1]["auth"] == "Bearer hb-secret-tok"
    assert heartbeats[-1]["body"]["ok"] is True

    # Restore package into a new empty directory and verify data-free report + non-nesting.
    pkg_path = store / "OWNER" / "owner-bkt" / "keep" / "package-20261230T100000Z.tar.age"
    restore_dir = tmp_path / "restored"
    report_path = tmp_path / "restore-report.json"
    rr = _run_py(
        [
            "restore",
            "--package",
            str(pkg_path),
            "--identity",
            str(keyfile),
            "--target-dir",
            str(restore_dir),
            "--report",
            str(report_path),
        ],
        env,
    )
    assert rr.returncode == 0, rr.stderr
    rep_text = report_path.read_text("utf-8")
    assert "prod-cipher-payload-v1" not in rep_text
    assert "must-never-nest" not in rep_text
    man = json.loads((restore_dir / "package-manifest.json").read_text("utf-8"))
    paths = [s["path"] for s in man["sources"]]
    assert not any("keep" in p for p in paths)
    assert any(p.endswith("10-base/20261230T100000Z-new.tfstate") for p in paths)
    assert any(p.endswith("20-platform/20261230T100000Z-new.tfstate") for p in paths)
    assert not any("old.tfstate" in p for p in paths)

    # Restore refuses non-empty target directory.
    rr_bad = _run_py(
        [
            "restore",
            "--package",
            str(pkg_path),
            "--identity",
            str(keyfile),
            "--target-dir",
            str(restore_dir),
            "--report",
            str(tmp_path / "rep2.json"),
        ],
        env,
    )
    assert rr_bad.returncode == 2

    # Second daily run 28h later with unchanged stale sources must preserve first_packaged_utc.
    cfg["now_utc"] = "2026-12-31T14:00:00Z"
    cfg_p.write_text(json.dumps(cfg), "utf-8")
    r2 = _run_py(["daily-run", "--config", str(cfg_p)], env)
    assert r2.returncode == 0
    out2 = json.loads(r2.stdout)
    assert out2["ages"]["prod00"] == 28.0
    assert any(a.startswith("stale_source:prod00:") for a in out2["alerts"])
    assert heartbeats[-1]["body"]["ok"] is False

    # Empty drop from prior non-zero source fails closed.
    r_drop = _run_py(
        ["daily-run", "--config", str(cfg_p)], {**env, "FAKE_SSH_EMPTY_HOST": "prod00"}
    )
    assert r_drop.returncode == 1
    assert any("source_dropped_to_zero:prod00" in e for e in json.loads(r_drop.stdout)["errors"])

    # Disk projection alert (> 70% free space for 3 days).
    sys.path.insert(0, str(REPO_ROOT))
    from scripts import storage_backup

    monkeypatch.setattr(
        shutil, "disk_usage", lambda _p: SimpleNamespace(total=100, used=90, free=10)
    )
    monkeypatch.setattr(sys, "argv", ["storage_backup.py", "daily-run", "--config", str(cfg_p)])
    monkeypatch.setenv("PATH", env["PATH"])
    assert storage_backup.main(["daily-run", "--config", str(cfg_p)]) == 0
    assert heartbeats[-1]["body"]["summary"]["disk_alert"] is True


def test_export_1password_in_memory_roundtrip_and_fail_closed(tmp_path: Path) -> None:
    bin_dir, store = tmp_path / "bin", tmp_path / "store"
    bin_dir.mkdir()
    _make_fake_rclone(bin_dir, store)
    _make_fake_age(bin_dir)

    fixture = {
        "vault-1": [
            {
                "id": "item-pw",
                "category": "LOGIN",
                "fields": [{"type": "CONCEALED", "value": "top-secret-pw"}],
            }
        ],
        "vault-2": [
            {
                "id": "item-doc",
                "category": "DOCUMENT",
                "fields": [],
                "_doc_bytes": "document-binary-content",
            }
        ],
        "vault-3": [
            {
                "id": "item-att",
                "category": "SECURE_NOTE",
                "fields": [],
                "files": [{"id": "f1", "reference": "op://vault-3/item-att/f1"}],
                "_att_bytes": {"op://vault-3/item-att/f1": "attachment-secret-bytes"},
            }
        ],
        "vault-4": [],
    }
    _make_fake_op(bin_dir, fixture)
    op_log = tmp_path / "op.log"
    cfg_p = tmp_path / "op.json"
    cfg_p.write_text(
        json.dumps(
            {
                "age_pubkey": FAKE_AGE_PUB,
                "vaults": ["vault-1", "vault-2", "vault-3", "vault-4"],
                "owner_r2_endpoint": "https://owner.example.invalid",
                "owner_r2_access_key": "ak",
                "owner_r2_secret_key": "sk",
                "owner_r2_bucket": "owner-bkt",
            }
        ),
        "utf-8",
    )
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "FAKE_OP_LOG": str(op_log)}
    res = _run_py(["export-1password", "--config", str(cfg_p)], env)
    assert res.returncode == 0, res.stderr
    assert "top-secret-pw" not in res.stdout
    info = json.loads(res.stdout)
    assert info["vaults"] == 4 and info["items"] == 3 and info["op_calls"] < 150

    uploaded = store / "OWNER" / "owner-bkt" / info["key"]
    assert uploaded.is_file()
    raw_enc = uploaded.read_bytes()
    assert b"top-secret-pw" not in raw_enc
    # Round-trip decrypt with fake age + real zstd.
    dec = subprocess.run(
        [str(bin_dir / "age"), "-d", "-i", "dummy", str(uploaded)],
        check=True,
        capture_output=True,
    )
    unz = subprocess.run(
        ["zstd", "-d", "-q", "-c"], input=dec.stdout, check=True, capture_output=True
    )
    doc = json.loads(unz.stdout.decode("utf-8"))
    v2_item = doc["vaults"][1]["items"][0]
    assert base64.b64decode(v2_item["document_b64"]) == b"document-binary-content"
    v3_item = doc["vaults"][2]["items"][0]
    assert base64.b64decode(v3_item["attachments_b64"]["f1"]) == b"attachment-secret-bytes"

    # Empty attachment fails closed.
    r_att = _run_py(["export-1password", "--config", str(cfg_p)], {**env, "FAKE_OP_EMPTY_ATT": "1"})
    assert r_att.returncode == 1

    # Empty CONCEALED/PASSWORD field fails closed.
    bad_dir = tmp_path / "bad_bin"
    bad_dir.mkdir()
    _make_fake_rclone(bad_dir, store)
    _make_fake_age(bad_dir)
    _make_fake_op(
        bad_dir,
        {
            "vault-1": [
                {
                    "id": "item-empty",
                    "category": "LOGIN",
                    "fields": [{"type": "PASSWORD", "value": ""}],
                }
            ]
        },
    )
    r_pw = _run_py(
        ["export-1password", "--config", str(cfg_p)],
        {**os.environ, "PATH": f"{bad_dir}:{os.environ['PATH']}"},
    )
    assert r_pw.returncode == 1
    assert "empty secret" in r_pw.stderr


def test_rebuild_dokploy00_dry_run_modes_and_shellcheck() -> None:
    assert subprocess.run(["bash", "-n", str(REBUILD_SH)]).returncode == 0
    if shutil.which("shellcheck"):
        assert subprocess.run(["shellcheck", str(REBUILD_SH)]).returncode == 0

    for extra in (
        [],
        ["--snapshot-id", "snap-20261230"],
        ["--compromised-ai"],
        ["--recreate-vm", "201", "--snapshot-id", "snap-20261230", "--compromised-ai"],
    ):
        r = subprocess.run(
            ["bash", str(REBUILD_SH), "--dry-run", *extra],
            capture_output=True,
            text=True,
        )
        assert r.returncode == 0, r.stderr
        assert "Phase 1:" in r.stdout
        assert "Phase 2:" in r.stdout
        assert "Phase 3:" in r.stdout
        assert "confirm_destroy_targets=false" in r.stdout
        assert "confirm_destroy_targets=true" in r.stdout
        assert "infra3-openbao-unseal.service" in r.stdout
        assert "OWNER:" in r.stdout
        if "--compromised-ai" in extra:
            assert "generate-root" in r.stdout and "rekey" in r.stdout
        if "--recreate-vm" in extra:
            assert "qm set 201 --protection 0" in r.stdout
            assert "qm destroy 201" in r.stdout
            assert "qm set 201 --startup order=2,up=30" in r.stdout
        if "--snapshot-id" in extra:
            assert "snap-20261230" in r.stdout


def test_restore_detects_checksum_mismatch(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _make_fake_age(bin_dir)
    tar_p = tmp_path / "bad.tar"
    with tarfile.open(tar_p, "w") as tf:
        data = b"tampered-bytes"
        (tmp_path / "a.bin").write_bytes(data)
        man = json.dumps(
            {
                "created_utc": "2026-12-30T10:00:00Z",
                "sources": [
                    {
                        "source": "prod00",
                        "path": "a.bin",
                        "size": len(data),
                        "sha256": "0" * 64,
                    }
                ],
            }
        ).encode("utf-8")
        (tmp_path / "package-manifest.json").write_bytes(man)
        tf.add(tmp_path / "a.bin", arcname="a.bin")
        tf.add(tmp_path / "package-manifest.json", arcname="package-manifest.json")
    pkg = tmp_path / "bad.tar.age"
    pkg.write_bytes(b"FAKE-AGE-V1\n" + tar_p.read_bytes())
    kf = tmp_path / "id.key"
    kf.write_text("dummy", "utf-8")
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
    r = _run_py(
        [
            "restore",
            "--package",
            str(pkg),
            "--identity",
            str(kf),
            "--target-dir",
            str(tmp_path / "out"),
            "--report",
            str(tmp_path / "rep.json"),
        ],
        env,
    )
    assert r.returncode == 1
    assert "checksum mismatch" in r.stderr


def test_security_guards_date_traversal_and_recreate_vm(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _make_fake_age(bin_dir)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}

    # 1. --date injection and leading-dash --ssh-src rejected.
    r_date = _run_py(
        [
            "restore",
            "--ssh-src",
            "backup@host",
            "--date",
            "latest;id",
            "--identity",
            str(tmp_path / "id.key"),
            "--target-dir",
            str(tmp_path / "d1"),
            "--report",
            str(tmp_path / "r1.json"),
        ],
        env,
    )
    assert r_date.returncode == 2
    assert "invalid --date" in r_date.stderr

    r_ssh = _run_py(
        [
            "restore",
            "--ssh-src=-oProxyCommand=id",
            "--identity",
            str(tmp_path / "id.key"),
            "--target-dir",
            str(tmp_path / "d2"),
            "--report",
            str(tmp_path / "r2.json"),
        ],
        env,
    )
    assert r_ssh.returncode == 2
    assert "invalid --ssh-src" in r_ssh.stderr

    # 2. Manifest path traversal rejected.
    outside = tmp_path / "outside.secret"
    outside.write_bytes(b"outside")
    tar_p = tmp_path / "trav.tar"
    with tarfile.open(tar_p, "w") as tf:
        man = json.dumps(
            {
                "created_utc": "2026-12-30T10:00:00Z",
                "sources": [
                    {
                        "source": "prod00",
                        "path": "../outside.secret",
                        "size": 7,
                        "sha256": hashlib.sha256(b"outside").hexdigest(),
                    }
                ],
            }
        ).encode("utf-8")
        (tmp_path / "package-manifest.json").write_bytes(man)
        tf.add(tmp_path / "package-manifest.json", arcname="package-manifest.json")
    pkg = tmp_path / "trav.tar.age"
    pkg.write_bytes(b"FAKE-AGE-V1\n" + tar_p.read_bytes())
    kf = tmp_path / "id.key"
    kf.write_text("dummy", "utf-8")
    r_trav = _run_py(
        [
            "restore",
            "--package",
            str(pkg),
            "--identity",
            str(kf),
            "--target-dir",
            str(tmp_path / "out_trav"),
            "--report",
            str(tmp_path / "rep_trav.json"),
        ],
        env,
    )
    assert r_trav.returncode == 1
    assert "checksum mismatch" in r_trav.stderr

    # 3. rebuild_dokploy00.sh --recreate-vm validation and CONFIRM_DESTROY=1 guard.
    r_bad_vm = subprocess.run(
        ["bash", str(REBUILD_SH), "--dry-run", "--recreate-vm", "201;id"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_bad_vm.returncode == 2
    assert "numeric VMID" in r_bad_vm.stderr

    r_no_confirm = subprocess.run(
        ["bash", str(REBUILD_SH), "--recreate-vm", "201"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_no_confirm.returncode == 2
    assert "CONFIRM_DESTROY=1" in r_no_confirm.stderr
