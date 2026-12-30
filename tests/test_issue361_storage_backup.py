"""Behavioral and live container tests for scripts/storage_backup.py (#361 Slice 1)."""

from __future__ import annotations

import gzip
import hashlib
import hmac
import http.server
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "storage_backup.py"
RUSTFS_IMAGE = (
    "rustfs/rustfs:1.1.0@sha256:2b7ab5b97481d4670de29826b09999ec809ad94e1825cec39642023477742620"
)
PG_IMAGE = "postgres:16-alpine"


def _write_exec(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _free_port_from_docker(cid: str, internal_port: int) -> int:
    raw = subprocess.check_output(["docker", "port", cid, f"{internal_port}/tcp"], text=True)
    return int(raw.strip().splitlines()[0].rsplit(":", 1)[1])


def _wait_http_ok(url: str, timeout_s: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if 200 <= resp.status < 300:
                    return
        except (OSError, urllib.error.URLError):
            time.sleep(0.25)
    raise AssertionError(f"service did not become ready: {url}")


def _sigv4_delete_bucket(
    host: str,
    port: int,
    bucket: str,
    ak: str,
    sk: str,
    *,
    force_delete: bool = True,
) -> tuple[int, str]:
    """Send a raw SigV4-signed DELETE /<bucket> HTTP request (optionally x-minio-force-delete)."""
    now = datetime.now(UTC)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    region, service = "us-east-1", "s3"
    empty_hash = hashlib.sha256(b"").hexdigest()
    hdrs = {
        "host": f"{host}:{port}",
        "x-amz-content-sha256": empty_hash,
        "x-amz-date": amz_date,
    }
    if force_delete:
        hdrs["x-minio-force-delete"] = "true"
    canon_hdrs = "".join(f"{k}:{hdrs[k]}\n" for k in sorted(hdrs))
    signed_hdrs = ";".join(sorted(hdrs))
    canon_req = "\n".join(["DELETE", f"/{bucket}", "", canon_hdrs, signed_hdrs, empty_hash])
    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    sts = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canon_req.encode("utf-8")).hexdigest(),
        ]
    )

    def _hmac(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hmac(f"AWS4{sk}".encode("utf-8"), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, service)
    k_signing = _hmac(k_service, "aws4_request")
    sig = hmac.new(k_signing, sts.encode("utf-8"), hashlib.sha256).hexdigest()
    auth = f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed_hdrs}, Signature={sig}"
    req = urllib.request.Request(f"http://{host}:{port}/{bucket}", method="DELETE")
    for k, v in hdrs.items():
        if k != "host":
            req.add_header(k, v)
    req.add_header("Authorization", auth)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def _rc_env(cfg_dir: Path, alias: str, ak: str, sk: str, port: int) -> dict[str, str]:
    uak, usk = quote(ak, ""), quote(sk, "")
    return {
        **os.environ,
        "RC_CONFIG_DIR": str(cfg_dir),
        f"RC_HOST_{alias}": f"http://{uak}:{usk}@127.0.0.1:{port}",
    }


def _make_age_shims(bin_dir: Path) -> None:
    """Install authenticated-ciphertext age/age-keygen shims when real age is absent."""
    if shutil.which("age") and shutil.which("age-keygen"):
        return
    _write_exec(
        bin_dir / "age-keygen",
        f"""#!{sys.executable}
import hashlib, secrets, sys
from pathlib import Path

args = sys.argv[1:]
out = None
if "-o" in args:
    i = args.index("-o")
    out = Path(args[i + 1])
priv = secrets.token_hex(16)
pub = "age1test" + hashlib.sha256(priv.encode()).hexdigest()[:32]
txt = f"# public key: {{pub}}\\nAGE-SECRET-KEY-TEST-{{priv}}\\n"
if out is not None:
    out.write_text(txt, encoding="utf-8")
    out.chmod(0o600)
else:
    sys.stdout.write(txt)
print(f"Public key: {{pub}}", file=sys.stderr)
""",
    )
    _write_exec(
        bin_dir / "age",
        f"""#!{sys.executable}
import hashlib, hmac, sys
from pathlib import Path

def keystream(key: bytes, n: int) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < n:
        out.extend(hashlib.sha256(key + ctr.to_bytes(8, "big")).digest())
        ctr += 1
    return bytes(out[:n])

def xor_bytes(data: bytes, key: bytes) -> bytes:
    ks = keystream(key, len(data))
    return bytes(a ^ b for a, b in zip(data, ks))

args = sys.argv[1:]
decrypt = "-d" in args
rcpt = None
ident = None
out_path = None
pos = []
i = 0
while i < len(args):
    a = args[i]
    if a == "-d":
        i += 1
    elif a == "-r":
        rcpt = args[i + 1]
        i += 2
    elif a == "-i":
        ident = Path(args[i + 1])
        i += 2
    elif a == "-o":
        out_path = Path(args[i + 1])
        i += 2
    else:
        pos.append(a)
        i += 1

data = Path(pos[0]).read_bytes() if pos else sys.stdin.buffer.read()
if not decrypt:
    if not rcpt or not rcpt.startswith("age1"):
        sys.exit("invalid recipient")
    ekey = hashlib.sha256(rcpt.encode("utf-8")).digest()
    ct = xor_bytes(data, ekey)
    tag = hmac.new(ekey, ct, hashlib.sha256).hexdigest()
    blob = f"AGE-SHIM-V1 {{rcpt}} {{tag}}\\n".encode("utf-8") + ct
else:
    if ident is None or not ident.is_file():
        sys.exit("missing identity")
    priv = ""
    for line in ident.read_text(encoding="utf-8").splitlines():
        if line.startswith("AGE-SECRET-KEY-TEST-"):
            priv = line.split("AGE-SECRET-KEY-TEST-", 1)[1].strip()
    if not priv:
        sys.exit("invalid identity")
    pub = "age1test" + hashlib.sha256(priv.encode()).hexdigest()[:32]
    head, sep, ct = data.partition(b"\\n")
    parts = head.decode("utf-8", errors="replace").split()
    if not sep or len(parts) != 3 or parts[0] != "AGE-SHIM-V1" or parts[1] != pub:
        sys.exit("wrong identity or corrupt ciphertext")
    ekey = hashlib.sha256(pub.encode("utf-8")).digest()
    if not hmac.compare_digest(parts[2], hmac.new(ekey, ct, hashlib.sha256).hexdigest()):
        sys.exit("mac mismatch")
    blob = xor_bytes(ct, ekey)

if out_path is not None:
    out_path.write_bytes(blob)
else:
    sys.stdout.buffer.write(blob)
""",
    )


def _make_rclone_shim(bin_dir: Path, rc_bin: Path, drive_root: Path) -> None:
    """Redirect gdrive: to drive_root; use real rclone for S3 if present, else /usr/bin/rc."""
    real_rclone = shutil.which("rclone") or ""
    _write_exec(
        bin_dir / "rclone",
        f"""#!{sys.executable}
import configparser, json, os, shutil, subprocess, sys, tempfile
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote, urlparse

REAL_RCLONE = {real_rclone!r}
RC_BIN = {str(rc_bin)!r}
DRIVE_ROOT = Path({str(drive_root)!r})

args = sys.argv[1:]
if REAL_RCLONE and not any(a.startswith("gdrive:") for a in args):
    os.execv(REAL_RCLONE, [REAL_RCLONE, *args])

cfg = configparser.ConfigParser()
cfg_file = os.environ.get("RCLONE_CONFIG", "")
if cfg_file and Path(cfg_file).is_file():
    cfg.read(cfg_file)

def split_remote(spec: str) -> tuple[str, str]:
    name, path = spec.split(":", 1)
    return name, path.lstrip("/")

def s3_env(td: str, name: str) -> tuple[dict[str, str], str]:
    sec = cfg[name]
    u = urlparse(sec["endpoint"])
    ak, sk = quote(sec["access_key_id"], ""), quote(sec["secret_access_key"], "")
    host_url = f"{{u.scheme}}://{{ak}}:{{sk}}@{{u.netloc}}"
    return {{**os.environ, "RC_CONFIG_DIR": td, f"RC_HOST_{{name}}": host_url}}, name

def rc_list(name: str, path: str, recursive: bool) -> tuple[int, list[dict]]:
    bkt, _, key = path.partition("/")
    key_clean = key.strip("/")
    with tempfile.TemporaryDirectory() as td:
        env, _ = s3_env(td, name)
        cmd = [RC_BIN, "ls", "--recursive", "--json", f"{{name}}/{{bkt}}"]
        p = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if p.returncode != 0:
            return p.returncode, []
        body = json.loads(p.stdout) if p.stdout.strip().startswith("{{") else {{}}
        items = body.get("items") or []
        out = []
        pfx = f"{{key_clean}}/" if key_clean else ""
        for it in items:
            if it.get("is_dir"):
                continue
            rk = str(it.get("key", ""))
            if not key_clean:
                if not recursive and "/" in rk:
                    continue
                rel = rk
            elif rk == key_clean:
                rel = Path(rk).name
            elif rk.startswith(pfx):
                rel = rk[len(pfx):]
                if not recursive and "/" in rel:
                    continue
            else:
                continue
            out.append({{
                "Path": rel,
                "Size": int(it.get("size_bytes", 0)),
                "ModTime": str(it.get("last_modified", "")),
            }})
        return 0, out

def fmt_mtime(st) -> str:
    return datetime.fromtimestamp(st.st_mtime, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

cmd, rest = args[0], args[1:]
if cmd == "mkdir":
    name, path = split_remote(rest[0])
    if cfg[name]["type"] == "s3":
        with tempfile.TemporaryDirectory() as td:
            env, _ = s3_env(td, name)
            target = f"{{name}}/{{path.strip('/')}}"
            r = subprocess.run(
                [RC_BIN, "bucket", "create", "--ignore-existing", target],
                env=env,
                capture_output=True,
            )
            sys.exit(r.returncode)
    (DRIVE_ROOT / path).mkdir(parents=True, exist_ok=True)
    sys.exit(0)
if cmd == "size":
    name, path = split_remote(rest[-1])
    rc, rows = rc_list(name, path, True)
    if rc != 0:
        sys.exit(rc)
    print(json.dumps({{"count": len(rows), "bytes": sum(r["Size"] for r in rows)}}))
    sys.exit(0)
if cmd == "lsjson":
    recursive = "-R" in rest
    name, path = split_remote(rest[-1])
    if cfg[name]["type"] == "s3":
        rc, rows = rc_list(name, path, recursive)
        if rc != 0:
            sys.exit(rc)
        print(json.dumps(rows))
        sys.exit(0)
    base = DRIVE_ROOT / cfg[name].get("root_folder_id", "") / path
    rows = []
    if base.is_file():
        st = base.stat()
        rows.append({{"Path": base.name, "Size": st.st_size, "ModTime": fmt_mtime(st)}})
    elif base.is_dir():
        for p in sorted(base.rglob("*") if recursive else base.iterdir()):
            if p.is_file():
                st = p.stat()
                rel = p.relative_to(base).as_posix()
                rows.append({{"Path": rel, "Size": st.st_size, "ModTime": fmt_mtime(st)}})
    print(json.dumps(rows))
    sys.exit(0)
if cmd == "copyto":
    imm = "--immutable" in rest
    pos = [a for a in rest if a != "--immutable"]
    src, dst = pos[0], pos[1]
    if ":" in dst:
        name, path = split_remote(dst)
        if cfg[name]["type"] == "s3":
            if imm:
                rc, rows = rc_list(name, path, False)
                leaf = Path(path).name
                _, _, subkey = path.partition("/")
                if rc == 0 and any(r["Path"] in (leaf, subkey) for r in rows):
                    sys.exit(0)
            with tempfile.TemporaryDirectory() as td:
                env, _ = s3_env(td, name)
                cmd_cp = [RC_BIN, "cp", src, f"{{name}}/{{path}}"]
                sys.exit(subprocess.run(cmd_cp, env=env, capture_output=True).returncode)
        target = DRIVE_ROOT / cfg[name].get("root_folder_id", "") / path
        target.parent.mkdir(parents=True, exist_ok=True)
        if imm and target.exists():
            if target.stat().st_size != Path(src).stat().st_size:
                sys.exit(1)
            sys.exit(0)
        shutil.copy2(src, target)
        sys.exit(0)
    name, path = split_remote(src)
    if cfg[name]["type"] == "s3":
        with tempfile.TemporaryDirectory() as td:
            env, _ = s3_env(td, name)
            cmd_cp = [RC_BIN, "cp", f"{{name}}/{{path}}", dst]
            sys.exit(subprocess.run(cmd_cp, env=env, capture_output=True).returncode)
    shutil.copy2(DRIVE_ROOT / cfg[name].get("root_folder_id", "") / path, dst)
    sys.exit(0)
sys.exit(f"unsupported rclone shim cmd: {{cmd}}")
""",
    )


def _tar_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@pytest.fixture(scope="module")
def rustfs_env(tmp_path_factory: pytest.TempPathFactory) -> Any:
    """Start a throwaway pinned RustFS 1.1.0 container bound strictly to 127.0.0.1."""
    if not shutil.which("docker"):
        pytest.fail("docker is required for live RustFS 1.1.0 tests")
    root_ak, root_sk = "rootadmin", "rootsecret12345"
    cid = subprocess.check_output(
        [
            "docker",
            "run",
            "-d",
            "--rm",
            "-p",
            "127.0.0.1::9000",
            "-e",
            f"RUSTFS_ACCESS_KEY={root_ak}",
            "-e",
            f"RUSTFS_SECRET_KEY={root_sk}",
            RUSTFS_IMAGE,
            "/data",
        ],
        text=True,
    ).strip()
    work = tmp_path_factory.mktemp("rustfs_bins")
    try:
        port = _free_port_from_docker(cid, 9000)
        _wait_http_ok(f"http://127.0.0.1:{port}/health/ready")
        rc_bin = work / "rc"
        rustfs_bin = work / "rustfs"
        subprocess.run(["docker", "cp", f"{cid}:/usr/bin/rc", str(rc_bin)], check=True)
        subprocess.run(["docker", "cp", f"{cid}:/usr/bin/rustfs", str(rustfs_bin)], check=True)
        yield {
            "cid": cid,
            "port": port,
            "endpoint": f"http://127.0.0.1:{port}",
            "root_ak": root_ak,
            "root_sk": root_sk,
            "rc_bin": rc_bin,
            "rustfs_bin": rustfs_bin,
        }
    finally:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True)


def test_static_honesty_design_value_and_dry_run_units(tmp_path: Path) -> None:
    src = SCRIPT.read_text(encoding="utf-8")
    assert "noqa" not in src.lower()
    assert '":s3:' not in src
    assert "':s3:" not in src
    assert 'f":s3:' not in src
    for bad in ('"delete"', '"sync"', '"purge"'):
        assert bad not in src

    ruff_bin = str(ROOT / ".venv" / "bin" / "ruff")
    if not Path(ruff_bin).is_file():
        ruff_bin = shutil.which("ruff") or ""
    if ruff_bin:
        chk = subprocess.run(
            [ruff_bin, "check", "--select", "E701,E702,E501", str(SCRIPT)],
            capture_output=True,
            text=True,
        )
        assert chk.returncode == 0, chk.stdout + chk.stderr
        fmt = subprocess.run(
            [ruff_bin, "format", "--check", str(SCRIPT)],
            capture_output=True,
            text=True,
        )
        assert fmt.returncode == 0, fmt.stdout + fmt.stderr

    from scripts import storage_backup as sb
    from tests.test_design_values import design_value

    assert sb.STALE_HOURS == design_value("alert_missing_cold_copy_hours") == 27

    cfg_path = tmp_path / "cfg.json"
    cfg_path.write_text(
        json.dumps(
            {
                "local_bucket": "dry-bkt",
                "lock_days": 3,
                "quota_bytes": 1024**3,
                "bind_host": "127.0.0.1",
                "data_dir": "/srv/storage",
            }
        ),
        encoding="utf-8",
    )
    res = subprocess.run(
        [sys.executable, str(SCRIPT), "setup", "--dry-run", "--config", str(cfg_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    units = json.loads(res.stdout)["units"]
    for unit_name in ("rustfs-storage.service", "infra3-storage-backup.service"):
        body = units[unit_name]
        assert "MemoryMax=512M" in body
        assert "MemorySwapMax=0" in body
        assert "CPUWeight=" in body
        assert "IOWeight=" in body
        assert "OOMScoreAdjust=500" in body
    assert "IOSchedulingClass=idle" in units["infra3-storage-backup.service"]


def test_real_rustfs_setup_idempotency_and_delete_refusal(
    tmp_path: Path, rustfs_env: dict[str, Any]
) -> None:
    bkt = "infra3-hot-lock-test"
    port = rustfs_env["port"]
    writer_ak, writer_sk = "writerak361", "writersk361secret"
    op_ak, op_sk = "operatorak361", "operatorsk361secret"
    inst_dir = tmp_path / "install"
    cfg = {
        "rustfs_version": "1.1.0",
        "rustfs_port": port,
        "bind_host": "127.0.0.1",
        "data_dir": str(tmp_path / "store-data"),
        "local_bucket": bkt,
        "lock_days": 3,
        "quota_bytes": 1024**3,
        "root_access_key": rustfs_env["root_ak"],
        "root_secret_key": rustfs_env["root_sk"],
        "local_access_key": writer_ak,
        "local_secret_key": writer_sk,
        "operator_access_key": op_ak,
        "operator_secret_key": op_sk,
        "rustfs_binary_src": str(rustfs_env["rustfs_bin"]),
        "rc_binary_src": str(rustfs_env["rc_bin"]),
        "install_path": str(inst_dir / "rustfs"),
        "rc_bin": str(inst_dir / "rc"),
        "script_install_path": str(inst_dir / "storage_backup.py"),
        "env_file": str(inst_dir / "rustfs-storage.env"),
        "job_config_path": str(inst_dir / "storage-backup.json"),
        "policy_dir": str(inst_dir / "policies"),
        "unit_dir": str(inst_dir / "units"),
        "enable_systemd": False,
    }
    cfg_path = tmp_path / "setup.json"
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

    r1 = subprocess.run(
        [sys.executable, str(SCRIPT), "setup", "--config", str(cfg_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(r1.stdout)["changed"] is True

    r2 = subprocess.run(
        [sys.executable, str(SCRIPT), "setup", "--config", str(cfg_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(r2.stdout)["changed"] is False

    assert ((inst_dir / "storage_backup.py").stat().st_mode & 0o777) == 0o700
    jcfg = inst_dir / "storage-backup.json"
    assert (jcfg.stat().st_mode & 0o777) == 0o600
    jdoc = json.loads(jcfg.read_text(encoding="utf-8"))
    assert "root_access_key" not in jdoc
    assert "root_secret_key" not in jdoc

    rc = str(inst_dir / "rc")
    sample = tmp_path / "obj.txt"
    sample.write_text("immutable-361-object\n", encoding="utf-8")

    with tempfile.TemporaryDirectory() as td:
        rc_cfg = Path(td)
        w_env = _rc_env(rc_cfg, "writer", writer_ak, writer_sk, port)
        o_env = _rc_env(rc_cfg, "operator", op_ak, op_sk, port)
        a_env = _rc_env(rc_cfg, "admin", rustfs_env["root_ak"], rustfs_env["root_sk"], port)

        subprocess.run([rc, "cp", str(sample), f"writer/{bkt}/k1.txt"], env=w_env, check=True)
        lsv = subprocess.run(
            [rc, "ls", "--versions", "--json", f"operator/{bkt}"],
            env=o_env,
            capture_output=True,
            text=True,
            check=True,
        )
        items = [
            it for it in (json.loads(lsv.stdout).get("items") or []) if it.get("key") == "k1.txt"
        ]
        assert items, "expected versioned k1.txt in operator ls --versions"
        vid = str(items[0].get("version_id") or "")
        assert vid, "expected non-empty version_id from RustFS 1.1.0"

        writer_refusals = [
            ["object", "remove", f"writer/{bkt}/k1.txt"],
            ["object", "remove", "--version-id", vid, f"writer/{bkt}/k1.txt"],
            ["object", "remove", "--versions", "--bypass", f"writer/{bkt}/k1.txt"],
            ["object", "remove", "--purge", f"writer/{bkt}/k1.txt"],
            ["bucket", "remove", f"writer/{bkt}"],
            ["bucket", "remove", "--force", f"writer/{bkt}"],
            ["bucket", "lock", "clear", f"writer/{bkt}"],
            ["bucket", "lock", "set", "--mode", "governance", "--days", "1", f"writer/{bkt}"],
        ]
        for cmd in writer_refusals:
            p = subprocess.run([rc, *cmd], env=w_env, capture_output=True, text=True)
            assert p.returncode != 0, f"writer unexpectedly succeeded: {cmd} -> {p.stdout}"

        for cmd in (
            ["bucket", "remove", f"operator/{bkt}"],
            ["bucket", "remove", "--force", f"operator/{bkt}"],
        ):
            p = subprocess.run([rc, *cmd], env=o_env, capture_output=True, text=True)
            assert p.returncode != 0, f"operator unexpectedly succeeded: {cmd}"

        op_code, op_body = _sigv4_delete_bucket("127.0.0.1", port, bkt, op_ak, op_sk)
        assert op_code >= 400, f"operator force-delete succeeded: {op_code} {op_body}"
        root_code, root_body = _sigv4_delete_bucket(
            "127.0.0.1", port, bkt, rustfs_env["root_ak"], rustfs_env["root_sk"]
        )
        assert root_code >= 400, f"root force-delete succeeded: {root_code} {root_body}"

        still = subprocess.run(
            [rc, "ls", "--json", f"admin/{bkt}"],
            env=a_env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert any(it.get("key") == "k1.txt" for it in json.loads(still.stdout)["items"])


def test_daily_run_missing_sources_freshness_disk_guard_and_live_restore(
    tmp_path: Path, rustfs_env: dict[str, Any]
) -> None:
    port = rustfs_env["port"]
    rc = str(rustfs_env["rc_bin"])
    local_bkt = "e2e-local-361"
    owner_bkt = "e2e-owner-361"
    drive_root = tmp_path / "gdrive"
    drive_root.mkdir()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _make_age_shims(bin_dir)
    _make_rclone_shim(bin_dir, rustfs_env["rc_bin"], drive_root)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}

    # Generate real (or shim) age keypair.
    ident = tmp_path / "age.key"
    subprocess.run(["age-keygen", "-o", str(ident)], env=env, check=True, capture_output=True)
    pub = next(
        ln.split(":", 1)[1].strip()
        for ln in ident.read_text(encoding="utf-8").splitlines()
        if "public key:" in ln
    )

    # Create local and owner buckets on real RustFS 1.1.0.
    with tempfile.TemporaryDirectory() as td:
        a_env = _rc_env(Path(td), "admin", rustfs_env["root_ak"], rustfs_env["root_sk"], port)
        subprocess.run(
            [rc, "bucket", "create", "--ignore-existing", f"admin/{local_bkt}"],
            env=a_env,
            check=True,
        )
        subprocess.run(
            [rc, "bucket", "create", "--ignore-existing", f"admin/{owner_bkt}"],
            env=a_env,
            check=True,
        )

    # Prepare local git repo declaring stacks/10-base S3 backend.
    repo = tmp_path / "repo"
    (repo / "stacks" / "10-base").mkdir(parents=True)
    (repo / "stacks" / "10-base" / "backend.tf").write_text(
        'terraform {\n  backend "s3" {\n    bucket = "state"\n    key = "10-base"\n  }\n}\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@localhost"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-qm", "init"], check=True)

    # Build age-encrypted zstd tarballs matching prod00 and data00 stream_export.sh layouts.
    def _enc_zst_tar(files: dict[str, bytes], out_path: Path) -> None:
        raw_tar = _tar_bytes(files)
        zst_bytes = subprocess.run(
            ["zstd", "-q", "-c"], input=raw_tar, capture_output=True, check=True
        ).stdout
        enc = subprocess.run(
            ["age", "-r", pub], input=zst_bytes, env=env, capture_output=True, check=True
        ).stdout
        out_path.write_bytes(enc)

    pg_sql = (
        "CREATE TABLE items (id integer PRIMARY KEY, note text NOT NULL);\n"
        "INSERT INTO items (id, note) VALUES (1, 'marker-282'), (2, 'second-row');\n"
    ).encode("utf-8")
    pg_sha = hashlib.sha256(pg_sql).hexdigest()
    prod_blob = tmp_path / "prod00.tar.age"
    _enc_zst_tar(
        {
            "postgres/todo-postgres/postgres.sql": pg_sql,
            "postgres/todo-postgres/postgres_counts.txt": b"items:2\n",
            "manifest.json": json.dumps(
                {
                    "host": "prod00",
                    "databases": {"todo-postgres": {"total_rows": 2, "sha256": pg_sha}},
                    "redis": {},
                }
            ).encode("utf-8"),
        },
        prod_blob,
    )

    marker_payload = b"data00-marker-file-payload-361\n"
    marker_sha = hashlib.sha256(marker_payload).hexdigest()
    data_blob = tmp_path / "data00.tar.age"
    _enc_zst_tar(
        {
            "buckets/appfiles/docs/marker.txt": marker_payload,
            "listings/appfiles.json": b"[]\n",
            "manifest.json": json.dumps(
                {"host": "data00", "object_counts": {"appfiles": 1}}
            ).encode("utf-8"),
        },
        data_blob,
    )

    # Fake ssh serves prod00 or data00 ciphertext depending on user@host argument.
    _write_exec(
        bin_dir / "ssh",
        f"""#!{sys.executable}
import sys
from pathlib import Path

joined = " ".join(sys.argv[1:])
if "prod00" in joined:
    sys.stdout.buffer.write(Path({str(prod_blob)!r}).read_bytes())
elif "data00" in joined:
    sys.stdout.buffer.write(Path({str(data_blob)!r}).read_bytes())
else:
    sys.exit(255)
""",
    )

    # Local Watchdog /heartbeat HTTP collector.
    heartbeats: list[dict[str, Any]] = []

    class _HBHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length", "0"))
            heartbeats.append(json.loads(self.rfile.read(ln).decode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, format: str, *args: Any) -> None:
            return

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    hb_port = sock.getsockname()[1]
    sock.close()
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", hb_port), _HBHandler)
    thr = threading.Thread(target=httpd.serve_forever, daemon=True)
    thr.start()

    try:
        state_file = tmp_path / "state.json"
        base_cfg: dict[str, Any] = {
            "age_pubkey": pub,
            "data_dir": str(tmp_path),
            "local_endpoint": rustfs_env["endpoint"],
            "local_access_key": rustfs_env["root_ak"],
            "local_secret_key": rustfs_env["root_sk"],
            "local_bucket": local_bkt,
            "owner_r2_endpoint": rustfs_env["endpoint"],
            "owner_r2_access_key": rustfs_env["root_ak"],
            "owner_r2_secret_key": rustfs_env["root_sk"],
            "owner_r2_bucket": owner_bkt,
            "drive_root_folder_id": "root361",
            "drive_token_json": {"access_token": "tok"},
            "repo_path": str(repo),
            "state_file": str(state_file),
            "watchdog_url": f"http://127.0.0.1:{hb_port}",
            "heartbeat_token": "hb-tok-361",
            "quota_bytes": 1024**3,
            "min_free_bytes": 1024,
            "sources": [
                {
                    "name": "prod00",
                    "host": "prod00",
                    "user": "infra3-export",
                    "ssh_key": "/dev/null",
                },
                {
                    "name": "data00",
                    "host": "data00",
                    "user": "infra3-export",
                    "ssh_key": "/dev/null",
                },
            ],
        }
        cfg_file = tmp_path / "daily.json"

        t0 = datetime.now(UTC)
        # Case A: empty owner bucket -> required management sources missing, must fail closed.
        cfg_a = {**base_cfg, "now_utc": (t0 - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")}
        cfg_file.write_text(json.dumps(cfg_a), encoding="utf-8")
        ra = subprocess.run(
            [sys.executable, str(SCRIPT), "daily-run", "--config", str(cfg_file)],
            env=env,
            capture_output=True,
            text=True,
        )
        assert ra.returncode == 1
        out_a = json.loads(ra.stdout)
        assert out_a["ok"] is False
        assert "missing_owner_source:tfstate/stacks/10-base" in out_a["errors"]
        assert "missing_owner_source:d1-ledger" in out_a["errors"]
        assert "missing_owner_source:openbao" in out_a["errors"]
        assert heartbeats[-1]["ok"] is False

        # Case B: disk floor refusal skips writing new objects to LOCAL:.
        with tempfile.TemporaryDirectory() as td:
            a_env = _rc_env(Path(td), "admin", rustfs_env["root_ak"], rustfs_env["root_sk"], port)
            bkt_b = "e2e-diskguard-361"
            subprocess.run(
                [rc, "bucket", "create", "--ignore-existing", f"admin/{bkt_b}"],
                env=a_env,
                check=True,
            )
            cfg_b = {
                **base_cfg,
                "local_bucket": bkt_b,
                "min_free_bytes": 10**18,
                "now_utc": (t0 - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            cfg_file.write_text(json.dumps(cfg_b), encoding="utf-8")
            rb = subprocess.run(
                [sys.executable, str(SCRIPT), "daily-run", "--config", str(cfg_file)],
                env=env,
                capture_output=True,
                text=True,
            )
            assert rb.returncode == 1
            assert "disk_guard_refused" in json.loads(rb.stdout)["errors"]
            ls_b = subprocess.run(
                [rc, "ls", "--recursive", "--json", f"admin/{bkt_b}"],
                env=a_env,
                capture_output=True,
                text=True,
                check=True,
            )
            assert (json.loads(ls_b.stdout).get("items") or []) == []

        # Seed real OWNER bucket with encrypted tfstate, d1-ledger .sql.gz, and OpenBao .snap.age.
        enc_tf = json.dumps({"encrypted_data": "YWJjZA==", "meta": {"k": "v"}}).encode("utf-8")
        d1_sql = (
            "CREATE TABLE sla_hourly (id integer PRIMARY KEY, ok integer);\n"
            "INSERT INTO sla_hourly VALUES (1, 1);\n"
            "CREATE TABLE schedules (name text PRIMARY KEY);\n"
            "INSERT INTO schedules VALUES ('daily');\n"
        )
        d1_gz = gzip.compress(d1_sql.encode("utf-8"), mtime=0)
        meta_bytes = json.dumps({"index": 7}).encode("utf-8")
        sums_bytes = f"{hashlib.sha256(meta_bytes).hexdigest()}  meta.json\n".encode("utf-8")
        snap_tar = _tar_bytes(
            {"meta.json": meta_bytes, "SHA256SUMS": sums_bytes, "SHA256SUMS.sealed": b"sig\n"}
        )
        snap_age = subprocess.run(
            ["age", "-r", pub], input=snap_tar, env=env, capture_output=True, check=True
        ).stdout

        tf_f = tmp_path / "tf1.tfstate"
        tf_f.write_bytes(enc_tf)
        d1_f = tmp_path / "d1.sql.gz"
        d1_f.write_bytes(d1_gz)
        bao_f = tmp_path / "bao.snap.age"
        bao_f.write_bytes(snap_age)

        with tempfile.TemporaryDirectory() as td:
            a_env = _rc_env(Path(td), "admin", rustfs_env["root_ak"], rustfs_env["root_sk"], port)
            subprocess.run(
                [
                    rc,
                    "cp",
                    str(tf_f),
                    f"admin/{owner_bkt}/tfstate/stacks/10-base/20261230T000000Z-a.tfstate",
                ],
                env=a_env,
                check=True,
            )
            subprocess.run(
                [rc, "cp", str(d1_f), f"admin/{owner_bkt}/d1-ledger/20261230T000000Z-sla.sql.gz"],
                env=a_env,
                check=True,
            )
            subprocess.run(
                [rc, "cp", str(bao_f), f"admin/{owner_bkt}/openbao/20261230T000000Z.snap.age"],
                env=a_env,
                check=True,
            )

        # Case C1: Full green run at real now_utc.
        state_file.unlink(missing_ok=True)
        cfg_c = {**base_cfg, "now_utc": t0.strftime("%Y-%m-%dT%H:%M:%SZ")}
        cfg_file.write_text(json.dumps(cfg_c), encoding="utf-8")
        rc1 = subprocess.run(
            [sys.executable, str(SCRIPT), "daily-run", "--config", str(cfg_file)],
            env=env,
            capture_output=True,
            text=True,
        )
        assert rc1.returncode == 0, rc1.stdout + rc1.stderr
        out_c1 = json.loads(rc1.stdout)
        assert out_c1["ok"] is True
        assert out_c1["alerts"] == []
        assert heartbeats[-1]["ok"] is True

        # Case C2: copy-time freshness A/B — backdate both openbao and tfstate/stacks/10-base
        # copy_utc to 28h ago, then re-upload identical .tfstate bytes under a new dated key.
        st_doc = json.loads(state_file.read_text(encoding="utf-8"))
        old_utc = (t0 - timedelta(hours=28)).strftime("%Y-%m-%dT%H:%M:%SZ")
        st_doc["packaged"]["openbao"]["copy_utc"] = old_utc
        st_doc["packaged"]["tfstate/stacks/10-base"]["copy_utc"] = old_utc
        state_file.write_text(json.dumps(st_doc), encoding="utf-8")
        with tempfile.TemporaryDirectory() as td:
            a_env = _rc_env(Path(td), "admin", rustfs_env["root_ak"], rustfs_env["root_sk"], port)
            subprocess.run(
                [
                    rc,
                    "cp",
                    str(tf_f),
                    f"admin/{owner_bkt}/tfstate/stacks/10-base/20261231T040000Z-b.tfstate",
                ],
                env=a_env,
                check=True,
            )
        t_c2 = datetime.now(UTC) + timedelta(seconds=5)
        cfg_c2 = {**base_cfg, "now_utc": t_c2.strftime("%Y-%m-%dT%H:%M:%SZ")}
        cfg_file.write_text(json.dumps(cfg_c2), encoding="utf-8")
        rc2 = subprocess.run(
            [sys.executable, str(SCRIPT), "daily-run", "--config", str(cfg_file)],
            env=env,
            capture_output=True,
            text=True,
        )
        assert rc2.returncode == 0, rc2.stdout + rc2.stderr
        out_c2 = json.loads(rc2.stdout)
        assert not any("tfstate/stacks/10-base" in al for al in out_c2["alerts"])
        assert any(al.startswith("stale_source:openbao:28.0") for al in out_c2["alerts"])
        assert heartbeats[-1]["ok"] is False

        # Fetch the created package from real OWNER bucket keep/ prefix.
        pkg_path = tmp_path / "downloaded.tar.age"
        with tempfile.TemporaryDirectory() as td:
            a_env = _rc_env(Path(td), "admin", rustfs_env["root_ak"], rustfs_env["root_sk"], port)
            lsp = subprocess.run(
                [rc, "ls", "--recursive", "--json", f"admin/{owner_bkt}/keep"],
                env=a_env,
                capture_output=True,
                text=True,
                check=True,
            )
            pkg_key = sorted(it["key"] for it in json.loads(lsp.stdout)["items"])[-1]
            subprocess.run(
                [rc, "cp", f"admin/{owner_bkt}/{pkg_key}", str(pkg_path)], env=a_env, check=True
            )

        # Case D: Full usable-store restore into real postgres:16-alpine + real rustfs:1.1.0.
        pg_cid = subprocess.check_output(
            [
                "docker",
                "run",
                "-d",
                "--rm",
                "--memory=256m",
                "-e",
                "POSTGRES_HOST_AUTH_METHOD=trust",
                "-e",
                "POSTGRES_USER=postgres",
                "-e",
                "POSTGRES_DB=restore_test",
                PG_IMAGE,
            ],
            text=True,
        ).strip()
        try:
            for _ in range(40):
                rdy = subprocess.run(
                    [
                        "docker",
                        "exec",
                        pg_cid,
                        "pg_isready",
                        "-h",
                        "127.0.0.1",
                        "-U",
                        "postgres",
                        "-d",
                        "restore_test",
                    ],
                    capture_output=True,
                )
                if rdy.returncode == 0:
                    break
                time.sleep(0.25)
            else:
                raise AssertionError("postgres:16-alpine did not become ready")

            rep_file = tmp_path / "report.json"
            tgt_dir = tmp_path / "restored"
            rst_cmd = [
                sys.executable,
                str(SCRIPT),
                "restore",
                "--package",
                str(pkg_path),
                "--identity",
                str(ident),
                "--target-dir",
                str(tgt_dir),
                "--report",
                str(rep_file),
                "--pg-container",
                pg_cid,
                "--pg-user",
                "postgres",
                "--pg-db",
                "restore_test",
                "--s3-restore-endpoint",
                rustfs_env["endpoint"],
                "--s3-restore-ak",
                rustfs_env["root_ak"],
                "--s3-restore-sk",
                rustfs_env["root_sk"],
                "--s3-restore-bucket-prefix",
                "restored-",
            ]
            rr = subprocess.run(rst_cmd, env=env, capture_output=True, text=True)
            assert rr.returncode == 0, rr.stdout + rr.stderr
            rep_txt = rep_file.read_text(encoding="utf-8")
            assert "marker-282" not in rep_txt
            assert "data00-marker-file-payload-361" not in rep_txt
            rep = json.loads(rep_txt)
            by_src = {e["source"]: e for e in rep["sources"]}
            assert by_src["prod00"]["db_row_counts"] == {"todo-postgres": {"items": 2}}
            assert by_src["data00"]["bucket_object_counts"] == {"appfiles": 1}
            assert by_src["openbao"]["raft_index"] == 7
            assert by_src["tfstate/stacks/10-base"]["tfstate_encrypted"] is True
            assert by_src["d1-ledger"]["d1_rows"] == {"sla_hourly": 1, "schedules": 1}
            assert by_src["git-bundle"]["git_bundle_verified"] is True

            note = subprocess.check_output(
                [
                    "docker",
                    "exec",
                    pg_cid,
                    "psql",
                    "-U",
                    "postgres",
                    "-d",
                    "restore_test",
                    "-Atc",
                    "SELECT note FROM items WHERE id = 1;",
                ],
                text=True,
            ).strip()
            assert note == "marker-282"

            got_obj = tmp_path / "got_marker.txt"
            with tempfile.TemporaryDirectory() as td:
                a_env = _rc_env(
                    Path(td), "admin", rustfs_env["root_ak"], rustfs_env["root_sk"], port
                )
                subprocess.run(
                    [rc, "cp", "admin/restored-appfiles/docs/marker.txt", str(got_obj)],
                    env=a_env,
                    check=True,
                )
            assert hashlib.sha256(got_obj.read_bytes()).hexdigest() == marker_sha

            # Re-restore into the same populated Postgres DB must fail closed.
            rr_pg_dup = subprocess.run(
                [
                    *rst_cmd[: rst_cmd.index("--target-dir") + 1],
                    str(tmp_path / "restored-dup-pg"),
                    *rst_cmd[rst_cmd.index("--target-dir") + 2 :],
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            assert rr_pg_dup.returncode != 0

            # Re-restore into the same populated bucket (fresh PG DB) must also fail closed.
            subprocess.run(
                ["docker", "exec", pg_cid, "createdb", "-U", "postgres", "restore_test_2"],
                check=True,
            )
            rr_s3_dup = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "restore",
                    "--package",
                    str(pkg_path),
                    "--identity",
                    str(ident),
                    "--target-dir",
                    str(tmp_path / "restored-dup-s3"),
                    "--report",
                    str(tmp_path / "report2.json"),
                    "--pg-container",
                    pg_cid,
                    "--pg-user",
                    "postgres",
                    "--pg-db",
                    "restore_test_2",
                    "--s3-restore-endpoint",
                    rustfs_env["endpoint"],
                    "--s3-restore-ak",
                    rustfs_env["root_ak"],
                    "--s3-restore-sk",
                    rustfs_env["root_sk"],
                    "--s3-restore-bucket-prefix",
                    "restored-",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            assert rr_s3_dup.returncode != 0
        finally:
            subprocess.run(["docker", "rm", "-f", pg_cid], capture_output=True)
    finally:
        httpd.shutdown()
        httpd.server_close()
