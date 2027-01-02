"""Live RustFS 1.1.0 and Postgres 16 tests for scripts/storage_backup.sh (#361 Slice 1)."""

from __future__ import annotations

import gzip
import hashlib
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
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest

from tests.test_design_values import design_value

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "storage_backup.sh"
RUSTFS_IMAGE = (
    "rustfs/rustfs:1.1.0@sha256:2b7ab5b97481d4670de29826b09999ec809ad94e1825cec39642023477742620"
)
PG_IMAGE = "postgres:16-alpine"


def _write_exec(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _rc_env(cfg_dir: Path, alias: str, ak: str, sk: str, port: int) -> dict[str, str]:
    url = f"http://{quote(ak, '')}:{quote(sk, '')}@127.0.0.1:{port}"
    return {**os.environ, "RC_CONFIG_DIR": str(cfg_dir), f"RC_HOST_{alias}": url}


def _sigv4_force_delete(port: int, bucket: str, ak: str, sk: str) -> int:
    code = subprocess.check_output(
        [
            "curl",
            "-s",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "--aws-sigv4",
            "aws:amz:us-east-1:s3",
            "--user",
            f"{ak}:{sk}",
            "-X",
            "DELETE",
            "-H",
            "x-minio-force-delete: true",
            f"http://127.0.0.1:{port}/{bucket}",
        ],
        text=True,
    )
    return int(code.strip())


def _tar_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _make_age_shims(bin_dir: Path) -> None:
    if shutil.which("age") and shutil.which("age-keygen"):
        return
    _write_exec(
        bin_dir / "age-keygen",
        """#!/usr/bin/env bash
set -euo pipefail
out=""
[ "${1:-}" != "-o" ] || out="$2"
priv="$(openssl rand -hex 16)"
pub="age1test$(printf '%s' "$priv" | sha256sum | cut -c1-32)"
txt="# public key: ${pub}"$'\\n'"AGE-SECRET-KEY-TEST-${priv}"$'\\n'
if [ -n "$out" ]; then
  umask 077
  printf '%s' "$txt" > "$out"
else
  printf '%s' "$txt"
fi
printf 'Public key: %s\\n' "$pub" >&2
""",
    )
    _write_exec(
        bin_dir / "age",
        """#!/usr/bin/env bash
set -euo pipefail
dec=0; r=""; id=""; out=""; in_f=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -d) dec=1 ;; -r) r="$2"; shift ;; -i) id="$2"; shift ;; -o) out="$2"; shift ;; *) in_f="$1" ;;
  esac
  shift
done
[ -z "$out" ] || exec > "$out"
if [ "$dec" -eq 0 ]; then
  [[ "$r" == age1* ]] || exit 1
  export K="$r"
  echo "age-encryption.org/v1"
  cat "${in_f:--}" | openssl enc -aes-256-cbc -pbkdf2 -salt -pass env:K
else
  priv="$(sed -n 's/^AGE-SECRET-KEY-TEST-//p' "$id")"
  [ -n "$priv" ] || exit 1
  export K="age1test$(printf '%s' "$priv" | sha256sum | cut -c1-32)"
  tail -n +2 "${in_f:--}" | openssl enc -d -aes-256-cbc -pbkdf2 -pass env:K
fi
""",
    )


def _make_rclone_shim(bin_dir: Path, rc_bin: Path, drive_root: Path) -> None:
    real = shutil.which("rclone") or ""
    _write_exec(
        bin_dir / "rclone",
        f"""#!{sys.executable}
import configparser, json, os, shutil, subprocess, sys, tempfile
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote, urlparse

REAL, RC, DRIVE = {real!r}, {str(rc_bin)!r}, Path({str(drive_root)!r})
args = sys.argv[1:]
if (
    REAL
    and os.environ.get("FORCE_RC_SHIM") != "1"
    and not any(a.startswith("gdrive:") for a in args)
):
    os.execv(REAL, [REAL, *args])
cfg = configparser.ConfigParser()
if os.environ.get("RCLONE_CONFIG"):
    cfg.read(os.environ["RCLONE_CONFIG"])

def s3env(td, name):
    s, u = cfg[name], urlparse(cfg[name]["endpoint"])
    cred = f"{{quote(s['access_key_id'], '')}}:{{quote(s['secret_access_key'], '')}}"
    return {{**os.environ, "RC_CONFIG_DIR": td, f"RC_HOST_{{name}}": f"{{u.scheme}}://{{cred}}@{{u.netloc}}"}}

def rc_ls(name, path, rec):
    bkt, _, key = path.partition("/")
    key = key.strip("/")
    with tempfile.TemporaryDirectory() as td:
        cmd = [RC, "ls", "--recursive", "--json", f"{{name}}/{{bkt}}"]
        p = subprocess.run(cmd, env=s3env(td, name), capture_output=True, text=True)
        if p.returncode != 0:
            return p.returncode, []
        body = json.loads(p.stdout) if p.stdout.strip().startswith("{{") else {{}}
        out, pfx = [], (f"{{key}}/" if key else "")
        for it in body.get("items") or []:
            rk = "" if it.get("is_dir") else str(it.get("key", ""))
            if not rk:
                continue
            if not key:
                rel = rk
            elif rk == key:
                rel = Path(rk).name
            else:
                rel = rk[len(pfx):] if rk.startswith(pfx) else ""
            if not rel or (not rec and "/" in rel):
                continue
            sz = int(it.get("size_bytes", 0))
            out.append({{"Path": rel, "Size": sz, "ModTime": str(it.get("last_modified", ""))}})
        return 0, out

def put_s3(name, path, src, imm):
    if imm:
        rc, rows = rc_ls(name, path, False)
        _, _, sk = path.partition("/")
        hit = [r for r in rows if r["Path"] in (Path(path).name, sk)]
        if rc == 0 and hit:
            return hit[0]["Size"] == Path(src).stat().st_size
    with tempfile.TemporaryDirectory() as td:
        cmd = [RC, "cp", str(src), f"{{name}}/{{path}}"]
        return subprocess.run(cmd, env=s3env(td, name), capture_output=True).returncode == 0

cmd, rest = args[0], [a for a in args[1:] if a != "--immutable"]
imm = "--immutable" in args[1:]
if cmd == "mkdir":
    n, p = rest[0].split(":", 1)
    with tempfile.TemporaryDirectory() as td:
        mk = [RC, "bucket", "create", "--ignore-existing", f"{{n}}/{{p.strip('/')}}"]
        sys.exit(subprocess.run(mk, env=s3env(td, n), capture_output=True).returncode)
if cmd == "size":
    n, p = rest[-1].split(":", 1)
    rc, rows = rc_ls(n, p.lstrip("/"), True)
    if rc != 0:
        sys.exit(rc)
    print(json.dumps({{"count": len(rows), "bytes": sum(r["Size"] for r in rows)}}))
elif cmd == "lsjson":
    n, p = rest[-1].split(":", 1)
    if "--dirs-only" in rest and not p:
        with tempfile.TemporaryDirectory() as td:
            got = subprocess.run(
                [RC, "ls", "--json", f"{{n}}/"], env=s3env(td, n), capture_output=True, text=True
            )
        if got.returncode != 0:
            sys.exit(got.returncode)
        items = json.loads(got.stdout).get("items") or []
        print(json.dumps([{{"Path": i["key"], "Name": i["key"].rstrip("/")}} for i in items]))
    elif cfg[n]["type"] == "s3":
        rc, rows = rc_ls(n, p.lstrip("/"), "-R" in rest)
        if rc != 0:
            sys.exit(rc)
        print(json.dumps(rows))
    else:
        base = DRIVE / cfg[n].get("root_folder_id", "") / p.lstrip("/")
        if base.is_file():
            ps = [base]
        elif base.is_dir():
            it = base.rglob("*") if "-R" in rest else base.iterdir()
            ps = sorted(q for q in it if q.is_file())
        else:
            ps = []
        rows = []
        for q in ps:
            rel = q.name if base.is_file() else q.relative_to(base).as_posix()
            mt = datetime.fromtimestamp(q.stat().st_mtime, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            rows.append({{"Path": rel, "Size": q.stat().st_size, "ModTime": mt}})
        print(json.dumps(rows))
elif cmd == "copyto":
    src, dst = rest[0], rest[1]
    if ":" in dst:
        n, p = dst.split(":", 1)
        p = p.lstrip("/")
        if cfg[n]["type"] == "s3":
            sys.exit(0 if put_s3(n, p, src, imm) else 1)
        else:
            t = DRIVE / cfg[n].get("root_folder_id", "") / p
            t.parent.mkdir(parents=True, exist_ok=True)
            if imm and t.exists():
                sys.exit(0 if t.stat().st_size == Path(src).stat().st_size else 1)
            shutil.copy2(src, t)
    else:
        n, p = src.split(":", 1)
        with tempfile.TemporaryDirectory() as td:
            cp = [RC, "cp", f"{{n}}/{{p.lstrip('/')}}", dst]
            sys.exit(subprocess.run(cp, env=s3env(td, n), capture_output=True).returncode)
elif cmd == "copy":
    src, dst = Path(rest[0]), rest[1]
    n, p = dst.split(":", 1)
    for f in sorted(q for q in src.rglob("*") if q.is_file()):
        if not put_s3(n, f"{{p.strip('/')}}/{{f.relative_to(src).as_posix()}}", f, imm):
            sys.exit(1)
elif cmd == "check":
    src, dst = Path(rest[-2]), rest[-1]
    n, p = dst.split(":", 1)
    rc, rows = rc_ls(n, p.lstrip("/"), True)
    want = {{
        q.relative_to(src).as_posix(): q.stat().st_size
        for q in src.rglob("*")
        if q.is_file()
    }}
    sys.exit(0 if rc == 0 and {{r["Path"]: r["Size"] for r in rows}} == want else 1)
elif cmd == "cat":
    n, p = rest[-1].split(":", 1)
    with tempfile.TemporaryDirectory() as td:
        got = Path(td) / "obj"
        cp = [RC, "cp", f"{{n}}/{{p.lstrip('/')}}", str(got)]
        if subprocess.run(cp, env=s3env(td, n), capture_output=True).returncode != 0:
            sys.exit(1)
        sys.stdout.buffer.write(got.read_bytes())
else:
    sys.exit(f"unsupported rclone cmd: {{cmd}}")
""",
    )


@pytest.fixture(scope="module")
def rustfs_env(tmp_path_factory: pytest.TempPathFactory, own_containers: None) -> Any:
    if not shutil.which("docker"):
        pytest.fail("docker is required for live RustFS 1.1.0 tests")
    ak, sk = "rootadmin", "rootsecret12345"
    cid = subprocess.check_output(
        [
            "docker",
            "run",
            "-d",
            "--rm",
            "-p",
            "127.0.0.1::9000",
            "-e",
            f"RUSTFS_ACCESS_KEY={ak}",
            "-e",
            f"RUSTFS_SECRET_KEY={sk}",
            RUSTFS_IMAGE,
            "/data",
        ],
        text=True,
    ).strip()
    work = tmp_path_factory.mktemp("rustfs_bins")
    try:
        port = int(
            subprocess.check_output(["docker", "port", cid, "9000/tcp"], text=True)
            .strip()
            .splitlines()[0]
            .rsplit(":", 1)[1]
        )
        subprocess.run(
            [
                "curl",
                "-fsS",
                "--retry",
                "30",
                "--retry-delay",
                "1",
                "--retry-all-errors",
                f"http://127.0.0.1:{port}/health/ready",
            ],
            check=True,
            capture_output=True,
        )
        rc_bin, rfs_bin = work / "rc", work / "rustfs"
        subprocess.run(["docker", "cp", f"{cid}:/usr/bin/rc", str(rc_bin)], check=True)
        subprocess.run(["docker", "cp", f"{cid}:/usr/bin/rustfs", str(rfs_bin)], check=True)
        yield {
            "port": port,
            "endpoint": f"http://127.0.0.1:{port}",
            "root_ak": ak,
            "root_sk": sk,
            "rc_bin": rc_bin,
            "rustfs_bin": rfs_bin,
        }
    finally:
        subprocess.run(["docker", "rm", "-fv", cid], capture_output=True)


def test_setup_policy_idempotency_and_rustfs_delete_refusal(
    tmp_path: Path, rustfs_env: dict[str, Any]
) -> None:
    pol = dict(
        ln.split("=")
        for ln in subprocess.check_output(["bash", str(SCRIPT), "show-policy"], text=True).split()
    )
    assert int(pol["STALE_HOURS"]) == design_value("alert_missing_cold_copy_hours") == 27
    bkt, port, inst = "infra3-hot-lock-test", rustfs_env["port"], tmp_path / "install"
    wak, wsk, oak, osk = "writerak361", "writersk361secret", "operatorak361", "operatorsk361secret"
    cfg = {
        "rustfs_version": "1.1.0",
        "rustfs_port": port,
        "bind_host": "127.0.0.1",
        "data_dir": str(tmp_path / "data"),
        "local_bucket": bkt,
        "lock_days": 3,
        "quota_bytes": 1024**3,
        "enable_systemd": False,
        "root_access_key": rustfs_env["root_ak"],
        "root_secret_key": rustfs_env["root_sk"],
        "local_access_key": wak,
        "local_secret_key": wsk,
        "operator_access_key": oak,
        "operator_secret_key": osk,
        "rustfs_binary_src": str(rustfs_env["rustfs_bin"]),
        "rc_binary_src": str(rustfs_env["rc_bin"]),
        "rustfs_sha256": hashlib.sha256(rustfs_env["rustfs_bin"].read_bytes()).hexdigest(),
        "rc_sha256": hashlib.sha256(rustfs_env["rc_bin"].read_bytes()).hexdigest(),
        "install_path": str(inst / "rustfs"),
        "rc_bin": str(inst / "rc"),
        "script_install_path": str(inst / "storage_backup.sh"),
        "env_file": str(inst / "rustfs.env"),
        "job_config_path": str(inst / "storage-backup.json"),
        "policy_dir": str(inst / "policies"),
        "unit_dir": str(inst / "units"),
    }
    cfg_p = tmp_path / "setup.json"
    cfg_p.write_text(json.dumps(cfg), encoding="utf-8")
    unpinned = {k: v for k, v in cfg.items() if k != "rustfs_sha256"}
    (tmp_path / "unpinned.json").write_text(json.dumps(unpinned), encoding="utf-8")
    refused = subprocess.run(
        ["bash", str(SCRIPT), "setup", "--config", str(tmp_path / "unpinned.json")],
        capture_output=True,
        text=True,
    )
    assert refused.returncode != 0 and "sha256 mismatch" in refused.stderr
    assert not (inst / "rustfs").exists()
    r1 = json.loads(
        subprocess.check_output(["bash", str(SCRIPT), "setup", "--config", str(cfg_p)], text=True)
    )
    units = {p.name: p.read_text(encoding="utf-8") for p in (inst / "units").iterdir()}
    for u in ("rustfs-storage.service", "infra3-storage-backup.service"):
        for token in (
            "MemoryMax=512M",
            "MemorySwapMax=0",
            "CPUWeight=",
            "IOWeight=",
            "OOMScoreAdjust=500",
        ):
            assert token in units[u]
    assert "IOSchedulingClass=idle" in units["infra3-storage-backup.service"]
    # the store's web console listens on every interface unless it is turned off
    assert "RUSTFS_CONSOLE_ENABLE=false" in (inst / "rustfs.env").read_text(encoding="utf-8")
    assert r1["changed"] is True
    r2 = json.loads(
        subprocess.check_output(["bash", str(SCRIPT), "setup", "--config", str(cfg_p)], text=True)
    )
    assert r2["changed"] is False
    calls = tmp_path / "systemctl.log"
    fake = tmp_path / "fake"
    fake.mkdir()
    _write_exec(
        fake / "systemctl",
        f'#!/usr/bin/env bash\ncase "$1" in is-*) exit 0 ;; esac\necho "$*" >> {calls}\n',
    )
    cfg_p.write_text(json.dumps({**cfg, "enable_systemd": True}), encoding="utf-8")
    senv = {**os.environ, "PATH": f"{fake}:{os.environ['PATH']}"}

    def setup_calls() -> str:
        calls.write_text("", encoding="utf-8")
        cmd = ["bash", str(SCRIPT), "setup", "--config", str(cfg_p)]
        subprocess.run(cmd, env=senv, check=True, capture_output=True)
        return calls.read_text(encoding="utf-8")

    assert "try-restart" not in setup_calls()
    (inst / "rustfs.env").write_text("RUSTFS_ACCESS_KEY=stale\n", encoding="utf-8")
    assert "try-restart rustfs-storage.service" in setup_calls()
    cfg_p.write_text(json.dumps(cfg), encoding="utf-8")
    assert ((inst / "storage_backup.sh").stat().st_mode & 0o777) == 0o700
    assert ((inst / "storage-backup.json").stat().st_mode & 0o777) == 0o600
    jdoc = json.loads((inst / "storage-backup.json").read_text(encoding="utf-8"))
    assert (
        "root_access_key" not in jdoc
        and "root_secret_key" not in jdoc
        and "operator_secret_key" not in jdoc
    )
    rc, sample = str(inst / "rc"), tmp_path / "obj.txt"
    sample.write_text("immutable-361\n", encoding="utf-8")
    with tempfile.TemporaryDirectory() as td:
        wenv = _rc_env(Path(td), "writer", wak, wsk, port)
        oenv = _rc_env(Path(td), "operator", oak, osk, port)
        aenv = _rc_env(Path(td), "admin", rustfs_env["root_ak"], rustfs_env["root_sk"], port)
        subprocess.run([rc, "cp", str(sample), f"writer/{bkt}/k1.txt"], env=wenv, check=True)
        items = [
            it
            for it in (
                json.loads(
                    subprocess.check_output(
                        [rc, "ls", "--versions", "--json", f"operator/{bkt}"], env=oenv, text=True
                    )
                ).get("items")
                or []
            )
            if it.get("key") == "k1.txt"
        ]
        vid = str(items[0]["version_id"])
        assert vid
        # an upload is checked by its version id, so both users must be able to read a version
        for env_u, alias in ((wenv, "writer"), (oenv, "operator")):
            seen = [rc, "object", "stat", "--version-id", vid, f"{alias}/{bkt}/k1.txt"]
            subprocess.run(seen, env=env_u, check=True, capture_output=True)
        for env_u, cmds in (
            (
                wenv,
                [
                    ["object", "remove", f"writer/{bkt}/k1.txt"],
                    ["object", "remove", "--version-id", vid, f"writer/{bkt}/k1.txt"],
                    ["object", "remove", "--versions", "--bypass", f"writer/{bkt}/k1.txt"],
                    ["object", "remove", "--purge", f"writer/{bkt}/k1.txt"],
                    ["bucket", "remove", f"writer/{bkt}"],
                    ["bucket", "remove", "--force", f"writer/{bkt}"],
                    ["bucket", "lock", "clear", f"writer/{bkt}"],
                    [
                        "bucket",
                        "lock",
                        "set",
                        "--mode",
                        "governance",
                        "--days",
                        "1",
                        f"writer/{bkt}",
                    ],
                ],
            ),
            (
                oenv,
                [
                    ["bucket", "remove", f"operator/{bkt}"],
                    ["bucket", "remove", "--force", f"operator/{bkt}"],
                ],
            ),
        ):
            for c in cmds:
                res = subprocess.run([rc, *c], env=env_u, capture_output=True)
                assert res.returncode != 0, c
        op_del = _sigv4_force_delete(port, bkt, oak, osk)
        root_del = _sigv4_force_delete(port, bkt, rustfs_env["root_ak"], rustfs_env["root_sk"])
        assert op_del >= 400
        assert root_del >= 400
        listed = json.loads(
            subprocess.check_output([rc, "ls", "--json", f"admin/{bkt}"], env=aenv, text=True)
        )["items"]
        assert any(it.get("key") == "k1.txt" for it in listed)


def test_daily_run_guards_freshness_and_live_restore(
    tmp_path: Path, rustfs_env: dict[str, Any]
) -> None:
    port, rc, lb, ob = (
        rustfs_env["port"],
        str(rustfs_env["rc_bin"]),
        "e2e-local-361",
        "e2e-owner-361",
    )
    bin_dir, drive_root = tmp_path / "bin", tmp_path / "gdrive"
    bin_dir.mkdir()
    drive_root.mkdir()
    _make_age_shims(bin_dir)
    _make_rclone_shim(bin_dir, rustfs_env["rc_bin"], drive_root)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
    ident = tmp_path / "age.key"
    subprocess.run(["age-keygen", "-o", str(ident)], env=env, check=True, capture_output=True)
    pub = next(
        ln.split(":", 1)[1].strip()
        for ln in ident.read_text(encoding="utf-8").splitlines()
        if "public key:" in ln
    )
    with tempfile.TemporaryDirectory() as td:
        aenv = _rc_env(Path(td), "admin", rustfs_env["root_ak"], rustfs_env["root_sk"], port)
        for b in (lb, ob, "e2e-diskguard-361"):
            subprocess.run(
                [rc, "bucket", "create", "--ignore-existing", f"admin/{b}"], env=aenv, check=True
            )
    repo = tmp_path / "repo"
    (repo / "stacks" / "10-base").mkdir(parents=True)
    (repo / "stacks" / "10-base" / "backend.tf").write_text(
        'terraform {\n  backend "s3" {}\n}\n', encoding="utf-8"
    )
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    for args in (
        ("config", "user.email", "test@localhost"),
        ("config", "user.name", "Test"),
        ("add", "."),
        ("commit", "-qm", "init"),
    ):
        subprocess.run(["git", "-C", str(repo), *args], check=True)

    origin, repo = repo, tmp_path / "clone"
    subprocess.run(["git", "clone", "-q", str(origin), str(repo)], check=True)
    subprocess.run(
        ["git", "-C", str(origin), "commit", "-qm", "late", "--allow-empty"], check=True
    )
    late = subprocess.check_output(["git", "-C", str(origin), "rev-parse", "HEAD"], text=True)

    def enc(files: dict[str, bytes], out: Path) -> None:
        zst = subprocess.run(
            ["zstd", "-q", "-c"], input=_tar_bytes(files), capture_output=True, check=True
        ).stdout
        out.write_bytes(
            subprocess.run(
                ["age", "-r", pub], input=zst, env=env, capture_output=True, check=True
            ).stdout
        )

    pg_sql = (
        b"CREATE TABLE items (id integer PRIMARY KEY, note text NOT NULL);\n"
        b"INSERT INTO items VALUES (1, 'marker-282'), (2, 'second-row');\n"
    )
    marker = b"data00-marker-file-payload-361\n"
    prod_b, data_b = tmp_path / "prod00.tar.age", tmp_path / "data00.tar.age"
    enc(
        {
            "postgres/todo-postgres/postgres.sql": pg_sql,
            "postgres/todo-postgres/postgres_counts.txt": b"items:2\n",
            "postgres/second-db/postgres.sql": (
                b"CREATE TABLE notes (id integer);\nINSERT INTO notes VALUES (7);\n"
            ),
            "postgres/second-db/postgres_counts.txt": b"notes:1\n",
        },
        prod_b,
    )
    # a key with a space before a slash is a legitimate object name
    files = {"buckets/appfiles/docs/marker.txt": marker, "buckets/appfiles/report /a.txt": b"x"}
    enc(files, data_b)
    ssh_log, cf = tmp_path / "ssh.log", tmp_path / "daily.json"
    _write_exec(
        bin_dir / "ssh",
        "#!/usr/bin/env bash\n"
        # the real client forwards stdin to the remote command unless -n is given
        '[[ " $* " == *" -n "* ]] || cat >/dev/null\n'
        f'echo "$*" >> {ssh_log}\n'
        'case "$*" in\n'
        f'  *hot-store*) SSH_ORIGINAL_COMMAND="${{!#}}" '
        f"exec bash {SCRIPT} export --config {cf} ;;\n"
        f"  *prod00*) cat {prod_b} ;;\n"
        f"  *data00*) cat {data_b} ;;\n"
        '  *envdump00*) echo "HOME=/root" ;;\n'
        "  *) exit 255 ;;\n"
        "esac\n",
    )
    hbs: list[dict[str, Any]] = []

    class _H(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            hbs.append(json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0")))))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, *_: Any) -> None:
            pass

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        hbp = s.getsockname()[1]
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", hbp), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        sf, t0 = tmp_path / "state.json", datetime.now(UTC)
        base = {
            "age_pubkey": pub,
            "data_dir": str(tmp_path),
            "local_endpoint": rustfs_env["endpoint"],
            "local_access_key": rustfs_env["root_ak"],
            "local_secret_key": rustfs_env["root_sk"],
            "local_bucket": lb,
            "owner_r2_endpoint": rustfs_env["endpoint"],
            "owner_r2_access_key": rustfs_env["root_ak"],
            "owner_r2_secret_key": rustfs_env["root_sk"],
            "owner_r2_bucket": ob,
            "drive_root_folder_id": "root361",
            "drive_token_json": {"access_token": "tok"},
            "repo_path": str(repo),
            "state_file": str(sf),
            "watchdog_url": f"http://127.0.0.1:{hbp}",
            "heartbeat_token": "hb-361",
            "quota_bytes": 1024**3,
            "min_free_bytes": 1024,
            "sources": [
                {"name": "prod00", "host": "prod00", "user": "u", "ssh_key": "/dev/null"},
                {"name": "data00", "host": "data00", "user": "u", "ssh_key": "/dev/null"},
            ],
        }

        def run_d(d: dict[str, Any]) -> subprocess.CompletedProcess[str]:
            cf.write_text(json.dumps(d), encoding="utf-8")
            return subprocess.run(
                ["bash", str(SCRIPT), "daily-run", "--config", str(cf)],
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
            )

        ghost = {"name": "ghost00", "host": "ghost00", "user": "u", "ssh_key": "/dev/null"}
        # a key without a forced command prints text and exits 0: not a backup
        dump = {"name": "envdump00", "host": "envdump00", "user": "u", "ssh_key": "/dev/null"}
        remote = ["git", "-C", str(repo), "remote", "set-url", "origin"]
        subprocess.run([*remote, str(tmp_path / "nowhere")], check=True)

        def owner_object(*cmd: str) -> None:
            with tempfile.TemporaryDirectory() as td:
                ak, sk = rustfs_env["root_ak"], rustfs_env["root_sk"]
                aenv = _rc_env(Path(td), "admin", ak, sk, port)
                subprocess.run([rc, *cmd], env=aenv, check=True, capture_output=True)

        # an off-site object that cannot be used, in a group no config requires
        (tmp_path / "nothing").write_bytes(b"")
        owner_object("cp", str(tmp_path / "nothing"), f"admin/{ob}/1password/export.1pux")
        ra = run_d(
            {
                **base,
                "sources": [*base["sources"], ghost, dump],
                "now_utc": (t0 - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        )
        assert ra and ra.returncode == 1 and hbs[-1]["ok"] is False
        ra_errors = set(json.loads(ra.stdout)["errors"])
        assert {
            "missing_source:tfstate/stacks/10-base",
            "missing_source:d1-ledger",
            "missing_source:openbao",
            "ssh_rc_255:ghost00",
            "missing_source:ghost00",
            "source_not_age:envdump00",
            "missing_source:envdump00",
            "git_pull_failed",
            "owner_bad_object:1password",
        } <= ra_errors
        owner_object("object", "remove", f"admin/{ob}/1password/export.1pux")
        subprocess.run([*remote, str(origin)], check=True)
        [partial] = (drive_root / "root361" / "keep").glob("package-*.tar.age")
        incomplete = shutil.copy(partial, tmp_path / "incomplete.tar.age")
        # every configured source is pulled, not only the first one
        assert {"prod00", "data00"} <= set(json.loads(ra.stdout)["ages"])
        assert not {"missing_source:prod00", "missing_source:data00"} & ra_errors
        ssh_log.write_text("", encoding="utf-8")
        rb = run_d(
            {
                **base,
                "local_bucket": "e2e-diskguard-361",
                "min_free_bytes": 10**18,
                "now_utc": (t0 - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        )
        assert rb and rb.returncode == 1 and "disk_guard_refused" in json.loads(rb.stdout)["errors"]
        # below the free-space floor nothing is pulled onto the disk
        assert ssh_log.read_text(encoding="utf-8") == ""
        assert "missing_source:prod00" in json.loads(rb.stdout)["errors"]
        with tempfile.TemporaryDirectory() as td:
            aenv = _rc_env(Path(td), "admin", rustfs_env["root_ak"], rustfs_env["root_sk"], port)
            dg_items = (
                json.loads(
                    subprocess.check_output(
                        [rc, "ls", "--recursive", "--json", "admin/e2e-diskguard-361"],
                        env=aenv,
                        text=True,
                    )
                ).get("items")
                or []
            )
            assert dg_items == []
            tf_f, d1_f, bao_f = tmp_path / "tf", tmp_path / "d1", tmp_path / "bao"
            tf_f.write_bytes(
                json.dumps(
                    {
                        "encrypted_data": "YWJjZA==",
                        "encryption_version": "v0",
                        "lineage": "real-opentofu-lineage-361",
                        "meta": {"k": "v"},
                        "serial": 1,
                    }
                ).encode()
            )
            d1_sql = (
                b"CREATE TABLE sla_hourly(id INT); INSERT INTO sla_hourly VALUES(1);"
                b" CREATE TABLE schedules(n TEXT); INSERT INTO schedules VALUES('d');"
            )
            d1_f.write_bytes(gzip.compress(d1_sql, mtime=0))
            mb = json.dumps({"index": 7}).encode()
            st = _tar_bytes(
                {
                    "meta.json": mb,
                    "SHA256SUMS": f"{hashlib.sha256(mb).hexdigest()}  meta.json\n".encode(),
                    "SHA256SUMS.sealed": b"sig\n",
                }
            )
            bao_f.write_bytes(
                subprocess.run(
                    ["age", "-r", pub], input=st, env=env, capture_output=True, check=True
                ).stdout
            )
            for f, k in (
                (tf_f, "tfstate/stacks/10-base/20261230T000000Z-a.tfstate"),
                (d1_f, "d1-ledger/20261230T000000Z-sla.sql.gz"),
                (bao_f, "openbao/20261230T000000Z.snap.age"),
            ):
                subprocess.run([rc, "cp", str(f), f"admin/{ob}/{k}"], env=aenv, check=True)
        sf.unlink(missing_ok=True)
        rc1 = run_d({**base, "now_utc": t0.strftime("%Y-%m-%dT%H:%M:%SZ")})
        assert (
            rc1
            and rc1.returncode == 0
            and json.loads(rc1.stdout)["alerts"] == []
            and hbs[-1]["ok"] is True
        )
        sd, old = (
            json.loads(sf.read_text(encoding="utf-8")),
            (t0 - timedelta(hours=28)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
        sd["packaged"]["openbao"]["copy_utc"] = sd["packaged"]["tfstate/stacks/10-base"][
            "copy_utc"
        ] = old
        sf.write_text(json.dumps(sd), encoding="utf-8")
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(
                [
                    rc,
                    "cp",
                    str(tmp_path / "tf"),
                    f"admin/{ob}/tfstate/stacks/10-base/20261231T040000Z-b.tfstate",
                ],
                env=_rc_env(Path(td), "admin", rustfs_env["root_ak"], rustfs_env["root_sk"], port),
                check=True,
            )
        rc2 = run_d(
            {
                **base,
                "now_utc": (datetime.now(UTC) + timedelta(seconds=5)).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
            }
        )
        assert rc2 and rc2.returncode == 0 and hbs[-1]["ok"] is False
        als = json.loads(rc2.stdout)["alerts"]
        assert not any("tfstate/stacks/10-base" in a for a in als) and any(
            a.startswith("stale_source:openbao:28") for a in als
        ), als
        pkg = tmp_path / "dl.tar.age"
        with tempfile.TemporaryDirectory() as td:
            aenv = _rc_env(Path(td), "admin", rustfs_env["root_ak"], rustfs_env["root_sk"], port)
            pk = sorted(
                it["key"]
                for it in json.loads(
                    subprocess.check_output(
                        [rc, "ls", "--recursive", "--json", f"admin/{ob}/keep"], env=aenv, text=True
                    )
                )["items"]
            )[-1]
            subprocess.run([rc, "cp", f"admin/{ob}/{pk}", str(pkg)], env=aenv, check=True)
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
                if (
                    subprocess.run(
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
                    ).returncode
                    == 0
                ):
                    break
                time.sleep(0.25)
            else:
                raise AssertionError("postgres not ready")

            def rst(
                t: Path,
                db: str,
                r: Path,
                src: tuple[str, str] = ("--package", str(pkg)),
                buckets: str = "restored-",
            ) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [
                        "bash",
                        str(SCRIPT),
                        "restore",
                        *src,
                        "--identity",
                        str(ident),
                        "--target-dir",
                        str(t),
                        "--report",
                        str(r),
                        "--pg-container",
                        pg_cid,
                        "--pg-user",
                        "postgres",
                        "--pg-db-prefix",
                        db,
                        "--s3-restore-endpoint",
                        rustfs_env["endpoint"],
                        "--s3-restore-ak",
                        rustfs_env["root_ak"],
                        "--s3-restore-sk",
                        rustfs_env["root_sk"],
                        "--s3-restore-bucket-prefix",
                        buckets,
                    ],
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                )

            rep_f = tmp_path / "report.json"
            rr = rst(tmp_path / "restored", "r1_", rep_f)
            assert rr.returncode == 0, rr.stderr
            rt = rep_f.read_text(encoding="utf-8")
            assert "marker-282" not in rt and "data00-marker-file-payload-361" not in rt
            by = {e["source"]: e for e in json.loads(rt)["sources"]}
            assert by["prod00"]["db_row_counts"] == {
                "todo-postgres": {"items": 2},
                "second-db": {"notes": 1},
            } and by["data00"]["bucket_object_counts"] == {"appfiles": 2}
            assert (
                by["openbao"]["raft_index"] == 7
                and by["tfstate/stacks/10-base"]["tfstate_encrypted"] is True
                and by["d1-ledger"]["d1_rows"] == {"sla_hourly": 1, "schedules": 1}
                and by["git-bundle"]["git_bundle_verified"] is True
            )
            got_note = subprocess.check_output(
                [
                    "docker",
                    "exec",
                    pg_cid,
                    "psql",
                    "-U",
                    "postgres",
                    "-d",
                    "r1_prod00_todo-postgres",
                    "-Atc",
                    "SELECT note FROM items WHERE id=1;",
                ],
                text=True,
            ).strip()
            assert got_note == "marker-282"
            got = tmp_path / "got.txt"
            with tempfile.TemporaryDirectory() as td:
                subprocess.run(
                    [rc, "cp", "admin/restored-appfiles/docs/marker.txt", str(got)],
                    env=_rc_env(
                        Path(td), "admin", rustfs_env["root_ak"], rustfs_env["root_sk"], port
                    ),
                    check=True,
                )
            assert (
                hashlib.sha256(got.read_bytes()).hexdigest() == hashlib.sha256(marker).hexdigest()
            )
            dup_pg = rst(tmp_path / "dup-pg", "r1_", tmp_path / "r2.json", buckets="r2-")
            assert dup_pg.returncode != 0 and "cannot create a new database" in dup_pg.stderr
            dup_s3 = rst(tmp_path / "dup-s3", "r3_", tmp_path / "r3.json")
            assert dup_s3.returncode != 0 and "bucket restored-appfiles exists" in dup_s3.stderr
            # one command restores from the locked hot store
            hot = rst(
                tmp_path / "hot",
                "hot_",
                tmp_path / "hot.json",
                src=("--ssh-src", "root@hot-store"),
                buckets="hot-",
            )
            assert hot.returncode == 0, hot.stderr
            hot_rep = json.loads((tmp_path / "hot.json").read_text(encoding="utf-8"))
            assert hot_rep["counts"]["sources"] == hot_rep["counts"]["verified"] == len(by)
            assert hot_rep["ok"] is True and hot_rep["missing"] == []
            heads = subprocess.check_output(
                ["git", "bundle", "list-heads", str(tmp_path / "hot/git-bundle/repo.bundle")],
                text=True,
            )
            assert late.strip() in heads
            # a report written to /dev/null does not turn a complete restore into a failure
            dated = rst(
                tmp_path / "dated",
                "dated_",
                Path("/dev/null"),
                src=("--ssh-src", "root@hot-store", "--date", hot_rep["copy_date"][:10]),
                buckets="dated-",
            )
            assert dated.returncode == 0, dated.stderr
            # a package that lacks a host restores what it has, and says so
            part = rst(
                tmp_path / "part",
                "part_",
                tmp_path / "part.json",
                src=("--package", str(incomplete)),
                buckets="part-",
            )
            assert part.returncode != 0 and "incomplete" in part.stderr, part.stderr
            part_rep = json.loads((tmp_path / "part.json").read_text(encoding="utf-8"))
            assert part_rep["ok"] is False
            assert {"missing_source:ghost00", "owner_bad_object:1password"} <= set(
                part_rep["missing"]
            )
            assert (tmp_path / "part" / "package-manifest.json").is_file()
            # an existing bucket is refused even when it is empty
            with tempfile.TemporaryDirectory() as td:
                ak, sk = rustfs_env["root_ak"], rustfs_env["root_sk"]
                aenv = _rc_env(Path(td), "admin", ak, sk, port)
                taken_cmd = [rc, "bucket", "create", "admin/taken-appfiles"]
                subprocess.run(taken_cmd, env=aenv, check=True, capture_output=True)
            taken = rst(tmp_path / "taken", "t_", tmp_path / "t.json", buckets="taken-")
            assert taken.returncode != 0 and "bucket taken-appfiles exists" in taken.stderr
            for bad in ("export 1999-01-01", "export latest; id", "sh"):
                denied = subprocess.run(
                    ["bash", str(SCRIPT), "export", "--config", str(cf)],
                    env={**env, "SSH_ORIGINAL_COMMAND": bad},
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                )
                assert denied.returncode != 0 and denied.stdout == b"", bad
            # restoring nothing is a failure: a raw hot-store object, or an empty manifest
            empty = tmp_path / "empty.tar.age"
            enc({"package-manifest.json": b'{"sources": []}'}, empty)
            for i, wrong in enumerate((prod_b, empty)):
                out = tmp_path / f"wrong{i}"
                res = rst(out, "w_", tmp_path / f"w{i}.json", src=("--package", str(wrong)))
                assert res.returncode != 0 and not out.exists(), res.stdout
                assert not (tmp_path / f"w{i}.json").exists()
        finally:
            subprocess.run(["docker", "rm", "-fv", pg_cid], capture_output=True)
    finally:
        srv.shutdown()
        srv.server_close()


def test_issue439_and_488_slice1_edge_cases(tmp_path: Path) -> None:
    """Cover null config, --package+--date, 1P decrypt, OAuth client, prune, and state/D1 pull."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _make_age_shims(bin_dir)
    rclone_log = tmp_path / "rclone.log"
    conf_dump = tmp_path / "rclone_conf.txt"
    deleted_f = tmp_path / "deleted.log"
    tf_blob = json.dumps(
        {
            "encrypted_data": "ZW5j",
            "encryption_version": "v0",
            "lineage": "real-uuid-439",
            "meta": {"k": "v"},
            "serial": 2,
        }
    )
    sla_gz = tmp_path / "sla_export.json.gz"
    sla_gz.write_bytes(
        gzip.compress(
            json.dumps(
                {
                    "schema_version": 1,
                    "schema_ready": True,
                    "sla_hourly": [
                        {
                            "source": "production:platform-alerting-probes",
                            "hour_bucket": 100,
                            "expected": 60,
                            "received": 60,
                            "healthy": 60,
                        }
                    ],
                    "schedules": [],
                }
            ).encode(),
            mtime=0,
        )
    )
    old_mt = "2026-12-01T00:00:00Z"
    new_mt = "2026-12-31T10:00:00Z"
    _write_exec(
        bin_dir / "rclone",
        f"""#!{sys.executable}
import json, os, pathlib, sys
args = sys.argv[1:]
rc_path = os.environ.get("RCLONE_CONFIG", "")
if rc_path and pathlib.Path(rc_path).is_file():
    pathlib.Path({str(conf_dump)!r}).write_text(pathlib.Path(rc_path).read_text("utf-8"), "utf-8")
with open({str(rclone_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(" ".join(args) + "\\n")
cmd = args[0]
if cmd == "size":
    print(json.dumps({{"count": 2, "bytes": 200}}))
elif cmd == "cat":
    if args[-1].startswith("STATE-"):
        # As the real one: a remote that the configuration does not hold is an error.
        if f"[{{args[-1].split(':')[0]}}]" not in pathlib.Path(rc_path).read_text("utf-8"):
            sys.exit(1)
        sys.stdout.write({tf_blob!r})
    else:
        sys.stdout.buffer.write(b"age-encryption.org/v1\\n")
elif cmd == "copyto":
    src, dst = args[-2], args[-1]
    if ":" not in dst and src.startswith("OWNER:"):
        pathlib.Path(dst).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(dst).write_text({tf_blob!r}, "utf-8")
elif cmd == "lsjson":
    tgt = args[-1]
    if tgt.startswith("OWNER:") and "-R" in args:
        print(json.dumps([
            {{
                "Path": "tfstate/stacks/10-base/20261231T100000Z-aa.tfstate",
                "Size": 100,
                "ModTime": {new_mt!r},
            }},
            {{"Path": "d1-ledger/20261231T100000Z-sla.sql.gz", "Size": 120, "ModTime": {new_mt!r}}},
        ]))
    elif tgt.startswith("LOCAL:"):
        if tgt.endswith("/prod00/"):
            print(json.dumps([
                {{"Path": "old.tar.age", "Size": 50, "ModTime": {old_mt!r}}},
                {{"Path": "new.tar.age", "Size": 60, "ModTime": {new_mt!r}}},
            ]))
        elif tgt.endswith("/package/"):
            print(json.dumps([
                {{"Path": "package-old.tar.age", "Size": 50, "ModTime": {old_mt!r}}},
                {{"Path": "package-new.tar.age", "Size": 60, "ModTime": {new_mt!r}}},
            ]))
        else:
            sz = 100
            for ln in pathlib.Path({str(rclone_log)!r}).read_text("utf-8").splitlines():
                if tgt in ln and "copyto" in ln:
                    p = pathlib.Path(ln.split()[-2])
                    if p.is_file():
                        sz = p.stat().st_size
            row = {{"Path": tgt.rsplit("/", 1)[-1], "Size": sz, "ModTime": {new_mt!r}}}
            print(json.dumps([row]))
    else:
        sz = 100
        for ln in reversed(pathlib.Path({str(rclone_log)!r}).read_text("utf-8").splitlines()):
            if tgt in ln and "copyto" in ln:
                p = pathlib.Path(ln.split()[-2])
                if p.is_file():
                    sz = p.stat().st_size
                    break
        print(json.dumps([{{"Path": tgt.rsplit("/", 1)[-1], "Size": sz, "ModTime": {new_mt!r}}}]))
elif cmd == "deletefile":
    with open({str(deleted_f)!r}, "a", encoding="utf-8") as fh:
        fh.write(args[-1] + "\\n")
""",
    )
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
    ident = tmp_path / "id.age"
    subprocess.run(["age-keygen", "-o", str(ident)], env=env, check=True, capture_output=True)
    pub = next(
        ln.split(":", 1)[1].strip()
        for ln in ident.read_text("utf-8").splitlines()
        if "public key:" in ln
    )
    origin = tmp_path / "origin"
    origin.mkdir()
    (origin / "stacks" / "10-base").mkdir(parents=True)
    (origin / "stacks" / "10-base" / "backend.tf").write_text(
        'terraform { backend "s3" { bucket = "infra3-state-prod" key = "10-base.tfstate" } }\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q", str(origin)], check=True)
    subprocess.run(["git", "-C", str(origin), "config", "user.email", "t@localhost"], check=True)
    subprocess.run(["git", "-C", str(origin), "config", "user.name", "T"], check=True)
    subprocess.run(["git", "-C", str(origin), "add", "."], check=True)
    subprocess.run(["git", "-C", str(origin), "commit", "-qm", "init"], check=True)
    repo = tmp_path / "repo"
    subprocess.run(["git", "clone", "-q", str(origin), str(repo)], check=True)

    _write_exec(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\nprintf "age-encryption.org/v1\\npayload\\n"\n',
    )

    class _H(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/sla-export":
                data = sla_gz.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *_: Any) -> None:
            pass

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        sf = tmp_path / "state.json"
        cfg = {
            "age_pubkey": pub,
            "data_dir": str(tmp_path),
            "local_endpoint": "http://127.0.0.1:9",
            "local_access_key": "ak",
            "local_secret_key": "sk",
            "local_bucket": "lb",
            "owner_r2_endpoint": "http://127.0.0.1:9",
            "owner_r2_access_key": "oak",
            "owner_r2_secret_key": "osk",
            "owner_r2_bucket": "ob",
            "state_s3_endpoint": "http://127.0.0.1:9",
            "state_s3_keys": {
                "infra3-state-prod": {"access_key": "prod-ak", "secret_key": "prod-sk"},
                "infra3-state-nonprod": {"access_key": "nonprod-ak", "secret_key": "nonprod-sk"},
            },
            "watchdog_url": f"http://127.0.0.1:{port}",
            "watchdog_auth_token": "wa-tok",
            "drive_root_folder_id": "rfid",
            "drive_client_id": "cid-439",
            "drive_client_secret": "csec-439",
            "drive_token_json": {"access_token": "tok"},
            "repo_path": str(repo),
            "state_file": str(sf),
            "lock_days": 3,
            "quota_bytes": 10**9,
            "min_free_bytes": 1,
            "required_owner_sources": ["tfstate/stacks/10-base", "d1-ledger"],
            "heartbeat_name": None,
            "now_utc": "2026-12-31T12:00:00Z",
            "sources": [{"name": "prod00", "host": "h", "user": "u", "ssh_key": "/dev/null"}],
        }
        cf = tmp_path / "cfg.json"
        cf.write_text(json.dumps(cfg), encoding="utf-8")
        res = subprocess.run(
            ["bash", str(SCRIPT), "daily-run", "--config", str(cf)],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, res.stdout + res.stderr
        rconf = conf_dump.read_text("utf-8")
        assert "client_id = cid-439" in rconf and "client_secret = csec-439" in rconf
        keys = {
            part.split("]")[0]: part.split("access_key_id = ")[1].split("\n")[0]
            for part in rconf.split("[STATE-")[1:]
        }
        assert keys == {"infra3-state-prod": "prod-ak", "infra3-state-nonprod": "nonprod-ak"}
        rlog = rclone_log.read_text("utf-8")
        assert "OWNER:ob/tfstate/stacks/10-base/" in rlog
        assert "OWNER:ob/d1-ledger/" in rlog
        dels = deleted_f.read_text("utf-8").splitlines()
        assert "LOCAL:lb/prod00/old.tar.age" in dels
        assert "LOCAL:lb/prod00/new.tar.age" not in dels
        assert "LOCAL:lb/package/package-old.tar.age" in dels
        assert "LOCAL:lb/package/package-new.tar.age" not in dels

        def run_with(**changes: Any) -> subprocess.CompletedProcess[str]:
            changed = tmp_path / "cfg_keys.json"
            changed.write_text(json.dumps({**cfg, **changes}), encoding="utf-8")
            return subprocess.run(
                ["bash", str(SCRIPT), "daily-run", "--config", str(changed)],
                env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            )  # fmt: skip

        # A bucket without a key of its own is an error, and so is the one key for both buckets.
        other = {"infra3-state-nonprod": {"access_key": "a", "secret_key": "b"}}
        keyless = run_with(state_s3_keys=other)
        assert keyless.returncode == 1 and "state_pull_failed:stacks/10-base" in keyless.stdout
        assert run_with(state_s3_access_key="sak").returncode == 2

        prior_state = sf.read_text("utf-8")
        cf_disk = tmp_path / "cfg_disk.json"
        cf_disk.write_text(json.dumps({**cfg, "min_free_bytes": 10**18}), encoding="utf-8")
        rd = subprocess.run(
            ["bash", str(SCRIPT), "daily-run", "--config", str(cf_disk)],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        )
        assert rd.returncode == 1 and sf.read_text("utf-8") == prior_state

        deleted_f.write_text("", encoding="utf-8")
        cf_quota = tmp_path / "cfg_quota.json"
        cf_quota.write_text(
            json.dumps({**cfg, "quota_bytes": 1, "min_free_bytes": 1}), encoding="utf-8"
        )
        rq = subprocess.run(
            ["bash", str(SCRIPT), "daily-run", "--config", str(cf_quota)],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        )
        assert rq.returncode == 1 and "disk_guard_refused" in rq.stdout
        assert sf.read_text("utf-8") == prior_state
        qdels = deleted_f.read_text("utf-8").splitlines()
        assert "LOCAL:lb/prod00/old.tar.age" in qdels
        assert "LOCAL:lb/prod00/new.tar.age" not in qdels
    finally:
        srv.shutdown()
        srv.server_close()

    bad_pkg = subprocess.run(
        [
            "bash",
            str(SCRIPT),
            "restore",
            "--package",
            str(tmp_path / "none.tar.age"),
            "--date",
            "2026-12-30",
            "--identity",
            str(ident),
            "--target-dir",
            str(tmp_path / "t_bad"),
            "--report",
            str(tmp_path / "r_bad.json"),
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    assert bad_pkg.returncode == 2

    op_plain = json.dumps({"vaults": [{"id": "v1", "items": [{"title": "top-secret"}]}]}).encode()
    op_zst = subprocess.run(["zstd", "-q", "-c"], input=op_plain, capture_output=True, check=True)
    op_enc = subprocess.run(
        ["age", "-r", pub], input=op_zst.stdout, env=env, capture_output=True, check=True
    ).stdout
    op_rel = "owner/1password/vaults-20261231.json.zst.age"
    bao_meta = json.dumps({"Index": 293}).encode()
    bao_tar = _tar_bytes(
        {
            "meta.json": bao_meta,
            "SHA256SUMS": f"{hashlib.sha256(bao_meta).hexdigest()}  meta.json\n".encode(),
            "SHA256SUMS.sealed": b"sig\n",
        }
    )
    bao_enc = subprocess.run(
        ["age", "-r", pub], input=bao_tar, env=env, capture_output=True, check=True
    ).stdout
    bao_rel = "owner/openbao/20261231T180000Z.snap.age"
    op_man = json.dumps(
        {
            "created_utc": "2026-12-31T12:00:00Z",
            "missing": [],
            "sources": [
                {
                    "source": "1password",
                    "path": op_rel,
                    "sha256": hashlib.sha256(op_enc).hexdigest(),
                    "copy_utc": "2026-12-31T12:00:00Z",
                },
                {
                    "source": "openbao",
                    "path": bao_rel,
                    "sha256": hashlib.sha256(bao_enc).hexdigest(),
                    "copy_utc": "2026-12-31T18:00:00Z",
                },
            ],
        }
    ).encode()
    pkg_tar = _tar_bytes({op_rel: op_enc, bao_rel: bao_enc, "package-manifest.json": op_man})
    pkg_age = tmp_path / "op_pkg.tar.age"
    pkg_age.write_bytes(
        subprocess.run(
            ["age", "-r", pub], input=pkg_tar, env=env, capture_output=True, check=True
        ).stdout
    )
    tgt_op, rep_op = tmp_path / "rst_op", tmp_path / "rep_op.json"
    ro = subprocess.run(
        [
            "bash",
            str(SCRIPT),
            "restore",
            "--package",
            str(pkg_age),
            "--identity",
            str(ident),
            "--target-dir",
            str(tgt_op),
            "--report",
            str(rep_op),
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    assert ro.returncode == 0, ro.stderr
    rep_by_src = {s["source"]: s for s in json.loads(rep_op.read_text("utf-8"))["sources"]}
    assert rep_by_src["1password"]["vault_count"] == 1
    assert rep_by_src["openbao"]["raft_index"] == 293
    assert not any(
        b"top-secret" in p.read_bytes() for p in tgt_op.rglob("*") if p.is_file()
    )


def test_restore_tfstate_decryption_and_load_empty_vs_nonempty(
    tmp_path: Path, rustfs_env: dict[str, Any], own_containers: None
) -> None:
    if not shutil.which("tofu"):
        pytest.skip("tofu not installed")
    # 1. Create a real OpenTofu encrypted local state for stacks/demo.
    tf_src = tmp_path / "tf_src"
    tf_src.mkdir()
    (tf_src / "main.tf").write_text(
        'terraform {\n  backend "local" { path = "s.tfstate" }\n}\noutput "hi" { value = "ok" }\n',
        encoding="utf-8",
    )
    key_file = tmp_path / "state.key"
    bad_key_file = tmp_path / "bad.key"
    key_file.write_text("correct-passphrase-123456\n", encoding="utf-8")
    bad_key_file.write_text("wrong-passphrase-123456\n", encoding="utf-8")
    tf_enc = (
        'key_provider "pbkdf2" "dedicated_state_key" {\n'
        '  passphrase = "correct-passphrase-123456:state:stacks/demo"\n'
        "}\n"
        'method "aes_gcm" "dedicated_state_method" {\n'
        "  keys = key_provider.pbkdf2.dedicated_state_key\n"
        "}\n"
        "state { method = method.aes_gcm.dedicated_state_method }\n"
    )
    env_tf = {**os.environ, "TF_ENCRYPTION": tf_enc}
    subprocess.run(["tofu", f"-chdir={tf_src}", "init", "-input=false"], env=env_tf, check=True)
    subprocess.run(
        ["tofu", f"-chdir={tf_src}", "apply", "-auto-approve", "-input=false"],
        env=env_tf,
        check=True,
    )
    tf_bytes = (tf_src / "s.tfstate").read_bytes()

    # 2. Build a minimal age-encrypted package containing that tfstate + unpacked pg/s3 dirs.
    bin_dir = tmp_path / "bin"
    _make_age_shims(bin_dir)
    _make_rclone_shim(bin_dir, rustfs_env["rc_bin"], tmp_path / "drive")
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
    ident = tmp_path / "id.txt"
    pub = subprocess.check_output(
        ["age-keygen", "-o", str(ident)], env=env, text=True, stderr=subprocess.STDOUT
    )
    pub = next(ln.split(": ", 1)[1].strip() for ln in pub.splitlines() if "Public key:" in ln)
    tf_rel = "owner/tfstate/stacks/demo/terraform.tfstate"
    man = json.dumps(
        {
            "created_utc": "2026-12-31T12:00:00Z",
            "missing": [],
            "sources": [
                {
                    "source": "tfstate/stacks/demo",
                    "path": tf_rel,
                    "sha256": hashlib.sha256(tf_bytes).hexdigest(),
                    "copy_utc": "2026-12-31T12:00:00Z",
                }
            ],
        }
    ).encode()
    pkg_tar = _tar_bytes({tf_rel: tf_bytes, "package-manifest.json": man})
    pkg_age = tmp_path / "tf_pkg.tar.age"
    pkg_age.write_bytes(
        subprocess.run(
            ["age", "-r", pub], input=pkg_tar, env=env, capture_output=True, check=True
        ).stdout
    )
    base_cmd = ["bash", str(SCRIPT), "restore", "--package", str(pkg_age), "--identity", str(ident)]
    bad_r = subprocess.run(
        [
            *base_cmd,
            "--target-dir",
            str(tmp_path / "r_bad"),
            "--report",
            str(tmp_path / "bad.json"),
            "--tfstate-key-file",
            str(bad_key_file),
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    assert bad_r.returncode != 0 and "tfstate decrypt" in bad_r.stderr

    good_dir = tmp_path / "r_good"
    good_rep = tmp_path / "good.json"
    good_r = subprocess.run(
        [
            *base_cmd,
            "--target-dir",
            str(good_dir),
            "--report",
            str(good_rep),
            "--tfstate-key-file",
            str(key_file),
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    assert good_r.returncode == 0, good_r.stderr
    src_rep = json.loads(good_rep.read_text("utf-8"))["sources"][0]
    assert src_rep["tfstate_decrypted"] is True and src_rep["state_version"] == 4

    # 3. Prepare unpacked Postgres + S3 payload under good_dir/unpacked and test `load`.
    pg_dir = good_dir / "unpacked" / "prod00" / "postgres" / "app-pg"
    pg_dir.mkdir(parents=True)
    (pg_dir / "postgres.sql").write_text(
        "CREATE TABLE items (id int primary key, name text);\n"
        "INSERT INTO items VALUES (1, 'marker');\n",
        encoding="utf-8",
    )
    (pg_dir / "postgres_counts.txt").write_text("items:1\n", encoding="utf-8")
    bkt_dir = good_dir / "unpacked" / "data00" / "buckets" / "load-test-382"
    bkt_dir.mkdir(parents=True)
    (bkt_dir / "marker.txt").write_text("hello-382", encoding="utf-8")

    pg_cid = subprocess.check_output(
        ["docker", "run", "-d", "--rm", "-e", "POSTGRES_HOST_AUTH_METHOD=trust", PG_IMAGE],
        text=True,
    ).strip()
    try:
        # TCP only: the image's temporary init server listens on the Unix socket and then stops.
        ready_cmd = ["docker", "exec", pg_cid, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"]
        for _ in range(120):
            if subprocess.run(ready_cmd, capture_output=True).returncode == 0:
                break
            time.sleep(0.25)
        else:
            raise AssertionError("postgres not ready")
        load_cmd = [
            "bash",
            str(SCRIPT),
            "load",
            "--restore-dir",
            str(good_dir),
            "--pg-container",
            pg_cid,
            "--pg-db-map",
            "app-pg=loaded_app",
            "--s3-endpoint",
            rustfs_env["endpoint"],
            "--s3-ak",
            rustfs_env["root_ak"],
            "--s3-sk",
            rustfs_env["root_sk"],
            "--report",
            str(tmp_path / "load_rep.json"),
        ]
        ok = subprocess.run(load_cmd, env=env, capture_output=True, text=True)
        assert ok.returncode == 0, ok.stderr
        lrep = json.loads((tmp_path / "load_rep.json").read_text("utf-8"))
        assert lrep["databases"]["loaded_app"]["items"] == 1
        assert lrep["buckets"]["load-test-382"] == 1

        # Re-running load against the now non-empty target MUST refuse with exit 2.
        refused = subprocess.run(load_cmd, env=env, capture_output=True, text=True)
        assert refused.returncode == 2
        assert "refusing load: target database loaded_app holds 1 table(s)" in refused.stderr
        # The bucket guard refuses on its own when no database is loaded.
        pg_at = load_cmd.index("--pg-container")
        s3_only = load_cmd[:pg_at] + load_cmd[pg_at + 4 :]
        refused = subprocess.run(s3_only, env=env, capture_output=True, text=True)
        assert refused.returncode == 2
        assert "refusing load: target bucket load-test-382 is not empty" in refused.stderr
    finally:
        subprocess.run(["docker", "rm", "-fv", pg_cid], capture_output=True)
