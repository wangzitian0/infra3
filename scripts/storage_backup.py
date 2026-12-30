#!/usr/bin/env python3
"""Pull-based encrypted storage machine setup, daily package, and restore CLI (#361)."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import sqlite3
import sys
import tarfile
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from subprocess import run
from typing import Any
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

AGE_RE = re.compile(r"^age1[0-9a-z]+$")
HEX_RE = re.compile(r"^[0-9a-f]{64}$")
DATE_RE = re.compile(r"^(?:latest|\d{4}-\d{2}-\d{2})$")
HCL_STRIP_RE = re.compile(r'("(?:\\.|[^"\\])*")|(/\*.*?\*/|(?://|#).*?$)', re.S | re.M)
BACKEND_RE = re.compile(r'\bbackend\s+"s3"\s*\{')
PLAIN_TF_KEYS = frozenset({"resources", "version", "outputs", "lineage"})
OWNER_PREFIXES = ("tfstate", "d1-ledger", "openbao", "1password")
STALE_HOURS = 27
OP_STALE_HOURS = 192
MIN_LOCK_DAYS = 3
MIN_FREE_DEFAULT = 5 * 1024**3
QUOTA_DEFAULT = 4 * 1024**3
PG_COUNTS_SQL = (
    "SELECT table_name || ':' || (xpath('/row/cnt/text()', query_to_xml("
    "format('SELECT count(*) AS cnt FROM %I.%I', table_schema, table_name), "
    "false, true, '')))[1]::text FROM information_schema.tables "
    "WHERE table_schema='public' ORDER BY table_name;"
)


def _die(msg: str, code: int = 1) -> None:
    print(f"ERROR: {msg}", file=sys.stderr)
    raise SystemExit(code)


def _sh(
    cmd: list[str],
    env: dict[str, str] | None = None,
    inp: bytes | None = None,
    cwd: Path | None = None,
) -> Any:
    return run(cmd, env=env, input=inp, cwd=cwd, capture_output=True, timeout=120)


def _sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write(path: Path, data: bytes | str, mode: int = 0o644) -> bool:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    if path.is_file() and path.read_bytes() == raw and (path.stat().st_mode & 0o777) == mode:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    os.close(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode))
    os.chmod(tmp, mode)
    tmp.write_bytes(raw)
    os.replace(tmp, path)
    return True


def _write_json(path: Path, obj: Any, mode: int = 0o644) -> bool:
    return _write(path, json.dumps(obj, indent=2, sort_keys=True) + "\n", mode)


def _parse_iso(raw: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _load_cfg(path: str) -> dict[str, Any]:
    cfg = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(cfg, dict):
        _die("config must be a JSON object", 2)
    env_hit = any(
        "AGE-SECRET-KEY-" in v or k in ("AGE_SECRET_KEY", "AGE_IDENTITY")
        for k, v in os.environ.items()
    )
    if env_hit or "AGE-SECRET-KEY-" in json.dumps(cfg):
        _die("forbidden age private key in env or config", 2)
    return cfg


def _rc_conf(td: Path, sections: dict[str, dict[str, str]]) -> dict[str, str]:
    body = "\n".join(
        f"[{name}]\n" + "\n".join(f"{k} = {v}" for k, v in kv.items())
        for name, kv in sections.items()
    )
    conf = td / "rclone.conf"
    _write(conf, body + "\n", 0o600)
    return {**os.environ, "RCLONE_CONFIG": str(conf)}


def _s3_sec(
    ep: str,
    ak: str,
    sk: str,
    provider: str = "Other",
    *,
    no_check_bucket: bool = True,
) -> dict[str, str]:
    sec = {
        "type": "s3",
        "provider": provider,
        "endpoint": ep.rstrip("/"),
        "access_key_id": ak,
        "secret_access_key": sk,
    }
    if no_check_bucket:
        sec["no_check_bucket"] = "true"
    if provider == "Other":
        sec["force_path_style"] = "true"
    return sec


def _put(src: Path, dst: str, env: dict[str, str]) -> str:
    size = src.stat().st_size
    if size <= 0:
        return f"zero_bytes:{dst}"
    rc = _sh(["rclone", "copyto", "--immutable", str(src), dst], env).returncode
    if rc != 0:
        return f"upload_rc_{rc}:{dst}"
    ls = _sh(["rclone", "lsjson", "--files-only", dst], env)
    try:
        rows = json.loads(ls.stdout or b"[]") if ls.returncode == 0 else []
    except ValueError:
        return f"readback_bad_json:{dst}"
    if rows and int(rows[0].get("Size", -1)) == size:
        return ""
    return f"readback_mismatch:{dst}"


def _declared_tfstate(repo_path: str | None) -> list[str]:
    if not repo_path:
        return []
    stacks = Path(repo_path) / "stacks"
    if not stacks.is_dir():
        return []
    found: set[str] = set()
    for tf in stacks.rglob("*.tf"):
        if tf.name.endswith(".example"):
            continue
        cleaned = HCL_STRIP_RE.sub(lambda m: m.group(1) or "", tf.read_text(encoding="utf-8"))
        if BACKEND_RE.search(cleaned):
            found.add(f"tfstate/{tf.parent.relative_to(Path(repo_path)).as_posix()}")
    return sorted(found)


def _is_enc_tfstate(blob: bytes) -> bool:
    try:
        doc = json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return False
    return (
        isinstance(doc, dict)
        and not PLAIN_TF_KEYS.intersection(doc)
        and isinstance(doc.get("encrypted_data"), str)
        and bool(doc["encrypted_data"].strip())
        and isinstance(doc.get("meta"), dict)
        and bool(doc["meta"])
    )


def _untar(tar_path: Path, dst: Path) -> None:
    root = dst.resolve()
    with tarfile.open(tar_path, "r:*") as tf:
        for member in tf.getmembers():
            target = (root / member.name).resolve()
            unsafe = member.issym() or member.islnk() or member.isdev() or member.isfifo()
            if unsafe or not target.is_relative_to(root):
                _die("unsafe tar member")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                fh = tf.extractfile(member)
                if fh is not None:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(fh.read())


def _bootstrap_store(
    cfg: dict[str, Any],
    bkt: str,
    days: int,
    quota: int,
    pols: dict[str, dict[str, Any]],
) -> bool:
    rc_bin = str(cfg.get("rc_bin") or shutil.which("rc") or "/usr/local/bin/rc")
    host = str(cfg.get("bind_host", "127.0.0.1"))
    port = int(cfg.get("rustfs_port", 9000))
    uak = quote(str(cfg["root_access_key"]), "")
    usk = quote(str(cfg["root_secret_key"]), "")
    policy_dir = Path(cfg.get("policy_dir", "/etc/infra3/storage-policies"))
    changed = False
    for name, doc in pols.items():
        changed = _write_json(policy_dir / f"{name}.json", doc, 0o600) or changed
    with tempfile.TemporaryDirectory() as td:
        env = {
            **os.environ,
            "RC_CONFIG_DIR": td,
            "RC_HOST_admin": f"http://{uak}:{usk}@{host}:{port}",
        }

        def rc_json(args: list[str]) -> tuple[int, dict[str, Any]]:
            proc = _sh([rc_bin, *args], env)
            if proc.returncode != 0 or not proc.stdout.strip().startswith(b"{"):
                return proc.returncode, {}
            try:
                parsed = json.loads(proc.stdout.decode("utf-8"))
            except ValueError:
                return proc.returncode, {}
            return proc.returncode, parsed if isinstance(parsed, dict) else {}

        def rc_must(args: list[str], err_msg: str) -> None:
            if _sh([rc_bin, *args], env).returncode != 0:
                _die(err_msg)

        code, out = rc_json(
            [
                "bucket",
                "create",
                f"admin/{bkt}",
                "--with-versioning",
                "--with-lock",
                "--ignore-existing",
                "--json",
            ]
        )
        data = out.get("data") if code == 0 and isinstance(out.get("data"), dict) else {}
        if not (data.get("effective_versioning") and data.get("effective_object_lock")):
            _die("rc bucket create or lock/versioning verification failed")
        changed = changed or bool(data.get("created"))

        _, li = rc_json(["bucket", "lock", "info", "--json", f"admin/{bkt}"])
        items = (li.get("data") or {}).get("items") or [{}]
        dr = items[0].get("default_retention") or {}
        want_dr = {"mode": "compliance", "duration": {"unit": "days", "value": days}}
        if dr != want_dr:
            rc_must(
                [
                    "bucket",
                    "lock",
                    "set",
                    "--mode",
                    "compliance",
                    "--days",
                    str(days),
                    f"admin/{bkt}",
                ],
                "rc bucket lock set failed",
            )
            changed = True

        _, qi = rc_json(["bucket", "quota", "info", "--json", f"admin/{bkt}"])
        if qi.get("quota") != quota:
            rc_must(
                ["bucket", "quota", "set", f"admin/{bkt}", str(quota)],
                "rc bucket quota set failed",
            )
            changed = True

        _, bp = rc_json(["bucket", "anonymous", "get-json", f"admin/{bkt}"])
        if bp.get("Statement") != pols["bucket"]["Statement"]:
            rc_must(
                [
                    "bucket",
                    "anonymous",
                    "set-json",
                    str(policy_dir / "bucket.json"),
                    f"admin/{bkt}",
                ],
                "rc bucket policy set failed",
            )
            changed = True

        roles = (
            ("writer", str(cfg["local_access_key"]), str(cfg["local_secret_key"])),
            ("operator", str(cfg["operator_access_key"]), str(cfg["operator_secret_key"])),
        )
        for role, ak, sk in roles:
            pname = f"infra3-{role}"
            _, pi = rc_json(["admin", "policy", "info", "--json", "admin", pname])
            cur_stmt = ((pi.get("policy") or {}).get("policy") or {}).get("Statement")
            if cur_stmt != pols[role]["Statement"]:
                rc_must(
                    ["admin", "policy", "create", "admin", pname, str(policy_dir / f"{role}.json")],
                    f"rc policy create failed: {pname}",
                )
                changed = True
            _, ui = rc_json(["admin", "user", "info", "--json", "admin", ak])
            if ui.get("accessKey") != ak:
                # Never re-run user add on an existing user; RustFS 1.1.0 resets its policies.
                rc_must(["admin", "user", "add", "admin", ak, sk], f"rc user add failed: {ak}")
                changed = True
            if pname not in (ui.get("policies") or []):
                rc_must(
                    ["admin", "policy", "attach", "admin", pname, "--user", ak],
                    f"rc policy attach failed: {pname}",
                )
                changed = True
    return changed


def _setup(a: argparse.Namespace) -> int:
    cfg = _load_cfg(a.config)
    ver = str(cfg.get("rustfs_version", "1.1.0"))
    pin = str(cfg.get("rustfs_sha256", "")).lower()
    rc_pin = str(cfg.get("rc_sha256", "")).lower()
    days = int(cfg.get("lock_days", MIN_LOCK_DAYS))
    port = int(cfg.get("rustfs_port", 9000))
    quota = int(cfg.get("quota_bytes", QUOTA_DEFAULT))
    host = str(cfg.get("bind_host", "127.0.0.1"))
    data_dir = str(cfg.get("data_dir", "/srv/storage"))
    bkt = str(cfg["local_bucket"])
    if ver != "1.1.0" or (pin and not HEX_RE.match(pin)) or (rc_pin and not HEX_RE.match(rc_pin)):
        _die("invalid rustfs/rc version or sha256 pin", 2)
    if days < MIN_LOCK_DAYS or quota <= 0:
        _die("lock_days must be >= 3 and quota_bytes > 0", 2)
    if host not in ("127.0.0.1", "::1") or "docker" in data_dir.lower():
        _die("bind_host must be loopback and data_dir outside Docker", 2)

    res = [f"arn:aws:s3:::{bkt}", f"arn:aws:s3:::{bkt}/*"]
    deny_delete = {
        "Effect": "Deny",
        "Action": ["s3:DeleteBucket", "s3:ForceDeleteBucket"],
        "Resource": res,
    }
    pols: dict[str, dict[str, Any]] = {
        "bucket": {
            "Version": "2012-10-17",
            "Statement": [{**deny_delete, "Principal": {"AWS": ["*"]}}],
        },
        "writer": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket"],
                    "Resource": res,
                }
            ],
        },
        "operator": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": [
                        "s3:GetObject",
                        "s3:ListBucket",
                        "s3:GetBucketObjectLockConfiguration",
                        "s3:ListBucketVersions",
                    ],
                    "Resource": res,
                },
                deny_delete,
            ],
        },
    }
    inst = str(cfg.get("install_path", "/usr/local/bin/rustfs"))
    rc_dst = str(cfg.get("rc_bin", "/usr/local/bin/rc"))
    sinst = str(cfg.get("script_install_path", "/usr/local/sbin/storage_backup.py"))
    env_file = str(cfg.get("env_file", "/etc/infra3/rustfs-storage.env"))
    job_cfg = str(cfg.get("job_config_path", "/etc/infra3/storage-backup.json"))
    cgroup_lines = "MemoryHigh=384M\nMemoryMax=512M\nMemorySwapMax=0\nOOMScoreAdjust=500\n"
    units = {
        "rustfs-storage.service": (
            "[Unit]\n"
            "Description=RustFS hot backup store\n"
            "[Service]\n"
            f"EnvironmentFile={env_file}\n"
            f"ExecStart={inst} --address {host}:{port} {data_dir}\n"
            f"{cgroup_lines}"
            "CPUWeight=25\n"
            "IOWeight=25\n"
            "Nice=10\n"
            "Restart=on-failure\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        ),
        "infra3-storage-backup.service": (
            "[Unit]\n"
            "Description=Infra3 daily backup package\n"
            "[Service]\n"
            "Type=oneshot\n"
            f"ExecStart=/usr/bin/python3 {sinst} daily-run --config {job_cfg}\n"
            f"{cgroup_lines}"
            "CPUWeight=20\n"
            "IOWeight=20\n"
            "Nice=15\n"
            "IOSchedulingClass=idle\n"
            "TimeoutStartSec=1h\n"
        ),
        "infra3-storage-backup.timer": (
            "[Unit]\n"
            "Description=Daily backup\n"
            "[Timer]\n"
            "OnCalendar=daily\n"
            "Persistent=true\n"
            "[Install]\n"
            "WantedBy=timers.target\n"
        ),
    }
    if a.dry_run:
        print(
            json.dumps(
                {
                    "ok": True,
                    "dry_run": True,
                    "changed": False,
                    "bucket": bkt,
                    "lock_days": days,
                    "quota_bytes": quota,
                    "units": units,
                },
                indent=2,
            )
        )
        return 0

    changed = False
    if not a.bootstrap_only:
        for src_key, dst_path, expect_sha in (
            ("rustfs_binary_src", inst, pin),
            ("rc_binary_src", rc_dst, rc_pin),
        ):
            src_val = cfg.get(src_key)
            if src_val:
                src_p = Path(str(src_val))
                if expect_sha and _sha_file(src_p) != expect_sha:
                    _die(f"binary sha256 mismatch: {src_p}")
                changed = _write(Path(dst_path), src_p.read_bytes(), 0o700) or changed
        changed = _write(Path(sinst), Path(__file__).resolve().read_bytes(), 0o700) or changed
        env_txt = (
            f"RUSTFS_ACCESS_KEY={cfg['root_access_key']}\n"
            f"RUSTFS_SECRET_KEY={cfg['root_secret_key']}\n"
        )
        changed = _write(Path(env_file), env_txt, 0o600) or changed
        job_doc = {k: v for k, v in cfg.items() if k not in ("root_access_key", "root_secret_key")}
        changed = _write_json(Path(job_cfg), job_doc, 0o600) or changed
        unit_dir = Path(cfg.get("unit_dir", "/etc/systemd/system"))
        unit_changed = False
        for name, text in units.items():
            unit_changed = _write(unit_dir / name, text, 0o644) or unit_changed
        changed = changed or unit_changed
        if cfg.get("enable_systemd", True):
            if unit_changed and _sh(["systemctl", "daemon-reload"]).returncode != 0:
                _die("systemctl daemon-reload failed")
            for unit in ("rustfs-storage.service", "infra3-storage-backup.timer"):
                need = _sh(["systemctl", "is-enabled", "--quiet", unit]).returncode != 0
                if unit.endswith(".service"):
                    need = need or _sh(["systemctl", "is-active", "--quiet", unit]).returncode != 0
                if need:
                    if _sh(["systemctl", "enable", "--now", unit]).returncode != 0:
                        _die(f"systemctl enable --now failed: {unit}")
                    changed = True

    for _ in range(60):
        try:
            with urlopen(f"http://{host}:{port}/health/ready", timeout=2) as resp:
                if 200 <= resp.status < 300:
                    break
        except URLError:
            time.sleep(0.5)
    else:
        _die("rustfs did not become ready")

    changed = _bootstrap_store(cfg, bkt, days, quota, pols) or changed
    print(
        json.dumps(
            {
                "ok": True,
                "changed": changed,
                "bucket": bkt,
                "lock_days": days,
                "quota_bytes": quota,
            },
            indent=2,
        )
    )
    return 0


def _daily(a: argparse.Namespace) -> int:
    cfg = _load_cfg(a.config)
    pub = str(cfg.get("age_pubkey", ""))
    if not AGE_RE.match(pub):
        _die("valid age_pubkey required", 2)
    now = (_parse_iso(str(cfg["now_utc"])) if cfg.get("now_utc") else None) or datetime.now(UTC)
    ts = now.strftime("%Y%m%dT%H%M%SZ")
    iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    state_path = Path(cfg.get("state_file", "/var/lib/infra3/storage-backup-state.json"))
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.is_file() else {}
    prev_sources = state.get("sources", {})
    prev_pkg = state.get("packaged", {})
    stale_h = float(cfg.get("stale_hours", STALE_HOURS))
    local_bkt = str(cfg["local_bucket"])
    owner_bkt = str(cfg["owner_r2_bucket"])
    quota = int(cfg.get("quota_bytes", QUOTA_DEFAULT))
    min_free = int(cfg.get("min_free_bytes", MIN_FREE_DEFAULT))
    free_b = shutil.disk_usage(str(cfg.get("data_dir", "/"))).free

    with tempfile.TemporaryDirectory() as tds:
        td = Path(tds)
        stage = td / "stage"
        stage.mkdir()
        sections: dict[str, dict[str, str]] = {
            "LOCAL": _s3_sec(
                str(cfg["local_endpoint"]),
                str(cfg["local_access_key"]),
                str(cfg["local_secret_key"]),
            ),
            "OWNER": _s3_sec(
                str(cfg["owner_r2_endpoint"]),
                str(cfg["owner_r2_access_key"]),
                str(cfg["owner_r2_secret_key"]),
                provider="Cloudflare",
            ),
        }
        tok_raw = cfg.get("drive_token_json", "")
        root_id = str(cfg.get("drive_root_folder_id", "")).strip()
        if isinstance(tok_raw, dict):
            tok_str = json.dumps(tok_raw, separators=(",", ":"))
        else:
            raw_s = str(tok_raw).strip()
            try:
                tok_str = json.dumps(json.loads(raw_s), separators=(",", ":")) if raw_s else ""
            except ValueError:
                tok_str = raw_s
        if tok_str and root_id:
            sections["gdrive"] = {
                "type": "drive",
                "scope": "drive.file",
                "root_folder_id": root_id,
                "token": tok_str,
            }
        env = _rc_conf(td, sections)

        sz_proc = _sh(["rclone", "size", "--json", f"LOCAL:{local_bkt}"], env)
        try:
            used_b = (
                int(json.loads(sz_proc.stdout or b"{}").get("bytes", 0))
                if sz_proc.returncode == 0
                else 0
            )
        except ValueError:
            used_b = 0
        disk_refused = free_b < min_free or used_b >= quota
        errs: list[str] = ["disk_guard_refused"] if disk_refused else []
        alerts: list[str] = []
        manifest: list[dict[str, Any]] = []
        next_sources = dict(prev_sources)
        next_pkg = dict(prev_pkg)
        day_bytes = 0

        def record(nm: str, rel: str, fp: Path, rkey: str, mod_utc: str, max_h: float) -> str:
            sha = _sha_file(fp)
            old = prev_pkg.get(nm, {})
            if old.get("remote_key") == rkey and old.get("copy_utc"):
                copy_utc = str(old["copy_utc"])
            else:
                copy_utc = mod_utc or iso
            age_h = round(max(0.0, (now - (_parse_iso(copy_utc) or now)).total_seconds() / 3600), 2)
            stale = age_h >= max_h
            if stale:
                alerts.append(f"stale_source:{nm}:{age_h}h")
            next_pkg[nm] = {"sha256": sha, "remote_key": rkey, "copy_utc": copy_utc}
            manifest.append(
                {
                    "source": nm,
                    "path": rel,
                    "size": fp.stat().st_size,
                    "sha256": sha,
                    "copy_utc": copy_utc,
                    "age_hours": age_h,
                    "stale": stale,
                }
            )
            return sha

        for src in cfg.get("sources", []):
            nm = str(src["name"])
            out = stage / "ssh" / f"{nm}.tar.age"
            res = _sh(
                [
                    "ssh",
                    "-i",
                    str(src["ssh_key"]),
                    "-o",
                    "BatchMode=yes",
                    "--",
                    f"{src['user']}@{src['host']}",
                    "export",
                ]
            )
            if res.returncode == 0 and res.stdout:
                _write(out, res.stdout, 0o600)
                rkey = f"{nm}/{ts}.tar.age"
                if not disk_refused:
                    err = _put(out, f"LOCAL:{local_bkt}/{rkey}", env)
                    if err:
                        errs.append(err)
                day_bytes += len(res.stdout)
                sha = record(nm, f"ssh/{nm}.tar.age", out, rkey, iso, stale_h)
                next_sources[nm] = {"bytes": len(res.stdout), "sha256": sha}
            else:
                prev_bytes = int(prev_sources.get(nm, {}).get("bytes", 0))
                if res.returncode != 0:
                    tag = f"ssh_rc_{res.returncode}"
                elif prev_bytes > 0:
                    tag = "source_dropped_to_zero"
                else:
                    tag = "source_empty"
                errs.append(f"{tag}:{nm}")
                ls = _sh(["rclone", "lsjson", "--files-only", f"LOCAL:{local_bkt}/{nm}/"], env)
                rows = json.loads(ls.stdout or b"[]") if ls.returncode == 0 else []
                if rows:
                    newest = max(
                        rows, key=lambda x: (str(x.get("ModTime", "")), str(x.get("Path", "")))
                    )
                    out.parent.mkdir(parents=True, exist_ok=True)
                    rkey = f"{nm}/{newest['Path']}"
                    cp = _sh(["rclone", "copyto", f"LOCAL:{local_bkt}/{rkey}", str(out)], env)
                    if cp.returncode == 0 and out.is_file() and out.stat().st_size > 0:
                        record(
                            nm,
                            f"ssh/{nm}.tar.age",
                            out,
                            rkey,
                            str(newest.get("ModTime", "")),
                            stale_h,
                        )

        repo = cfg.get("repo_path")
        default_req = [*_declared_tfstate(repo), "d1-ledger", "openbao"]
        req_owner = set(cfg.get("required_owner_sources") or default_req)
        if cfg.get("require_1password"):
            req_owner.add("1password")
        prefixes = tuple(str(x).strip("/") for x in cfg.get("owner_prefixes", OWNER_PREFIXES))
        grouped: dict[str, tuple[str, str, int]] = {}
        ol = _sh(["rclone", "lsjson", "-R", "--files-only", f"OWNER:{owner_bkt}/"], env)
        if ol.returncode != 0:
            errs.append(f"owner_list_rc_{ol.returncode}")
        else:
            for row in json.loads(ol.stdout or b"[]"):
                rel = str(row.get("Path", "")).lstrip("/")
                parts = rel.split("/")
                if not rel or "keep" in parts or parts[0] not in prefixes:
                    continue
                if parts[0] == "tfstate" and len(parts) >= 3:
                    grp = "/".join(parts[:-1])
                else:
                    grp = parts[0]
                cand = (str(row.get("ModTime", "")), rel, int(row.get("Size", 0)))
                if grp not in grouped or cand[:2] > grouped[grp][:2]:
                    grouped[grp] = cand
        for missing in sorted(req_owner - set(grouped)):
            errs.append(f"missing_owner_source:{missing}")
        owner_root = (stage / "owner").resolve()
        for grp, (mod_utc, rel, sz) in sorted(grouped.items()):
            dst = (stage / "owner" / rel).resolve()
            if sz <= 0 or not dst.is_relative_to(owner_root):
                errs.append(f"owner_bad_object:{grp}")
                continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            cp = _sh(["rclone", "copyto", f"OWNER:{owner_bkt}/{rel}", str(dst)], env)
            if cp.returncode == 0 and dst.is_file() and dst.stat().st_size > 0:
                limit_h = OP_STALE_HOURS if grp == "1password" else stale_h
                record(grp, f"owner/{rel}", dst, rel, mod_utc, limit_h)
            else:
                errs.append(f"owner_fetch_failed:{grp}")

        if repo:
            bp = stage / "git-bundle" / "repo.bundle"
            bp.parent.mkdir(parents=True, exist_ok=True)
            gb = _sh(["git", "-C", str(repo), "bundle", "create", str(bp), "--all"])
            if gb.returncode == 0 and bp.is_file() and bp.stat().st_size > 0:
                record("git-bundle", "git-bundle/repo.bundle", bp, f"bundle/{ts}", iso, stale_h)
            else:
                errs.append("git_bundle_failed")

        disk_alert = (3 * day_bytes) > 0.70 * min(free_b, quota)
        if disk_alert:
            alerts.append("disk_projection_over_70pct")
        if not manifest:
            errs.append("empty_backup_collected_nothing")
        else:
            _write_json(stage / "package-manifest.json", {"created_utc": iso, "sources": manifest})
            tar_path = td / "pkg.tar"
            pkg_path = td / f"package-{ts}.tar.age"
            with tarfile.open(tar_path, "w") as tf:
                for item in sorted(p for p in stage.rglob("*") if p.is_file()):
                    tf.add(item, arcname=item.relative_to(stage).as_posix())
            if _sh(["age", "-r", pub, "-o", str(pkg_path), str(tar_path)]).returncode != 0:
                errs.append("age_enc_fail")
            else:
                g_err = (
                    _put(pkg_path, f"gdrive:keep/{pkg_path.name}", env)
                    if "gdrive" in sections
                    else "missing_drive_config"
                )
                o_err = _put(pkg_path, f"OWNER:{owner_bkt}/keep/{pkg_path.name}", env)
                errs.extend(e for e in (g_err, o_err) if e)

    _write_json(
        state_path,
        {
            "sources": next_sources,
            "packaged": next_pkg,
            "bytes_per_day": day_bytes,
            "updated_utc": iso,
        },
    )
    summary = {
        "bytes_per_day": day_bytes,
        "disk_alert": disk_alert,
        "alerts": alerts,
        "errors": errs,
        "ages": {entry["source"]: entry["age_hours"] for entry in manifest},
    }
    url = str(cfg.get("watchdog_url", "")).rstrip("/")
    tok = str(cfg.get("heartbeat_token", ""))
    if url and tok:
        hb = {
            "schema": 2,
            "environment": str(cfg.get("environment", "production")),
            "name": str(cfg.get("heartbeat_name", "storage-backup")),
            "ok": not errs and not alerts,
            "detail": (",".join(errs + alerts) or "ok")[:300],
            "summary": summary,
        }
        req = Request(
            f"{url}/heartbeat",
            data=json.dumps(hb).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
        )
        try:
            with urlopen(req, timeout=15) as resp:
                if not (200 <= resp.status < 300):
                    errs.append(f"hb_{resp.status}")
        except OSError:
            errs.append("heartbeat_unreachable")
    print(json.dumps({"ok": not errs, **summary}, indent=2))
    return 1 if errs else 0


def _parse_pg_counts(text: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for line in text.splitlines():
        if ":" in line:
            table, val = line.split(":", 1)
            counts[table] = int(val)
    return counts


def _restore_pg(
    sql_file: Path,
    ctr: str,
    user: str,
    db: str,
    *,
    create_db: bool,
    expected_total: int | None,
) -> dict[str, int]:
    if create_db:
        exists_q = f"SELECT 1 FROM pg_database WHERE datname='{db}';"
        ex = _sh(["docker", "exec", ctr, "psql", "-U", user, "-d", "postgres", "-Atc", exists_q])
        if ex.returncode != 0 or ex.stdout.decode("utf-8").strip() == "1":
            _die(f"refusing restore into existing or unreachable pg db: {db}")
        cr = _sh(["docker", "exec", ctr, "createdb", "-U", user, db])
        if cr.returncode != 0:
            _die(f"failed creating restore pg db: {db}")
    else:
        q_tables = "SELECT count(*) FROM information_schema.tables WHERE table_schema='public';"
        chk = _sh(["docker", "exec", ctr, "psql", "-U", user, "-d", db, "-Atc", q_tables])
        if chk.returncode != 0 or chk.stdout.decode("utf-8").strip() != "0":
            _die(f"refusing restore into non-empty or unreachable pg db: {db}")
    load = _sh(
        ["docker", "exec", "-i", ctr, "psql", "-v", "ON_ERROR_STOP=1", "-U", user, "-d", db],
        inp=sql_file.read_bytes(),
    )
    if load.returncode != 0:
        _die(f"pg restore failed for {sql_file.parent.name}")
    res = _sh(["docker", "exec", ctr, "psql", "-U", user, "-d", db, "-Atc", PG_COUNTS_SQL])
    if res.returncode != 0:
        _die(f"pg row count query failed for {db}")
    got = _parse_pg_counts(res.stdout.decode("utf-8"))
    counts_file = sql_file.parent / "postgres_counts.txt"
    if counts_file.is_file():
        want = _parse_pg_counts(counts_file.read_text(encoding="utf-8"))
        if got != want:
            _die(f"pg row count mismatch for {sql_file.parent.name}: {got} != {want}")
    if expected_total is not None and sum(got.values()) != expected_total:
        _die(f"pg total_rows mismatch for {sql_file.parent.name}")
    return got


def _restore_ssh_source(
    a: argparse.Namespace,
    td: Path,
    root: Path,
    src_name: str,
    fp: Path,
    renv: dict[str, str],
    det: dict[str, Any],
) -> None:
    iz = td / f"{src_name}.zst"
    it = td / f"{src_name}.tar"
    if _sh(["age", "-d", "-i", a.identity, "-o", str(iz), str(fp)]).returncode != 0:
        _die(f"inner decrypt failed: {src_name}")
    if _sh(["zstd", "-d", "-q", "-o", str(it), str(iz)]).returncode != 0:
        _die(f"inner decompress failed: {src_name}")
    ud = root / "unpacked" / src_name
    _untar(it, ud)
    ud_root = ud.resolve()
    prod_man_path = ud / "manifest.json"
    prod_man: dict[str, Any] = (
        json.loads(prod_man_path.read_text(encoding="utf-8")) if prod_man_path.is_file() else {}
    )
    dbs_meta = prod_man.get("databases") or {}
    for cname, meta in sorted(dbs_meta.items()):
        sql_cand = (ud / "postgres" / cname / "postgres.sql").resolve()
        if not sql_cand.is_relative_to(ud_root) or not sql_cand.is_file():
            sql_cand = (ud / "databases" / cname / "postgres.sql").resolve()
        if not sql_cand.is_relative_to(ud_root) or not sql_cand.is_file():
            _die(f"missing postgres dump for {cname}")
        if meta.get("sha256") and _sha_file(sql_cand) != meta["sha256"]:
            _die(f"postgres dump sha256 mismatch: {cname}")
    for rname, meta in sorted((prod_man.get("redis") or {}).items()):
        rdb_cand = (ud / "redis" / rname / "dump.rdb").resolve()
        if not rdb_cand.is_relative_to(ud_root) or not rdb_cand.is_file():
            _die(f"missing redis dump for {rname}")
        if meta.get("sha256") and _sha_file(rdb_cand) != meta["sha256"]:
            _die(f"redis dump sha256 mismatch: {rname}")

    sql_files = sorted([*ud.glob("postgres/*/postgres.sql"), *ud.glob("databases/*/postgres.sql")])
    if a.pg_container and sql_files:
        db_counts: dict[str, dict[str, int]] = {}
        multi = len(sql_files) > 1
        for sf in sql_files:
            cname = sf.parent.name
            safe_cname = re.sub(r"[^a-z0-9_]", "_", cname.lower())
            target_db = f"{a.pg_db}_{safe_cname}" if multi else a.pg_db
            meta = dbs_meta.get(cname) or {}
            exp_total = int(meta["total_rows"]) if "total_rows" in meta else None
            db_counts[cname] = _restore_pg(
                sf,
                a.pg_container,
                a.pg_user,
                target_db,
                create_db=multi,
                expected_total=exp_total,
            )
        det["db_row_counts"] = db_counts

    buckets_dir = ud / "buckets"
    if renv and buckets_dir.is_dir():
        obj_counts: dict[str, int] = {}
        exp_counts = prod_man.get("object_counts") or {}
        for bd in sorted(p for p in buckets_dir.iterdir() if p.is_dir()):
            rb = f"{a.s3_restore_bucket_prefix}{bd.name}"
            ls = _sh(["rclone", "lsjson", "-R", "--files-only", f"RST:{rb}"], renv)
            if ls.returncode == 0 and json.loads(ls.stdout or b"[]"):
                _die(f"refusing restore into non-empty bucket: {rb}")
            if _sh(["rclone", "mkdir", f"RST:{rb}"], renv).returncode != 0:
                _die(f"failed creating restore bucket: {rb}")
            files = sorted(p for p in bd.rglob("*") if p.is_file())
            for f in files:
                err = _put(f, f"RST:{rb}/{f.relative_to(bd).as_posix()}", renv)
                if err:
                    _die(err)
            if bd.name in exp_counts and len(files) != int(exp_counts[bd.name]):
                _die(f"bucket object count mismatch: {bd.name}")
            obj_counts[bd.name] = len(files)
        det["bucket_object_counts"] = obj_counts


def _restore(a: argparse.Namespace) -> int:
    tgt = Path(a.target_dir)
    if tgt.exists() and (tgt.is_symlink() or not tgt.is_dir() or any(tgt.iterdir())):
        _die("target-dir invalid or not empty", 2)
    if not DATE_RE.match(str(a.date)):
        _die("invalid --date", 2)
    existed = tgt.exists()
    tgt.mkdir(parents=True, exist_ok=True)
    root = tgt.resolve()
    try:
        with tempfile.TemporaryDirectory() as tds:
            td = Path(tds)
            if a.package:
                pkg = Path(a.package)
            elif a.ssh_src and not str(a.ssh_src).startswith("-"):
                res = _sh(["ssh", "-o", "BatchMode=yes", "--", a.ssh_src, f"export {a.date}"])
                if res.returncode != 0 or not res.stdout:
                    _die("ssh package fetch failed")
                pkg = td / "pkg.tar.age"
                _write(pkg, res.stdout, 0o600)
            else:
                _die("valid --package or --ssh-src required", 2)
            tar_path = td / "pkg.tar"
            if _sh(["age", "-d", "-i", a.identity, "-o", str(tar_path), str(pkg)]).returncode != 0:
                _die("outer age decrypt failed")
            _untar(tar_path, root)
            man = json.loads((root / "package-manifest.json").read_text(encoding="utf-8"))
            renv = (
                _rc_conf(
                    td,
                    {
                        "RST": _s3_sec(
                            a.s3_restore_endpoint,
                            a.s3_restore_ak,
                            a.s3_restore_sk,
                            no_check_bucket=False,
                        )
                    },
                )
                if a.s3_restore_endpoint
                else {}
            )
            verified: list[dict[str, Any]] = []
            for entry in man.get("sources", []):
                rel = str(entry["path"])
                fp = (root / rel).resolve()
                if (
                    not fp.is_relative_to(root)
                    or not fp.is_file()
                    or _sha_file(fp) != entry["sha256"]
                ):
                    _die(f"checksum mismatch:{entry.get('source')}")
                det: dict[str, Any] = {
                    "source": entry["source"],
                    "size": fp.stat().st_size,
                    "sha256": entry["sha256"],
                    "copy_utc": entry.get("copy_utc", ""),
                    "verified": True,
                }
                if rel.startswith("ssh/") and rel.endswith(".tar.age"):
                    _restore_ssh_source(a, td, root, str(entry["source"]), fp, renv, det)
                elif rel.startswith("owner/openbao/") and rel.endswith(".snap.age"):
                    snap_out = td / "bao.snap"
                    if (
                        _sh(
                            ["age", "-d", "-i", a.identity, "-o", str(snap_out), str(fp)]
                        ).returncode
                        != 0
                    ):
                        _die("openbao decrypt failed")
                    su = td / "bao_unpack"
                    _untar(snap_out, su)
                    if not (su / "SHA256SUMS.sealed").is_file():
                        _die("openbao snapshot missing SHA256SUMS.sealed")
                    if _sh(["sha256sum", "-c", "SHA256SUMS"], cwd=su).returncode != 0:
                        _die("openbao SHA256SUMS check failed")
                    idx = int(
                        json.loads((su / "meta.json").read_text(encoding="utf-8")).get("index", 0)
                    )
                    if idx <= 0:
                        _die("openbao meta index <= 0")
                    det["raft_index"] = idx
                elif rel.startswith("owner/tfstate/"):
                    if not _is_enc_tfstate(fp.read_bytes()):
                        _die(f"tfstate not encrypted envelope: {rel}")
                    det["tfstate_encrypted"] = True
                elif rel.startswith("owner/d1-ledger/") and rel.endswith(".sql.gz"):
                    db_path = root / "unpacked" / "d1-ledger.sqlite3"
                    db_path.parent.mkdir(parents=True, exist_ok=True)
                    with sqlite3.connect(db_path) as con:
                        con.executescript(gzip.decompress(fp.read_bytes()).decode("utf-8"))
                        det["d1_rows"] = {
                            tbl: con.execute(f"SELECT count(*) FROM {tbl}").fetchone()[0]
                            for tbl in ("sla_hourly", "schedules")
                        }
                elif rel == "git-bundle/repo.bundle":
                    bare = td / "bare.git"
                    if (
                        _sh(["git", "init", "--bare", "-q", str(bare)]).returncode != 0
                        or _sh(["git", "-C", str(bare), "bundle", "verify", str(fp)]).returncode
                        != 0
                    ):
                        _die("git bundle verify failed")
                    det["git_bundle_verified"] = True
                verified.append(det)
        report = {
            "ok": True,
            "copy_date": man.get("created_utc", ""),
            "sha256": _sha_file(pkg),
            "counts": {"sources": len(verified), "verified": len(verified)},
            "sources": verified,
        }
        _write_json(Path(a.report), report)
        print(json.dumps(report, indent=2))
        return 0
    except SystemExit:
        if not existed:
            shutil.rmtree(root, ignore_errors=True)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("setup")
    sp.add_argument("--config", required=True)
    sp.add_argument("--bootstrap-only", action="store_true")
    sp.add_argument("--dry-run", action="store_true")

    dp = sub.add_parser("daily-run")
    dp.add_argument("--config", required=True)

    rp = sub.add_parser("restore")
    rp.add_argument("--date", default="latest")
    for flag in (
        "--package",
        "--ssh-src",
        "--pg-container",
        "--s3-restore-endpoint",
        "--s3-restore-ak",
        "--s3-restore-sk",
    ):
        rp.add_argument(flag)
    rp.add_argument("--pg-user", default="postgres")
    rp.add_argument("--pg-db", default="postgres")
    rp.add_argument("--s3-restore-bucket-prefix", default="restored-")
    for flag in ("--identity", "--target-dir", "--report"):
        rp.add_argument(flag, required=True)

    args = parser.parse_args(argv)
    return {"setup": _setup, "daily-run": _daily, "restore": _restore}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
