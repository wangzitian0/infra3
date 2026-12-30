#!/usr/bin/env python3
"""Pull-based encrypted storage backup, 1Password export, and restore CLI (#361, #295)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
from base64 import b64encode
from datetime import UTC, datetime
from pathlib import Path
from subprocess import run
from typing import Any
from urllib.request import Request, urlopen

AGE_RE, HEX_RE, DATE_RE = re.compile(r"^age1[0-9a-z]+$"), re.compile(r"^[0-9a-f]{64}$"), re.compile(r"^(?:latest|\d{4}-\d{2}-\d{2})$")  # noqa: E501
OWNER_PFXS, MAX_OP, MIN_LOCK, STALE_H = ("tfstate", "d1-ledger", "openbao", "1password"), 150, 3, 27
def _die(msg: str, code: int = 1) -> None: print(f"ERROR: {msg}", file=sys.stderr); raise SystemExit(code)  # noqa: E501,E701,E702
def _run(cmd: list[str], env: dict[str, str] | None = None, inp: bytes | None = None) -> Any: return run(cmd, env=env, input=inp, capture_output=True, timeout=120)  # noqa: E501,E704
def _sha(p: Path) -> str: return hashlib.sha256(p.read_bytes()).hexdigest()  # noqa: E704
def _wj(p: Path, obj: Any) -> None: p.parent.mkdir(parents=True, exist_ok=True); t = p.with_suffix(p.suffix + ".tmp"); t.write_text(json.dumps(obj, indent=2) + "\n", "utf-8"); os.replace(t, p)  # noqa: E501,E702,E704
def _iso(s: str) -> datetime | None:
    try: d = datetime.fromisoformat(s.replace("Z", "+00:00"))  # noqa: E701
    except ValueError: return None  # noqa: E701
    return d.replace(tzinfo=UTC) if d.tzinfo is None else d.astimezone(UTC)
def _cfg(path: str) -> dict[str, Any]:
    if not isinstance((c := json.loads(Path(path).read_text("utf-8"))), dict): _die("config must be a JSON object", 2)  # noqa: E501,E701
    if any("AGE-SECRET-KEY-" in v or k in ("AGE_SECRET_KEY", "AGE_IDENTITY") for k, v in os.environ.items()) or "AGE-SECRET-KEY-" in json.dumps(c): _die("forbidden age private key in env or config", 2)  # noqa: E501,E701
    return c
def _rc(n: str, c: dict[str, Any], p: str, prov: str) -> dict[str, str]:
    k = f"RCLONE_CONFIG_{n}_"
    return {**os.environ, f"{k}TYPE": "s3", f"{k}PROVIDER": prov, f"{k}NO_CHECK_BUCKET": "true", f"{k}ENDPOINT": str(c[f"{p}endpoint"]).rstrip("/"), f"{k}ACCESS_KEY_ID": str(c[f"{p}access_key"]), f"{k}SECRET_ACCESS_KEY": str(c[f"{p}secret_key"])}  # noqa: E501
def _put(src: Path, dst: str, env: dict[str, str] | None = None, ca: tuple[str, ...] = ()) -> str:
    if (sz := src.stat().st_size) <= 0: return f"zero_bytes:{dst}"  # noqa: E701
    if (rc := _run(["rclone", *ca, "copyto", "--immutable", str(src), dst], env).returncode): return f"upload_rc_{rc}:{dst}"  # noqa: E501,E701
    ls = _run(["rclone", *ca, "lsjson", "--files-only", dst], env)
    try: rows = json.loads(ls.stdout or b"[]") if ls.returncode == 0 else []  # noqa: E701
    except ValueError: return f"readback_bad_json:{dst}"  # noqa: E701
    return "" if rows and int(rows[0].get("Size", -1)) == sz else f"readback_mismatch:{dst}"
def _drive_cfg(td: Path, c: dict[str, Any]) -> tuple[str, ...]:
    ts, rid = (json.dumps(t) if isinstance((t := c.get("drive_token_json", "")), dict) else str(t).strip()), str(c.get("drive_root_folder_id", "")).strip()  # noqa: E501
    if not (ts and rid): raise ValueError("drive_root_folder_id and drive_token_json required")  # noqa: E701
    cf = td / "rclone.conf"; os.close(os.open(cf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)); cf.write_text(f"[gdrive]\ntype=drive\nscope=drive.file\nroot_folder_id={rid}\ntoken={ts}\n"); return ("--config", str(cf))  # noqa: E501,E702
def _hb(c: dict[str, Any], ok: bool, detail: str, summ: dict[str, Any]) -> str:
    url, tok = str(c.get("watchdog_url", "")).rstrip("/"), str(c.get("heartbeat_token", ""))
    if not (url and tok): return ""  # noqa: E701
    body = {"schema": 2, "environment": str(c.get("environment", "production")),
            "name": str(c.get("heartbeat_name", "storage-backup")), "ok": ok, "detail": detail[:300], "summary": summ}  # noqa: E501
    req = Request(f"{url}/heartbeat", method="POST", data=json.dumps(body).encode(), headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})  # noqa: E501
    try:
        with urlopen(req, timeout=15) as r: return "" if 200 <= r.status < 300 else f"hb_{r.status}"  # noqa: E501,E701
    except OSError: return "heartbeat_unreachable"  # noqa: E701
def _setup(a: argparse.Namespace) -> int:
    c = _cfg(a.config)
    ver, pin = str(c.get("rustfs_version", "1.1.0")), str(c.get("rustfs_sha256", "")).lower()
    days, port = int(c.get("lock_days", MIN_LOCK)), int(c.get("rustfs_port", 9000))
    host, ddir, bkt = str(c.get("bind_host", "127.0.0.1")), str(c.get("data_dir", "/srv/storage")), str(c["local_bucket"])  # noqa: E501
    if ver != "1.1.0" or not HEX_RE.match(pin): _die("pin rustfs 1.1.0 + 64-hex sha256", 2)  # noqa: E701
    if days < MIN_LOCK: _die(f"lock_days must be >= {MIN_LOCK} (got {days})", 2)  # noqa: E701
    if host not in ("127.0.0.1", "::1") or "docker" in ddir.lower(): _die("bind_host loopback; data_dir outside Docker", 2)  # noqa: E501,E701
    res = [f"arn:aws:s3:::{bkt}", f"arn:aws:s3:::{bkt}/*"]
    deny = {"Effect": "Deny", "Action": ["s3:DeleteBucket", "s3:ForceDeleteBucket"], "Resource": res}  # noqa: E501
    pols = {"bucket": {"Version": "2012-10-17", "Statement": [{**deny, "Principal": "*"}]},
            "writer": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": res, "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket"]}]},  # noqa: E501
            "operator": {"Version": "2012-10-17", "Statement": [deny]}}
    units = {"rustfs-storage.service": f"[Unit]\nDescription=RustFS\n[Service]\nExecStart=/usr/local/bin/rustfs --address {host}:{port} {ddir}\nRestart=on-failure\n[Install]\nWantedBy=multi-user.target\n",  # noqa: E501
             "infra3-storage-backup.service": f"[Unit]\nDescription=Backup\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 /usr/local/sbin/storage_backup.py daily-run --config {a.config}\n",  # noqa: E501
             "infra3-storage-backup.timer": "[Unit]\nDescription=Daily backup\n[Timer]\nOnCalendar=daily\nPersistent=true\n[Install]\nWantedBy=timers.target\n"}  # noqa: E501
    if not a.dry_run:
        if sb := c.get("rustfs_binary_src"):
            if _sha(Path(sb)) != pin: _die("rustfs binary sha256 mismatch", 1)  # noqa: E701
            dst = Path(c.get("install_path", "/usr/local/bin/rustfs")); dst.parent.mkdir(parents=True, exist_ok=True); shutil.copy2(sb, dst); os.chmod(dst, 0o750)  # noqa: E501,E702
        ud, pd = Path(c.get("unit_dir", "/etc/systemd/system")), Path(c.get("policy_dir", "/etc/infra3/storage-policies")); ud.mkdir(parents=True, exist_ok=True)  # noqa: E501,E702
        for n, t in units.items(): (ud / n).write_text(t, "utf-8")  # noqa: E701
        for n, d in pols.items(): _wj(pd / f"{n}.json", d)  # noqa: E701
    print(json.dumps({"ok": True, "dry_run": a.dry_run, "rustfs_version": ver, "bucket": bkt, "endpoint": f"http://{host}:{port}", "data_dir": ddir, "policies": pols, "object_lock": {"mode": "COMPLIANCE", "days": days, "versioning": True}, "units": sorted(units)}, indent=2)); return 0  # noqa: E501,E702
def _owner_newest(bkt: str, env: dict[str, str], pfxs: tuple[str, ...]) -> list[tuple[str, str]]:
    if (r := _run(["rclone", "lsjson", "-R", "--files-only", f"OWNER:{bkt}/"], env)).returncode: raise RuntimeError(f"owner_list_rc_{r.returncode}")  # noqa: E501,E701
    grp: dict[str, tuple[str, str]] = {}
    for row in json.loads(r.stdout or b"[]"):
        rel, ps = (p := str(row.get("Path", "")).lstrip("/")), p.split("/")
        if not rel or "keep" in ps or ps[0] not in pfxs: continue  # noqa: E701
        g = "/".join(ps[:-1]) if ps[0] == "tfstate" and len(ps) >= 3 else ps[0]
        k = (str(row.get("ModTime", "")), rel)
        if g not in grp or k > grp[g]: grp[g] = k  # noqa: E701
    return [(g, v[1]) for g, v in sorted(grp.items())]
def _daily(a: argparse.Namespace) -> int:
    c = _cfg(a.config)
    if not AGE_RE.match(pub := str(c.get("age_pubkey", ""))): _die("valid age_pubkey required", 2)  # noqa: E501,E701
    now = (_iso(str(c["now_utc"])) if c.get("now_utc") else None) or datetime.now(UTC)
    ts, iso = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y-%m-%dT%H:%M:%SZ")
    sp = Path(c.get("state_file", "/var/lib/infra3/storage-backup-state.json"))
    st = json.loads(sp.read_text("utf-8")) if sp.is_file() else {}
    ps, pp, stale_h = st.get("sources", {}), st.get("packaged", {}), float(c.get("stale_hours", STALE_H))  # noqa: E501
    le, oe = _rc("LOCAL", c, "local_", "Other"), _rc("OWNER", c, "owner_r2_", "Cloudflare")
    lb, ob = str(c["local_bucket"]), str(c["owner_r2_bucket"])
    pfxs = tuple(str(x).strip("/") for x in c.get("owner_prefixes", OWNER_PFXS))
    errs, alerts, man, n_src, n_pkg, day_b = [], [], [], dict(ps), dict(pp), 0
    def add(nm: str, rel: str, fp: Path) -> str:
        sha, old = _sha(fp), pp.get(nm, {})
        f0 = str(old["first_packaged_utc"]) if old.get("sha256") == sha and old.get("first_packaged_utc") else iso  # noqa: E501
        age_h = round(max(0.0, (now - (_iso(f0) or now)).total_seconds() / 3600), 2)
        if (stale := age_h >= stale_h): alerts.append(f"stale_source:{nm}:{age_h}h")  # noqa: E701
        n_pkg[nm] = {"sha256": sha, "first_packaged_utc": f0}
        man.append({"source": nm, "path": rel, "size": fp.stat().st_size, "sha256": sha, "first_packaged_utc": f0, "age_hours": age_h, "stale": stale})  # noqa: E501
        return sha
    with tempfile.TemporaryDirectory() as tds:
        td, stg = Path(tds), Path(tds) / "stage"; stg.mkdir()  # noqa: E702
        for s in c.get("sources", []):
            nm, r = str(s["name"]), _run(["ssh", "-i", str(s["ssh_key"]), "-o", "BatchMode=yes", f"{s['user']}@{s['host']}", "export"])  # noqa: E501
            if r.returncode: errs.append(f"ssh_rc_{r.returncode}:{nm}"); continue  # noqa: E701,E702
            if not r.stdout: errs.append(f"{'source_dropped_to_zero' if int(ps.get(nm, {}).get('bytes', 0)) > 0 else 'source_empty'}:{nm}"); continue  # noqa: E501,E701,E702
            out = stg / "ssh" / f"{nm}.tar.age"; out.parent.mkdir(parents=True, exist_ok=True); out.write_bytes(r.stdout)  # noqa: E501,E702
            if e := _put(out, f"LOCAL:{lb}/{nm}/{ts}.tar.age", le): errs.append(e)  # noqa: E701
            day_b += len(r.stdout); n_src[nm] = {"bytes": len(r.stdout), "sha256": add(nm, f"ssh/{nm}.tar.age", out)}  # noqa: E501,E702
        if (disk_alert := (3 * day_b) > 0.70 * shutil.disk_usage(str(c.get("data_dir", "/"))).free): alerts.append("disk_projection_over_70pct")  # noqa: E501,E701
        try:
            for g, rel in _owner_newest(ob, oe, pfxs):
                dst = (stg / "owner" / rel).resolve()
                if not dst.is_relative_to((stg / "owner").resolve()): errs.append(f"owner_bad_path:{g}"); continue  # noqa: E501,E701,E702
                dst.parent.mkdir(parents=True, exist_ok=True)
                rc = _run(["rclone", "copyto", f"OWNER:{ob}/{rel}", str(dst)], oe).returncode
                add(g, f"owner/{rel}", dst) if rc == 0 and dst.stat().st_size > 0 else errs.append(f"owner_fetch_failed:{g}")  # noqa: E501
        except (RuntimeError, ValueError) as exc: errs.append(str(exc))  # noqa: E701
        if repo := c.get("repo_path"):
            bp = stg / "git-bundle" / "repo.bundle"; bp.parent.mkdir(parents=True, exist_ok=True)  # noqa: E702
            rc = _run(["git", "-C", str(repo), "bundle", "create", str(bp), "--all"]).returncode
            add("git-bundle", "git-bundle/repo.bundle", bp) if rc == 0 and bp.stat().st_size > 0 else errs.append("git_bundle_failed")  # noqa: E501
        _wj(stg / "package-manifest.json", {"created_utc": iso, "sources": man})
        tp, pkg = td / "pkg.tar", td / f"package-{ts}.tar.age"
        with tarfile.open(tp, "w") as tf:
            for it in sorted(stg.rglob("*")):
                if it.is_file(): tf.add(it, arcname=it.relative_to(stg).as_posix())  # noqa: E701
        if _run(["age", "-r", pub, "-o", str(pkg), str(tp)]).returncode: errs.append("age_enc_fail")  # noqa: E501,E701
        else:
            try: g_err = _put(pkg, f"gdrive:keep/{pkg.name}", ca=_drive_cfg(td, c))  # noqa: E701
            except ValueError as exc: g_err = str(exc)  # noqa: E701
            errs += [e for e in (g_err, _put(pkg, f"OWNER:{ob}/keep/{pkg.name}", oe)) if e]
    _wj(sp, {"sources": n_src, "packaged": n_pkg, "bytes_per_day": day_b, "updated_utc": iso})
    summ = {"bytes_per_day": day_b, "disk_alert": disk_alert, "alerts": alerts, "errors": errs, "ages": {e["source"]: e["age_hours"] for e in man}}  # noqa: E501
    if hb := _hb(c, not errs and not alerts, ",".join(errs + alerts) or "ok", summ): errs.append(hb)  # noqa: E501,E701
    print(json.dumps({"ok": not errs, **summ}, indent=2)); return 1 if errs else 0  # noqa: E702
def _export_op(a: argparse.Namespace) -> int:
    c, calls = _cfg(a.config), 0
    pub, vs = str(c.get("age_pubkey", "")), [str(v) for v in c.get("vaults", [])]
    if not AGE_RE.match(pub) or not vs: _die("age_pubkey and vaults required", 2)  # noqa: E701
    def op(*oa: str) -> bytes:
        nonlocal calls; calls += 1  # noqa: E702
        if calls > MAX_OP: _die(f"op call cap exceeded ({MAX_OP})", 1)  # noqa: E701
        if (r := _run(["op", *oa])).returncode: _die(f"op failed: {oa[0]}", 1)  # noqa: E701
        return r.stdout
    out_v, total = [], 0
    for vid in vs:
        items = []
        for sm in json.loads(op("item", "list", "--vault", vid, "--format", "json") or b"[]"):
            iid = str(sm["id"])
            it = json.loads(op("item", "get", iid, "--vault", vid, "--format", "json"))
            for fl in it.get("fields") or []:
                if (fl.get("type") in ("CONCEALED", "PASSWORD") or fl.get("purpose") == "PASSWORD") and fl.get("value") in (None, ""): _die(f"empty secret in {vid}/{iid}")  # noqa: E501,E701
            if it.get("category") == "DOCUMENT":
                it["document_b64"] = b64encode(op("document", "get", iid, "--vault", vid) or _die(f"empty doc {iid}")).decode("ascii")  # noqa: E501
            atts = {str(af.get("id") or af.get("name")): b64encode(op("read", str(af.get("reference") or f"op://{vid}/{iid}/{af.get('id') or af.get('name')}")) or _die(f"empty att {iid}")).decode("ascii") for af in it.get("files") or []}  # noqa: E501
            if atts: it["attachments_b64"] = atts  # noqa: E701
            items.append(it); total += 1  # noqa: E702
        out_v.append({"id": vid, "items": items})
    now = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    z = _run(["zstd", "-q", "-c"], inp=json.dumps({"exported_utc": now, "vaults": out_v}).encode())
    enc = _run(["age", "-r", pub], inp=z.stdout) if z.returncode == 0 else z
    if enc.returncode or not enc.stdout: _die("in-memory zstd|age failed", 1)  # noqa: E701
    oe, ob, key = _rc("OWNER", c, "owner_r2_", "Cloudflare"), str(c["owner_r2_bucket"]), f"1password/vaults-{now}.json.zst.age"  # noqa: E501
    with tempfile.TemporaryDirectory() as td:
        fp = Path(td) / "v.json.zst.age"; fp.write_bytes(enc.stdout); os.chmod(fp, 0o600)  # noqa: E702
        if err := _put(fp, f"OWNER:{ob}/{key}", oe): _die(err, 1)  # noqa: E701
    print(json.dumps({"ok": True, "key": key, "bytes": len(enc.stdout), "vaults": len(vs), "items": total, "op_calls": calls})); return 0  # noqa: E501,E702
def _restore(a: argparse.Namespace) -> int:
    if (tgt := Path(a.target_dir)).exists() and (tgt.is_symlink() or not tgt.is_dir() or any(tgt.iterdir())): _die("target-dir invalid or not empty", 2)  # noqa: E501,E701
    if not DATE_RE.match(str(a.date)): _die("invalid --date", 2)  # noqa: E701
    tgt.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tds:
        td = Path(tds)
        if a.package: pkg = Path(a.package)  # noqa: E701
        elif a.ssh_src:
            if str(a.ssh_src).startswith("-"): _die("invalid --ssh-src", 2)  # noqa: E701
            if (r := _run(["ssh", "-o", "BatchMode=yes", "--", a.ssh_src, f"export {a.date}"])).returncode or not r.stdout: _die("ssh package fetch failed")  # noqa: E501,E701
            pkg = td / "fetched.tar.age"; pkg.write_bytes(r.stdout)  # noqa: E702
        else: _die("--package or --ssh-src required", 2)  # noqa: E701
        if _run(["age", "-d", "-i", a.identity, "-o", str(tp := td / "pkg.tar"), str(pkg)]).returncode: _die("age decrypt failed")  # noqa: E501,E701
        root = tgt.resolve()
        with tarfile.open(tp, "r") as tf:
            for m in tf.getmembers():
                if m.issym() or m.islnk() or m.isdev() or m.isfifo() or not (d := (root / m.name).resolve()).is_relative_to(root): _die("unsafe tar member")  # noqa: E501,E701
                if m.isdir(): d.mkdir(parents=True, exist_ok=True)  # noqa: E701
                elif m.isfile() and (src := tf.extractfile(m)) is not None: d.parent.mkdir(parents=True, exist_ok=True); d.write_bytes(src.read())  # noqa: E501,E701,E702
        man, ver = json.loads((root / "package-manifest.json").read_text("utf-8")), []
        for e in man.get("sources", []):
            fp = (root / str(e["path"])).resolve()
            if not fp.is_relative_to(root) or not fp.is_file() or _sha(fp) != e["sha256"]: _die(f"checksum mismatch:{e.get('source')}")  # noqa: E501,E701
            ver.append({"source": e["source"], "size": fp.stat().st_size, "sha256": e["sha256"], "verified": True})  # noqa: E501
        rep = {"ok": True, "copy_date": man.get("created_utc", ""), "sha256": _sha(pkg), "counts": {"sources": len(ver), "verified": len(ver)}, "sources": ver}  # noqa: E501
        _wj(Path(a.report), rep); print(json.dumps(rep, indent=2)); return 0  # noqa: E702
def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(); sub = p.add_subparsers(dest="cmd", required=True)  # noqa: E702
    for n in ("setup", "daily-run", "export-1password"):
        sp = sub.add_parser(n); sp.add_argument("--config", required=True); sp.add_argument("--dry-run", action="store_true") if n == "setup" else None  # noqa: E501,E702
    rp = sub.add_parser("restore"); rp.add_argument("--date", default="latest"); [rp.add_argument(f) for f in ("--package", "--ssh-src")]; [rp.add_argument(f, required=True) for f in ("--identity", "--target-dir", "--report")]  # noqa: E501,E702
    return {"setup": _setup, "daily-run": _daily, "export-1password": _export_op, "restore": _restore}[(a := p.parse_args(argv)).cmd](a)  # noqa: E501
if __name__ == "__main__": raise SystemExit(main())  # noqa: E701
