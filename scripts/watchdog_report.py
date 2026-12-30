#!/usr/bin/env python3
"""Scheduled daily/weekly/monthly report and Worker watchdog audit (R-003, R-022)."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.availability_ledger import compute_ledger  # noqa: E402

ISSUE_TITLE = "[watchdog] Out-of-band watchdog or report delivery failure"

def _load_prod_hb_max_age_sec() -> int:
    try:
        rows = json.loads((REPO_ROOT / "services/watchdog/sources.json").read_text("utf-8"))
        for r in rows if isinstance(rows, list) else ():
            if isinstance(r, dict) and r.get("name") == "platform-alerting-probes":
                if (val := int(r["maxAgeSeconds"])) > 0:
                    return val
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return 180

MAX_WORKER_AGE_SEC, MAX_PROD_HB_AGE_SEC = 480, _load_prod_hb_max_age_sec()
PUBLIC_PROBLEM_CODES = (
    ("worker_unhealthy_or_stale", "worker_unhealthy_or_stale"),
    ("worker_api_error", "worker_unhealthy_or_stale"),
    ("missing_prod_probe_heartbeat", "missing_prod_probe_heartbeat"),
    ("prod_probe_heartbeat_stale", "prod_probe_heartbeat_stale"),
    ("prod_probe_heartbeat_unknown", "prod_probe_heartbeat_unknown"),
    ("prod_alert_pipeline_unhealthy", "prod_alert_pipeline_unhealthy"),
    ("active_alerts=", "active_watchdog_alerts_present"),
    ("report_delivery_failed", "report_delivery_failed"),
    ("scheduler_heartbeat_failed", "scheduler_heartbeat_failed"),
    ("governance_config_missing", "governance_config_missing"),
    ("governance_cannot_tell", "governance_probe_unreachable_or_denied"),
    ("governance_drift", "governance_policy_drift"), ("archive_failed", "archive_failed"))
KNOWN_GOVERNANCE_CHECKS = frozenset({
    "governance_config", "gh_governance", "gh_main_ruleset", "gh_owner_bypass",
    "gh_prod_env_lock", "gh_admin_switches", "gh_env_secrets_drift", "cf_governance_config",
    "cf_access_apps", "cf_r2_token_isolation", "gdrive_cold_backup_freshness",
    "owner_r2_bucket_lock", "owner_r2_archive_freshness"})
_GOV_CHECK_RE = re.compile(r"^governance_(?:drift|cannot_tell)\(([a-z0-9_]+):")
MAX_SLA_EXPORT_BYTES, DEFAULT_PREFIX_MAX_AGE_SEC = 51200, 172800
MIN_OWNER_BUCKET_LOCK_DAYS, DEFAULT_OWNER_R2_DAILY_AGE_SEC = 30, 48 * 3600
DEFAULT_OWNER_R2_EXTRA_SOURCES = (("openbao", 48 * 3600), ("1password", 8 * 86400))
DEFAULT_DRIVE_SUBFOLDER_AGES = (("host/", 172800), ("1password/", 691200), ("cloud/", 172800))
_PLAINTEXT_TFSTATE_KEYS = frozenset({"resources", "version", "outputs", "lineage"})
_SAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9._-]+")
_HCL_STRIP_RE = re.compile(r'("(?:\\.|[^"\\])*")|(/\*.*?\*/|(?://|#).*?$)', re.S | re.M)
_HCL_BACKEND_RE = re.compile(r'\bbackend\s+"s3"\s*\{')
_HCL_BUCKET_RE = re.compile(r'\bbucket\s*=\s*"([^"]+)"')
_HCL_KEY_RE = re.compile(r'\bkey\s*=\s*"([^"]+)"')
_DDL_SLA_HOURLY = ("CREATE TABLE IF NOT EXISTS sla_hourly (source TEXT NOT NULL,"
                   " hour_bucket INTEGER NOT NULL, expected INTEGER NOT NULL,"
                   " received INTEGER NOT NULL, healthy INTEGER NOT NULL,"
                   " PRIMARY KEY (source, hour_bucket)) WITHOUT ROWID;")
_DDL_SCHEDULES = ("CREATE TABLE IF NOT EXISTS schedules (name TEXT PRIMARY KEY,"
                  " period_sec INTEGER NOT NULL, last_sent_sec INTEGER NOT NULL,"
                  " meta_json TEXT NOT NULL DEFAULT '{}');")
GOV_PROD_REPO, REPORT_MODES = "wangzitian0/infra3", ("daily", "weekly", "monthly")
REQUEST_TYPES = ("report", "governance", "health", "archive", "worker_probe",
                 "worker_evaluate", "worker_run", "notify_test", "email_heartbeat")

def sanitize_public_problems(problems: list[str]) -> list[str]:
    """Map raw findings to closed enum fault codes for public issue hygiene (Q39, R-017)."""
    return list(dict.fromkeys(
        next((c for p, c in PUBLIC_PROBLEM_CODES if str(item).startswith(p)),
             "watchdog_check_degraded") for item in problems))

def extract_public_check_names(problems: list[str]) -> list[str]:
    """Return deduplicated allowlisted governance check names safe for public output."""
    return list(dict.fromkeys(
        "governance_config" if raw == "governance_config_missing" else m.group(1)
        for item in problems
        if (raw := str(item)) == "governance_config_missing"
        or ((m := _GOV_CHECK_RE.match(raw)) and m.group(1) in KNOWN_GOVERNANCE_CHECKS)))

def _http_bytes(url: str, *, method: str = "GET", headers: dict[str, str] | None = None,
                data: bytes | None = None, timeout: float = 30.0) -> tuple[int, bytes, dict]:
    hdrs = {"User-Agent": "infra3-watchdog-report/1.0", **(headers or {})}
    try:
        with urllib.request.urlopen(urllib.request.Request(
            url, data=data, method=method, headers=hdrs), timeout=timeout) as r:
            return r.status, r.read(), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), {k.lower(): v for k, v in exc.headers.items()}
    except (OSError, urllib.error.URLError, TimeoutError):
        return 0, b"", {}

def _http_json(url: str, *, method: str = "GET", headers: dict[str, str] | None = None,
               body: dict[str, Any] | None = None, timeout: float = 15.0) -> tuple[int, Any]:
    hdrs = {"Accept": "application/json", **(
        {"Content-Type": "application/json"} if body is not None else {}), **(headers or {})}
    code, raw, _h = _http_bytes(url, method=method, headers=hdrs, timeout=timeout,
                                data=json.dumps(body).encode("utf-8") if body is not None else None)
    if code == 0:
        return 0, {"error": "request_failed"}
    try:
        return code, json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return code, {"error": f"http_{code}"}

def load_config() -> dict[str, Any]:
    raw = (os.environ.get("WATCHDOG_REPORT_CONFIG_JSON") or "").strip()
    return data if isinstance((data := json.loads(raw) if raw else {}), dict) else {}

def outages_to_incidents(outages: list[dict[str, Any]], now_ms: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for o in outages:
        if not isinstance((start_ms := o.get("start")), (int, float)):
            continue
        end_ms = o.get("end") if isinstance(o.get("end"), (int, float)) else now_ms
        ts = datetime.fromtimestamp(float(start_ms) / 1000.0, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        out.append({"timestamp": ts, "duration_minutes": round(
            max(0.0, (float(end_ms) - float(start_ms)) / 60000.0), 2)})
    return out

def assess_watchdog_health(status: dict[str, Any], *,
                           ignore_alert_ids: frozenset[str] = frozenset()) -> list[str]:
    problems, age, tri = [], status.get("age_sec"), status.get("tri_state")
    if not status.get("ok") or tri == "UNKNOWN" or age is None or int(age) > MAX_WORKER_AGE_SEC:
        problems.append(f"worker_unhealthy_or_stale(ok={status.get('ok')}, tri={tri}, age={age})")
    prod_hb = (status.get("heartbeats") or {}).get("production:platform-alerting-probes")
    if not isinstance(prod_hb, dict):
        problems.append("missing_prod_probe_heartbeat")
    else:
        raw_age = prod_hb.get("age_sec")
        hb_age = int(raw_age) if isinstance(raw_age, (int, float)) and not isinstance(
            raw_age, bool) else 999999
        if hb_age > MAX_PROD_HB_AGE_SEC:
            problems.append(f"prod_probe_heartbeat_stale({hb_age}s)")
        p_ok, p_tri = prod_hb.get("ok"), prod_hb.get("tri_state")
        if p_ok is False:
            problems.append(f"prod_alert_pipeline_unhealthy({prod_hb.get('detail')})")
        elif p_ok is not True or p_tri in ("UNKNOWN", "FAULT"):
            problems.append(f"prod_probe_heartbeat_unknown(tri_state={p_tri}, ok={p_ok})")
    if (alerts := status.get("active_alerts")) and (
        rem := sorted(set(alerts) - set(ignore_alert_ids))):
        problems.append(f"active_alerts={rem}")
    return problems

def promotion_note(root: Path = REPO_ROOT) -> str:
    prod_path = root / "production.json"
    if not prod_path.is_file():
        return "production.json missing"
    try:
        pin = json.loads(prod_path.read_text("utf-8")).get("iac", "")
        head = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True)
        head = head.strip()
        if pin and head:
            return (f"in sync ({pin[:8]})" if pin == head
                    else f"pending promotion (main={head[:8]}, prod={pin[:8]})")
    except Exception:
        pass
    return "unknown"

def _check_gh_governance(repo: str, token: str, gov: dict[str, Any]) -> list[tuple[str, bool, str]]:
    if not repo:
        return [("gh_governance", False, "cannot_tell:missing_repo")]
    gh_acc = {"Accept": "application/vnd.github+json"}
    hdrs = {**gh_acc, **({"Authorization": f"Bearer {token}"} if token else {})}
    admin_tok = str(gov.get("gh_admin_ro_token") or "").strip()
    ahdrs = {**gh_acc, "Authorization": f"Bearer {admin_tok}"} if admin_tok else {}
    base, rs_hdrs, checks = f"https://api.github.com/repos/{repo}", (ahdrs or hdrs), []
    rs_c, rs_list = _http_json(f"{base}/rulesets", headers=rs_hdrs)
    if rs_c != 200 or not isinstance(rs_list, list):
        checks.append(("gh_main_ruleset", False, f"cannot_tell:http_{rs_c}"))
    else:
        import scripts.probe_live_facts as plf
        active_rs, rs_err = [], ""
        for it in rs_list:
            if isinstance(it, dict) and it.get("enforcement") == "active":
                dc, rs = _http_json(f"{base}/rulesets/{it.get('id')}", headers=rs_hdrs)
                active_rs.append(rs) if dc == 200 and isinstance(rs, dict) else (
                    rs_err := f"cannot_tell:ruleset_http_{dc}")
        co_ok = plf.main_requires_codeowner(active_rs)
        chk_ok = plf.main_requires_checks(active_rs, plf.REQUIRED_MAIN_CHECKS)
        byp_ok = plf.main_grants_admin_bypass(active_rs)
        checks.append(("gh_main_ruleset", bool(co_ok and chk_ok),
                       rs_err if rs_err and not (co_ok and chk_ok) else (
                           "codeowners+ci+iac_gate" if co_ok and chk_ok
                           else f"codeowners={co_ok},checks_ok={chk_ok}")))
        def_rs = [rs for rs in active_rs if plf._is_active_default_branch_ruleset(rs)]
        miss_ba = def_rs and any(not isinstance(rs.get("bypass_actors"), list) for rs in def_rs)
        checks.append(("gh_owner_bypass", bool(byp_ok), "admin_bypass" if byp_ok else rs_err or (
            "cannot_tell:missing_bypass_actors" if miss_ba else "missing_bypass")))
    ep_c, ep_d = _http_json(f"{base}/environments/production/deployment-branch-policies",
                            headers=hdrs)
    if ep_c != 200 or not isinstance(ep_d, dict):
        checks.append(("gh_prod_env_lock", False, f"cannot_tell:http_{ep_c}"))
    else:
        bps = [(p.get("type"), p.get("name")) for p in (ep_d.get("branch_policies") or ())
               if isinstance(p, dict)]
        checks.append(("gh_prod_env_lock", bps == [("branch", "main")],
                       "main_only" if bps == [("branch", "main")] else f"policies={bps}"))
    if admin_tok:
        il_c, il_d = _http_json(f"{base}/interaction-limits", headers=ahdrs)
        fp_c, fp_d = _http_json(f"{base}/actions/permissions/fork-pr-contributor-approval",
                                headers=ahdrs)
        il_ok = isinstance(il_d, dict) and il_d.get("limit") == "collaborators_only"
        fp_ok = isinstance(fp_d, dict) and (
            fp_d.get("approval_policy") == "all_external_contributors")
        checks.append(("gh_admin_switches", il_c == fp_c == 200 and il_ok and fp_ok,
                       f"cannot_tell:http_{il_c}_{fp_c}" if (il_c != 200 or fp_c != 200)
                       else ("ok" if il_ok and fp_ok else f"collab={il_ok},fork_approval={fp_ok}")))
        import formal.model.extractors.env_workflow as ew
        import scripts.probe_live_facts as plf
        env_keys, env_err = {}, ""
        for en in sorted(plf.GH_ENVS):
            ec, ed = _http_json(f"{base}/environments/{en}/secrets?per_page=100", headers=ahdrs)
            if ec == 404 or (ec == 200 and isinstance(ed, dict)):
                env_keys[en] = [] if ec == 404 else sorted(
                    {str(s["name"]) for s in (ed.get("secrets") or ()) if isinstance(s, dict)})
            else:
                env_err = f"cannot_tell:{en}_http_{ec}"
                break
        if env_err:
            checks.append(("gh_env_secrets_drift", False, env_err))
        else:
            refs, _fb = ew.extract_wf_secret_refs(REPO_ROOT / ".github" / "workflows")
            orph, miss = ew.compute_gh_env_key_diffs(env_keys, refs)
            ok_e = not orph and not miss
            checks.append(("gh_env_secrets_drift", ok_e,
                           "in_sync" if ok_e else f"orphans={orph},missing={miss}"))
    return checks

def is_encrypted_opentofu_state(blob: bytes) -> bool:
    """Return True only for a valid OpenTofu encrypted state JSON envelope (non-empty meta)."""
    try:
        doc = json.loads(blob.decode("utf-8")) if blob else None
    except (UnicodeDecodeError, ValueError):
        return False
    return (isinstance(doc, dict) and not _PLAINTEXT_TFSTATE_KEYS.intersection(doc)
            and isinstance(doc.get("encrypted_data"), str) and bool(doc["encrypted_data"].strip())
            and isinstance(doc.get("meta"), dict) and bool(doc["meta"]))

def build_tfstate_archive_key(stack: str, etag: str, ts_utc: datetime | None = None, *,
                              prefix: str = "cloud/keep/") -> str:
    """Return immutable key <prefix>tfstate/<stack>/<YYYYMMDDTHHMMSSZ>-<etag>.tfstate."""
    val = str(stack or "").strip().strip("/")
    parts = [_SAFE_SEGMENT_RE.sub("-", p).strip("-") for p in val.split("/") if p and p != "."]
    if not val or ".." in val.split("/") or not parts or not all(parts):
        raise ValueError(f"invalid stack: {stack!r}")
    clean_etag = _SAFE_SEGMENT_RE.sub("-", str(etag or "").strip().strip('"')).strip("-")
    if not clean_etag:
        raise ValueError("etag must be non-empty")
    ts = (ts_utc or datetime.now(UTC)).astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"{prefix}tfstate/{'/'.join(parts)}/{ts}-{clean_etag}.tfstate"

def build_d1_archive_key(ts_utc: datetime | None = None, *, ext: str = "sql.gz",
                         prefix: str = "cloud/keep/") -> str:
    """Return immutable key <prefix>d1-ledger/<YYYYMMDDTHHMMSSZ>-sla.<ext>."""
    ts = (ts_utc or datetime.now(UTC)).astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"{prefix}d1-ledger/{ts}-sla.{str(ext or 'sql.gz').lstrip('.')}"

def discover_declared_state_backends(root: Path = REPO_ROOT) -> list[dict[str, str]]:
    """Return sorted list of {stack, bucket, key} for every S3 backend declared under stacks/."""
    found, stacks_dir = [], root / "stacks"
    for tf in sorted(stacks_dir.rglob("*.tf")) if stacks_dir.is_dir() else ():
        if tf.name.endswith(".example"):
            continue
        clean = _HCL_STRIP_RE.sub(lambda m: m.group(1) or "", tf.read_text("utf-8"))
        for m in _HCL_BACKEND_RE.finditer(clean):
            depth, pos = 1, m.end()
            while pos < len(clean) and depth > 0:
                depth += (clean[pos] == "{") - (clean[pos] == "}")
                pos += 1
            body = clean[m.end():pos - 1]
            bm, km = _HCL_BUCKET_RE.search(body), _HCL_KEY_RE.search(body)
            found.append({"stack": tf.parent.relative_to(root).as_posix(),
                          "bucket": bm.group(1).strip() if bm else "",
                          "key": km.group(1).strip() if km else ""})
    return sorted(found, key=lambda r: (r["stack"], r["key"]))

def _sql_literal(val: Any) -> str:
    if val is None or isinstance(val, (bool, int)):
        return "NULL" if val is None else str(int(val))
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError("non-finite float in SQL export")
        return repr(val)
    text = json.dumps(val, separators=(",", ":")) if isinstance(val, (dict, list)) else str(val)
    if "\x00" in text:
        raise ValueError("NUL byte forbidden in SQL export")
    return "'" + text.replace("'", "''") + "'"

def render_d1_restore_sql(export_doc: dict[str, Any]) -> str:
    """Render idempotent SQLite INSERT OR REPLACE restore SQL for sla_hourly and schedules."""
    if not isinstance(export_doc, dict) or not isinstance(
        export_doc.get("sla_hourly"), list) or not isinstance(export_doc.get("schedules"), list):
        raise ValueError("export_doc must contain list fields 'sla_hourly' and 'schedules'")
    sla_cols = ("source", "hour_bucket", "expected", "received", "healthy")
    lines = ["BEGIN TRANSACTION;", _DDL_SLA_HOURLY, _DDL_SCHEDULES]
    lines += [f"INSERT OR REPLACE INTO sla_hourly ({', '.join(sla_cols)}) VALUES ("
              + ", ".join(_sql_literal(r[k] if k == "source" else int(r[k])) for k in sla_cols)
              + ");" for r in export_doc["sla_hourly"]]
    lines += ["INSERT OR REPLACE INTO schedules (name, period_sec, last_sent_sec, meta_json)"
              f" VALUES ({_sql_literal(r['name'])}, {_sql_literal(int(r['period_sec']))},"
              f" {_sql_literal(int(r['last_sent_sec']))}, "
              f"{_sql_literal('{}' if r.get('meta_json') is None else r.get('meta_json', '{}'))});"
              for r in export_doc["schedules"]]
    return "\n".join((*lines, "COMMIT;")) + "\n"

def _rclone_env(prefix: str, ep: str, ak: str, sk: str) -> dict[str, str]:
    p = f"RCLONE_CONFIG_{prefix}_"
    return {**os.environ, f"{p}TYPE": "s3", f"{p}PROVIDER": "Cloudflare", f"{p}ENDPOINT": ep,
            f"{p}ACCESS_KEY_ID": ak, f"{p}SECRET_ACCESS_KEY": sk, f"{p}NO_CHECK_BUCKET": "true"}

def _owner_r2_cfg(arch: dict[str, Any], gov: dict[str, Any]) -> tuple[str, str, str, str]:
    vals = [str(arch.get(k) or gov.get(k) or "").strip() for k in (
        "owner_r2_bucket", "owner_r2_s3_endpoint", "owner_r2_access_key", "owner_r2_secret_key")]
    return vals[0], vals[1].rstrip("/"), vals[2], vals[3]

def _write_rclone_drive_conf(td: Path, *, root_folder_id: str, scope: str,
                             token_json: str = "", sa_json: str = "") -> Path:
    """Write a 0600 ephemeral rclone.conf for Google Drive OAuth or Service Account."""
    lines = ["[gdrive]", "type = drive", f"scope = {scope}", f"root_folder_id = {root_folder_id}"]
    if sa_json:
        (sp := td / "sa.json").write_text(sa_json, "utf-8")
        os.chmod(sp, 0o600)
        lines.append(f"service_account_file = {sp}")
    elif token_json:
        lines.append(f"token = {token_json}")
    else:
        raise ValueError("missing_drive_credentials")
    (conf := td / "rclone.conf").write_text("\n".join(lines) + "\n", "utf-8")
    os.chmod(conf, 0o600)
    return conf

def _arch_err(msg: str, dest: str = "gdrive") -> dict[str, Any]:
    return {"ok": False, "destination": dest, "problems": [f"archive_failed({msg})"],
            "tfstate_archived": [], "tfstate_skipped": [], "d1_key": "", "d1_bytes": 0,
            "warnings": []}

def _resolve_archive_targets(raw_objs: Any, *, use_r2: bool,
                             stacks_root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    objs = [it for it in (raw_objs or ()) if isinstance(it, dict)]
    problems = ["archive_failed(missing_stack_name)" for it in objs
                if not str(it.get("stack") or "").strip().strip("/")]
    named = [it for it in objs if str(it.get("stack") or "").strip().strip("/")]
    if not use_r2:
        return named, problems
    ov_map = {str(it["stack"]).strip().strip("/"): it for it in named}
    targets, seen = [], set()
    for dec in discover_declared_state_backends(stacks_root):
        stk = dec["stack"]
        seen.add(stk)
        ov = {k: v for k, v in (ov_map.get(stk) or {}).items() if v not in (None, "")}
        merged = {**dec, **ov, "stack": stk}
        if (ov_map and stk not in ov_map) or not (
            merged.get("source_url") or (merged.get("bucket") and merged.get("key"))):
            problems.append(f"archive_failed(missing_declared_backend:{stk})")
        else:
            targets.append(merged)
    return [*targets, *(it for stk, it in ov_map.items() if stk not in seen)], problems

def archive_tfstate_and_d1(
    cfg: dict[str, Any], *, now_utc: datetime | None = None, http_bytes_fn: Any = None,
    state_get_fn: Any = None, drive_put_fn: Any = None, r2_put_fn: Any = None,
    stacks_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Archive encrypted .tfstate blobs and gzipped D1 /sla-export to owner R2 or Google Drive."""
    now = (now_utc or datetime.now(UTC)).astimezone(UTC)
    arch = cfg.get("archive") if isinstance(cfg.get("archive"), dict) else {}
    gov = cfg.get("governance") if isinstance(cfg.get("governance"), dict) else {}
    owner_bkt, o_ep, o_ak, o_sk = _owner_r2_cfg(arch, gov)
    use_r2 = bool(owner_bkt) or r2_put_fn is not None
    dest, key_pfx = ("owner_r2", "") if use_r2 else ("gdrive", "cloud/keep/")
    root_id = str(arch.get("drive_root_folder_id") or gov.get("drive_root_folder_id") or "").strip()
    tok_raw = arch.get("drive_token_json") or gov.get("drive_token_json") or ""
    tok_json = json.dumps(tok_raw) if isinstance(tok_raw, dict) else str(tok_raw).strip()
    if use_r2 and r2_put_fn is None and not all((owner_bkt, o_ep, o_ak, o_sk)):
        return _arch_err("missing_owner_r2_archive_config", dest)
    if not use_r2 and drive_put_fn is None and not (root_id and tok_json):
        return _arch_err("missing_drive_archive_config", dest)
    rb = shutil.which("rclone")
    s_ep, s_ak, s_sk = (str(arch.get(f"state_s3_{k}") or "") for k in (
        "endpoint", "access_key", "secret_key"))
    s_ep = s_ep.rstrip("/")
    def _put_file(key: str, body: bytes, _ctype: str) -> tuple[int, str]:
        if not rb:
            return 0, "missing_rclone"
        with tempfile.TemporaryDirectory() as td:
            (src := Path(td) / "payload.bin").write_bytes(body)
            os.chmod(src, 0o600)
            uri = f"OWNER:{owner_bkt}/{key.lstrip('/')}" if use_r2 else f"gdrive:{key.lstrip('/')}"
            cargs = [] if use_r2 else ["--config", str(_write_rclone_drive_conf(
                Path(td), root_folder_id=root_id, scope="drive.file", token_json=tok_json))]
            env = _rclone_env("OWNER", o_ep, o_ak, o_sk) if use_r2 else None
            try:
                rc = subprocess.run([rb, *cargs, "copyto", "--immutable", str(src), uri],
                                    env=env, capture_output=True, timeout=60).returncode
            except subprocess.TimeoutExpired:
                return 0, "rclone_timeout"
        return (200, "") if rc == 0 else (502, f"rclone_rc_{rc}")
    def _get_state(it: dict[str, Any]) -> tuple[int, bytes, str]:
        if url := str(it.get("source_url") or "").strip():
            c, body, rh = _http_bytes(url)
            et = str(rh.get("etag") or "").strip().strip('"')
            return c, body, et or (hashlib.sha256(body).hexdigest()[:16] if body else "")
        bkt, key = str(it.get("bucket") or "").strip(), str(it.get("key") or "").lstrip("/")
        if not (rb and s_ep and s_ak and s_sk and bkt and key):
            return 0, b"", "missing_rclone" if not rb else ""
        env = _rclone_env("SRC", s_ep, s_ak, s_sk)
        try:
            cat = subprocess.run([rb, "cat", f"SRC:{bkt}/{key}"], env=env,
                                 capture_output=True, timeout=60)
            if cat.returncode != 0:
                return 502, b"", f"rclone_rc_{cat.returncode}"
            rc, rows = _run_rclone_lsjson([rb, "lsjson", "--hash", f"SRC:{bkt}/{key}"], env)
        except subprocess.TimeoutExpired:
            return 0, b"", "rclone_timeout"
        h = (rows[0].get("Hashes") or {}) if rc == 0 and rows and isinstance(rows[0], dict) else {}
        et = str(h.get("md5") or h.get("MD5") or "").strip()
        return 200, cat.stdout, et or hashlib.sha256(cat.stdout).hexdigest()[:16]
    do_http, do_get = http_bytes_fn or _http_bytes, state_get_fn or _get_state
    do_put = (r2_put_fn or _put_file) if use_r2 else (drive_put_fn or _put_file)
    targets, problems = _resolve_archive_targets(
        arch.get("state_objects"), use_r2=use_r2, stacks_root=stacks_root)
    warnings, archived, skipped = [], [], []
    for it in targets:
        stack, (code, blob, etag) = str(it["stack"]).strip(), do_get(it)
        if code != 200 or not blob:
            problems.append(f"archive_failed(state_fetch:{stack}:{etag or f'http_{code}'})")
        elif not is_encrypted_opentofu_state(blob):
            problems.append(f"archive_failed(plaintext_tfstate_refused:{stack})")
        elif not use_r2 and str(it.get("last_etag") or "").strip().strip('"') == etag:
            skipped.append(stack)
        else:
            key = build_tfstate_archive_key(
                stack, etag or hashlib.sha256(blob).hexdigest()[:16], now, prefix=key_pfx)
            pc, pe = do_put(key, blob, "application/json")
            (archived.append(key) if 200 <= pc < 300
             else problems.append(f"archive_failed(state_put:{stack}:{pe or f'http_{pc}'})"))
    d1_key, d1_bytes = _archive_d1_export(cfg, now, key_pfx, do_http, do_put, warnings, problems)
    return {"ok": not problems, "destination": dest, "tfstate_archived": archived,
            "tfstate_skipped": skipped, "d1_key": d1_key, "d1_bytes": d1_bytes,
            "warnings": warnings, "problems": problems}

def _is_bucket_resource_key(rk: str, bucket: str) -> bool:
    prefix = "com.cloudflare.edge.r2.bucket."
    if not rk.startswith(prefix) or "*" in rk:
        return False
    pat = r"(?:[0-9a-f]{32}_[a-z0-9-]+_)?" + re.escape(bucket)
    return bool(re.fullmatch(pat, rk[len(prefix):]))

def _audit_token_specs(hdrs: dict[str, str], specs: tuple[tuple[str, str, tuple[str, ...]], ...]
                       ) -> tuple[bool, list[str], str]:
    code, body = _http_json(
        "https://api.cloudflare.com/client/v4/user/tokens?per_page=50", headers=hdrs)
    if code != 200 or not isinstance(body, dict) or not body.get("success"):
        return False, [], f"cannot_tell:http_{code}"
    result, info = body.get("result") or (), body.get("result_info") or {}
    if isinstance(info, dict) and (
        int(info.get("total_pages") or 1) > 1 or int(info.get("count") or 0) > len(result)):
        return False, [], "cannot_tell:truncated_tokens"
    by_name, bad, dups = {}, [], set()
    for t in (x for x in result if isinstance(x, dict) and x.get("status") == "active"):
        tn = str(t.get("name"))
        dups.add(tn) if tn in by_name else by_name.setdefault(tn, t)
    for name, must_have, forbidden in specs:
        if name in dups or not (tok := by_name.get(name)):
            bad.append(f"{'duplicate' if name in dups else 'missing'}:{name}")
            continue
        pols = [p for p in (tok.get("policies") or ()) if isinstance(p, dict)]
        allow = [p for p in pols if p.get("effect", "allow") != "deny"]
        allow_keys = [str(rk) for p in allow for rk in (p.get("resources") or {})]
        all_keys = [str(rk) for p in pols for rk in (p.get("resources") or {})]
        pgs = {str(pg.get("name")) for p in allow
               for pg in (p.get("permission_groups") or ()) if isinstance(pg, dict)}
        if any(_is_bucket_resource_key(rk, fb) for fb in forbidden if fb for rk in all_keys):
            bad.append(f"cross_bucket:{name}")
        if not allow_keys or not all(_is_bucket_resource_key(rk, must_have) for rk in allow_keys):
            bad.append(f"wildcard_or_unscoped:{name}")
        if "Workers R2 Storage Write" in pgs:
            bad.append(f"acct_write:{name}")
    return (not bad), bad, ""

def _check_cf_token_isolation(b_prod: str, b_nonprod: str, b_bot: str,
                              hdrs: dict[str, str]) -> tuple[str, bool, str]:
    specs = [("infra3-r2-state-nonprod", b_nonprod, (b_prod,))]
    if b_bot:
        specs.append(("infra3-bot-memory-rw", b_bot, (b_prod,)))
    _ok, bad, err = _audit_token_specs(hdrs, tuple(specs))
    return ("cf_r2_token_isolation", not err and not bad,
            err or (",".join(bad) if bad else f"{len(specs)}/{len(specs)} scoped"))

def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)

def _archive_d1_export(cfg: dict[str, Any], now: datetime, key_pfx: str, do_http: Any, do_put: Any,
                       warnings: list[str], problems: list[str]) -> tuple[str, int]:
    base_url, auth_tok = (str(cfg.get("worker_base_url") or "").rstrip("/"),
                          str(cfg.get("auth_token") or "").strip())
    if not (base_url and auth_tok):
        problems.append("archive_failed(missing_worker_auth_token)")
        return "", 0
    sc, raw_gz, _rh = do_http(f"{base_url}/sla-export", method="GET", headers={
        "Authorization": f"Bearer {auth_tok}", "Accept": "application/gzip"})
    if sc != 200 or not raw_gz:
        problems.append(f"archive_failed(sla_export:http_{sc})")
        return "", 0
    try:
        doc = json.loads(gzip.decompress(raw_gz).decode("utf-8"))
        if isinstance(doc, dict) and doc.get("schema_ready") is False:
            raise RuntimeError("schema_not_ready")
        sql_gz = gzip.compress(render_d1_restore_sql(doc).encode("utf-8"), mtime=0)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
        problems.append(f"archive_failed(sla_export_invalid:{type(exc).__name__})")
        return "", 0
    if len(sql_gz) >= MAX_SLA_EXPORT_BYTES:
        warnings.append(f"sla_export_size_warning({len(sql_gz)}_bytes)")
    ck = build_d1_archive_key(now, ext="sql.gz", prefix=key_pfx)
    pc, pe = do_put(ck, sql_gz, "application/gzip")
    if not (200 <= pc < 300):
        problems.append(f"archive_failed(d1_put:{pe or f'http_{pc}'})")
        return "", len(sql_gz)
    return ck, len(sql_gz)

def _run_rclone_lsjson(cmd: list[str], env: dict[str, str] | None = None) -> tuple[int, Any]:
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60)
        return proc.returncode, (json.loads(proc.stdout or "[]") if proc.returncode == 0 else [])
    except (subprocess.TimeoutExpired, ValueError):
        return 1, []

def _eval_prefix_objs(label: str, rc: int, objs: Any, max_age: int, now: datetime,
                      empty_tag: str) -> str | None:
    if rc != 0 or not isinstance(objs, list):
        return f"cannot_tell:{label}:rc_{rc}"
    if not objs:
        return f"{empty_tag}:{label}"
    dated = [(dt, int(o["Size"]) if isinstance(o.get("Size"), (int, float)) else 0) for o in objs
             if isinstance(o, dict)
             and (dt := _parse_iso_utc(o.get("ModTime") or o.get("mod_time")))]
    if not dated:
        return f"cannot_tell:{label}:bad_timestamp"
    latest_dt, latest_sz = max(dated, key=lambda pair: pair[0])
    age_s = (now - latest_dt).total_seconds()
    return (f"zero_bytes:{label}" if latest_sz <= 0
            else (f"stale:{label}:{round(age_s / 3600, 1)}h" if age_s > max_age else None))

def _check_gdrive_cold_freshness(gov: dict[str, Any], *, now_utc: datetime | None = None,
                                 list_fn: Any = None) -> tuple[str, bool, str]:
    """Verify host/, 1password/, and cloud/ Google Drive subfolders are non-empty and fresh."""
    now = (now_utc or datetime.now(UTC)).astimezone(UTC)
    root_id = str(gov.get("drive_root_folder_id") or "").strip()
    sa_raw = gov.get("drive_viewer_sa_json") or ""
    sa_json = json.dumps(sa_raw) if isinstance(sa_raw, dict) else str(sa_raw).strip()
    rb = shutil.which("rclone")
    if list_fn is None and not (rb and root_id and sa_json):
        return ("gdrive_cold_backup_freshness", False,
                f"cannot_tell:{'missing_rclone' if not rb else 'missing_drive_viewer_config'}")
    specs = gov.get("drive_subfolder_max_ages")
    targets = ({str(k).strip().lstrip("/"): int(v) for k, v in specs.items()}
               if isinstance(specs, dict) and specs
               else dict(DEFAULT_DRIVE_SUBFOLDER_AGES))
    def _ls(subf: str) -> tuple[int, Any]:
        if list_fn is not None:
            return list_fn(subf)
        with tempfile.TemporaryDirectory() as td:
            conf = _write_rclone_drive_conf(
                Path(td), root_folder_id=root_id, scope="drive.readonly", sa_json=sa_json)
            return _run_rclone_lsjson([rb or "rclone", "--config", str(conf),
                                       "lsjson", "-R", "--files-only", f"gdrive:{subf}"])
    return _check_prefix_freshness("gdrive_cold_backup_freshness", targets, _ls, now, "empty")

def _check_prefix_freshness(name: str, targets: dict[str, int], ls_fn: Any, now: datetime,
                            empty_tag: str) -> tuple[str, bool, str]:
    bad = [err for src, max_age in sorted(targets.items())
           if (err := _eval_prefix_objs(src, *ls_fn(src), max_age, now, empty_tag))]
    if not bad:
        return (name, True, f"{len(targets)}/{len(targets)} fresh")
    pfx = "cannot_tell:" if any(x.startswith("cannot_tell:") for x in bad) else ""
    return (name, False, pfx + ",".join(bad))

def check_owner_bucket_lock(gov: dict[str, Any], *, http_json_fn: Any = None,
                            delete_probe_fn: Any = None) -> tuple[str, bool, str]:
    """Verify owner R2 bucket lock covers the whole bucket for >= 30d (REST API or 403 probe)."""
    min_sec = MIN_OWNER_BUCKET_LOCK_DAYS * 86400
    acct, bucket, tok = (str(gov.get(k) or "").strip() for k in (
        "owner_cf_account_id", "owner_r2_bucket", "owner_cf_watchdog_ro_token"))
    if acct and bucket and tok:
        url = f"https://api.cloudflare.com/client/v4/accounts/{acct}/r2/buckets/{bucket}/lock"
        code, body = (http_json_fn or _http_json)(url, headers={"Authorization": f"Bearer {tok}"})
        if code == 200 and isinstance(body, dict) and body.get("success"):
            res = body.get("result")
            rules = res.get("rules") if isinstance(res, dict) else res
            if not isinstance(rules, list):
                return ("owner_r2_bucket_lock", False, "cannot_tell:bad_lock_payload")
            best_ok, below, narrowed, disabled = 0, "", False, False
            for r in (x for x in rules if isinstance(x, dict)):
                if r.get("enabled") is not True:
                    disabled = True
                    continue
                cond = r.get("condition") if isinstance(r.get("condition"), dict) else {}
                raw_age = cond.get("maxAgeSeconds", cond.get("max_age_seconds"))
                age = int(raw_age) if isinstance(raw_age, (int, float)) and not isinstance(
                    raw_age, bool) else -1
                if r.get("prefix") not in (None, ""):
                    narrowed = narrowed or age >= min_sec
                elif age >= min_sec:
                    best_ok = max(best_ok, age)
                else:
                    below = f"lock_below_30d:{age}s"
            det = (f"enabled:{best_ok // 86400}d" if best_ok else below or (
                "lock_prefix_narrowed" if narrowed
                else ("lock_disabled" if disabled else "lock_missing_rule")))
            return ("owner_r2_bucket_lock", bool(best_ok), det)
        if delete_probe_fn is None:
            return ("owner_r2_bucket_lock", False, f"cannot_tell:http_{code}")
    if delete_probe_fn is not None:
        raw = delete_probe_fn()
        pc = int(raw[0] if isinstance(raw, tuple) else raw)
        return ("owner_r2_bucket_lock", pc == 403, "delete_refused:403" if pc == 403 else (
            f"lock_delete_allowed:{pc}" if pc in (200, 204)
            else f"cannot_tell:delete_probe_{pc}"))
    return ("owner_r2_bucket_lock", False, "cannot_tell:missing_owner_lock_config")

def check_owner_bucket_sources(gov: dict[str, Any], *, now_utc: datetime | None = None,
                               stacks_root: Path = REPO_ROOT,
                               list_fn: Any = None) -> tuple[str, bool, str]:
    """Verify every declared tfstate/<stack>, d1-ledger, openbao, and 1password prefix is fresh."""
    now = (now_utc or datetime.now(UTC)).astimezone(UTC)
    owner_bkt, o_ep, o_ak, o_sk = _owner_r2_cfg({}, gov)
    rb = shutil.which("rclone")
    if list_fn is None and not (rb and owner_bkt and o_ep and o_ak and o_sk):
        return ("owner_r2_archive_freshness", False,
                f"cannot_tell:{'missing_rclone' if not rb else 'missing_owner_r2_config'}")
    ages = {**{f"tfstate/{d['stack']}": DEFAULT_OWNER_R2_DAILY_AGE_SEC
               for d in discover_declared_state_backends(stacks_root)},
            "d1-ledger": DEFAULT_OWNER_R2_DAILY_AGE_SEC, **dict(DEFAULT_OWNER_R2_EXTRA_SOURCES)}
    if isinstance(ov := gov.get("owner_r2_source_max_ages"), dict):
        ages.update({str(k).strip().strip("/"): int(v) for k, v in ov.items()})
    env = _rclone_env("OWNER", o_ep, o_ak, o_sk) if list_fn is None else None
    ls = list_fn or (lambda s: _run_rclone_lsjson(
        [rb or "rclone", "lsjson", "-R", "--files-only", f"OWNER:{owner_bkt}/{s}"], env))
    return _check_prefix_freshness("owner_r2_archive_freshness", ages, ls, now, "missing")

def _check_cf_governance(gov: dict[str, Any], *,
                         now_utc: datetime | None = None) -> list[tuple[str, bool, str]]:
    cf_tok, acct, b_prod, b_nonprod, b_bot = (str(gov.get(k) or "").strip() for k in (
        "cf_watchdog_ro_token", "cf_account_id", "r2_state_prod_bucket",
        "r2_state_nonprod_bucket", "r2_bot_bucket"))
    if not all((cf_tok, acct, b_prod, b_nonprod)):
        return [("cf_governance_config", False, "cannot_tell:missing_cf_governance_fields")]
    hdrs = {"Authorization": f"Bearer {cf_tok}"}
    ac, ab = _http_json(f"https://api.cloudflare.com/client/v4/accounts/{acct}/access/apps",
                        headers=hdrs)
    ok_a = ac == 200 and isinstance(ab, dict) and bool(ab.get("success"))
    cnt = len(ab.get("result") or ()) if ok_a else 0
    access = ("cf_access_apps", ok_a and cnt >= int(gov.get("min_access_apps", 5)),
              f"count={cnt}" if ok_a else f"cannot_tell:http_{ac}")
    res = [access, _check_cf_token_isolation(b_prod, b_nonprod, b_bot, hdrs),
           _check_gdrive_cold_freshness(gov, now_utc=now_utc)]
    if str(gov.get("owner_r2_bucket") or "").strip():
        res += [check_owner_bucket_lock(gov), check_owner_bucket_sources(gov, now_utc=now_utc)]
    return res

def assess_governance(cfg: dict[str, Any], *, repo: str, gh_token: str, offline: bool = False,
                      require_config: bool = False) -> tuple[list[str], list[str]]:
    gov = cfg.get("governance")
    if not isinstance(gov, dict):
        return ([], []) if (not require_config and (offline or repo != GOV_PROD_REPO)) else (
            ["  - `governance_config`: `FAIL` (missing `governance` block in config)"],
            ["governance_config_missing"])
    results = [*_check_gh_governance(repo, gh_token, gov), *_check_cf_governance(gov)]
    lines = [f"  - Summary: `{sum(1 for _, ok, _ in results if ok)}/{len(results)} OK`"] + [
        f"  - `{n}`: `{'OK' if ok else 'FAIL'}` ({d})" for n, ok, d in results]
    problems = [f"governance_{'cannot_tell' if d.startswith('cannot_tell:') else 'drift'}"
                f"({n}:{d})" for n, ok, d in results if not ok]
    return lines, problems

def _feishu_card(title: str, lines: list[str], problems: list[str],
                 governance_lines: list[str] | None = None) -> dict[str, Any]:
    body = [*lines, *(["**Governance & Permissions:**\n" + "\n".join(governance_lines)]
                      if governance_lines else []),
            *(["**Findings:**\n" + "\n".join(f"  - {p}" for p in problems)] if problems else [])]
    return {"config": {"wide_screen_mode": True},
            "header": {"title": {"tag": "plain_text", "content": title},
                       "template": "red" if problems else "green"},
            "elements": [{"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(body)}}]}

def build_report_card(mode: str, status: dict[str, Any], ledger: dict[str, Any],
                      problems: list[str], promo: str,
                      governance_lines: list[str] | None = None) -> dict[str, Any]:
    st = "DEGRADED" if problems else "HEALTHY"
    hb = (status.get("heartbeats") or {}).get("production:platform-alerting-probes") or {}
    summary = hb.get("summary") or {}
    d1_p = (status.get("sla_rollups") or {}).get("production:platform-alerting-probes") or {}
    r7, r30 = d1_p.get("hours_7d") or {}, d1_p.get("hours_30d") or {}
    a7, a30, den, tag = (
        (r7, r30, "expected", " (D1 hourly)")
        if int(r7.get("expected") or 0) or int(r30.get("expected") or 0)
        else (summary.get("days_7d") or {}, summary.get("days_30d") or {}, "total", ""))
    lines = [
        f"**Status:** `{st}` ({mode} report)",
        f"**Worker:** ok=`{status.get('ok')}` age=`{status.get('age_sec')}s`",
        f"**In-band checks:** 7d={a7.get('healthy', 0)}/{a7.get(den, 0)} · "
        f"30d={a30.get('healthy', 0)}/{a30.get(den, 0)}{tag}",
        f"**SLA (R-003):** 365d=`{ledger['trailing_365d_availability_pct']}%` "
        f"({ledger['trailing_365d_downtime_hours']}h / {ledger['annual_budget_hours']}h budget)",
        f"**Release pin:** {promo}",
        *(["**Hosts:**\n" + "\n".join(
            f"  - `{h}`: UNKNOWN" if v.get("status") == "UNKNOWN" and v.get("age_s") is None
            else f"  - `{h}`: disk={v.get('disk')}% bkp_h={v.get('bkp_h')} age={v.get('age_s')}s"
            for h, v in sorted(hosts.items()))] if (hosts := summary.get("hosts")) else [])]
    return _feishu_card(f"[infra3] {mode.title()} Stability Report ({st})",
                        lines, problems, governance_lines)

def build_governance_card(governance_lines: list[str], problems: list[str],
                          promo: str) -> dict[str, Any]:
    st = "DEGRADED" if problems else "HEALTHY"
    return _feishu_card(f"[infra3] Governance Check ({st})",
                        [f"**Status:** `{st}` (on-demand governance check)",
                         f"**Release pin:** {promo}"], problems, governance_lines)

def resolve_request_options(args: argparse.Namespace) -> dict[str, Any]:
    raw = (args.request_json if args.request_json is not None
           else os.environ.get("WATCHDOG_TRIGGER_JSON", "")).strip()
    try:
        payload = json.loads(raw) if raw and raw != "null" else {}
    except ValueError as exc:
        raise ValueError(f"invalid request JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("request JSON must be an object")
    rt = str(args.request_type or payload.get("request_type") or "report").strip()
    mode = str(args.mode or payload.get("mode") or "daily").strip()
    if rt not in REQUEST_TYPES or mode not in REPORT_MODES:
        raise ValueError(f"unsupported request_type={rt!r} mode={mode!r}")
    tgt = str((args.target if args.target is not None else payload.get("target")) or "").strip()
    if len(tgt) > 200 or any(ch.isspace() or ord(ch) < 32 for ch in tgt):
        raise ValueError("invalid target identifier")
    fv = payload.get("force_notify")
    return {"request_type": rt, "mode": mode, "target": tgt, "force_notify": (
        bool(args.force_notify) or fv is True or str(fv).strip().lower() in ("1", "true"))}

def _run_worker_trigger(cfg: dict[str, Any], *, request_type: str, target: str,
                        force_notify: bool, dry_run: bool) -> int:
    if request_type in ("notify_test", "email_heartbeat") and dry_run:
        print(json.dumps({"request_type": request_type, "dry_run": True,
                          "ok": True, "skipped_delivery": True}, indent=2))
        return 0
    wtype = ("run" if request_type == "worker_run" and not dry_run else
             "evaluate" if request_type == "worker_run" else request_type.removeprefix("worker_"))
    base_url, tok = (str(cfg.get("worker_base_url") or "").rstrip("/"),
                     str(cfg.get("auth_token") or cfg.get("status_token") or "").strip())
    if not (base_url and tok):
        print("ERROR: worker_base_url and auth_token/status_token are required", file=sys.stderr)
        return 1
    body = {"type": wtype, **({"target": target} if target else {}),
            **({"force_notify": True} if force_notify and wtype == "run" else {})}
    code, resp = _http_json(f"{base_url}/trigger", method="POST",
                            headers={"Authorization": f"Bearer {tok}"}, body=body)
    safe = {} if not isinstance(resp, dict) else {
        **{k: resp[k] for k in ("type", "ok", "delivery_ok", "tri_state", "checked",
                                "notified", "channels", "error") if k in resp},
        **{ck: len(resp[lk]) for lk, ck in (
            ("failures", "failure_count"), ("target_failures", "target_failure_count"),
            ("heartbeat_failures", "heartbeat_failure_count"), ("suppressed", "suppressed_count"))
           if isinstance(resp.get(lk), list)}}
    print(json.dumps({"request_type": request_type, "dry_run": dry_run, "ok": 200 <= code < 300,
                      "worker_http_status": code, "worker_response": safe}, indent=2))
    return 0 if 200 <= code < 300 else 1

def send_feishu_report(cfg: dict[str, Any], card: dict[str, Any]) -> None:
    api = str(cfg.get("feishu_api_base") or "https://open.feishu.cn").rstrip("/")
    aid, sec, cid = (str(cfg.get(k) or "").strip()
                     for k in ("feishu_app_id", "feishu_app_secret", "feishu_reports_chat_id"))
    if not (aid and sec and cid):
        raise RuntimeError("missing feishu report credentials")
    st, tok = _http_json(f"{api}/open-apis/auth/v3/tenant_access_token/internal",
                         method="POST", body={"app_id": aid, "app_secret": sec})
    if st != 200 or tok.get("code", -1) != 0:
        raise RuntimeError(f"feishu_token_failed status={st} code={tok.get('code')}")
    st, msg = _http_json(f"{api}/open-apis/im/v1/messages?receive_id_type=chat_id", method="POST",
                         headers={"Authorization": f"Bearer {tok['tenant_access_token']}"},
                         body={"receive_id": cid, "msg_type": "interactive",
                               "content": json.dumps(card)})
    if st != 200 or msg.get("code", -1) != 0:
        raise RuntimeError(f"feishu_report_failed status={st} code={msg.get('code')}")

def sync_fallback_issue(problems: list[str], *, repo: str, token: str) -> None:
    if not (repo and token):
        return
    hdr = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    url = f"https://api.github.com/repos/{repo}/issues"
    st, issues = _http_json(f"{url}?state=open&per_page=100", headers=hdr)
    if st != 200 or not isinstance(issues, list):
        return
    existing = next((i for i in issues if i.get("title") == ISSUE_TITLE), None)
    now_str = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    if problems:
        safe_codes = sanitize_public_problems(problems)
        checks = extract_public_check_names(problems)
        lines = [f"- `{c}`" for c in safe_codes] + (
            ["- Failing checks: " + ", ".join(f"`{n}`" for n in checks)] if checks else [])
        body = (f"Observed at `{now_str}`:\n\n" + "\n".join(lines)
                + "\n\nThis issue closes automatically once the scheduled report succeeds.")
        _http_json(f"{url}/{existing['number']}/comments" if existing else url, method="POST",
                   headers=hdr, body={"body": body} if existing else {
                       "title": ISSUE_TITLE, "body": body})
    elif existing:
        _http_json(f"{url}/{existing['number']}/comments", method="POST", headers=hdr,
                   body={"body": f"Resolved at `{now_str}`: watchdog and report checks are "
                                 "healthy."})
        _http_json(f"{url}/{existing['number']}", method="PATCH",
                   headers=hdr, body={"state": "closed"})

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    for f, kw in (("--request-type", {"choices": REQUEST_TYPES}), ("--mode", {
        "choices": REPORT_MODES}), ("--target", {}), ("--request-json", {}),
        ("--status-file", {"type": Path}), ("--outages-file", {"type": Path})):
        p.add_argument(f, default=None, **kw)
    for f in ("--force-notify", "--dry-run", "--bootstrap-skip-if-unconfigured", "--also-archive"):
        p.add_argument(f, action="store_true")
    p.add_argument("--priors", type=Path, default=REPO_ROOT / "formal/pinned/priors.yaml")
    args = p.parse_args(argv)
    try:
        req = resolve_request_options(args)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    rt, mode, cfg = req["request_type"], req["mode"], load_config()
    offline = bool(args.status_file and args.outages_file)
    if not (offline or cfg or (rt in ("notify_test", "email_heartbeat") and args.dry_run)):
        if args.dry_run and args.bootstrap_skip_if_unconfigured:
            print("SKIP: WATCHDOG_REPORT_CONFIG_JSON not configured during dry-run bootstrap")
            return 0
        print("ERROR: WATCHDOG_REPORT_CONFIG_JSON is required", file=sys.stderr)
        return 1
    repo, gh_tok = os.environ.get("GITHUB_REPOSITORY", ""), os.environ.get("GITHUB_TOKEN", "")
    if rt not in ("report", "governance", "health", "archive"):
        return _run_worker_trigger(cfg, request_type=rt, target=req["target"],
                                   force_notify=req["force_notify"], dry_run=bool(args.dry_run))
    if rt == "archive":
        res = ({"dry_run": True, "ok": True, "skipped_writes": True} if args.dry_run
               else archive_tfstate_and_d1(cfg))
        if not res["ok"]:
            sync_fallback_issue(res["problems"], repo=repo, token=gh_tok)
        print(json.dumps({"request_type": "archive", **res}, indent=2))
        return 0 if res["ok"] else 1
    def _emit(card: dict[str, Any], probs: list[str], **extra: Any) -> int:
        if not args.dry_run:
            send_feishu_report(cfg, card)
        print(json.dumps({"request_type": rt, "ok": not probs, "problems": probs, **({
            "card": card, **extra} if args.dry_run else {"delivered": True})}, indent=2))
        return 0 if (args.dry_run or not probs) else 1
    if rt == "governance":
        gl, probs = assess_governance(cfg, repo=repo, gh_token=gh_tok,
                                      offline=offline, require_config=not offline)
        return _emit(build_governance_card(gl, probs, promotion_note()), probs,
                     sanitized_problems=sanitize_public_problems(probs))
    arch_probs = (archive_tfstate_and_d1(cfg)["problems"]
                  if rt == "report" and args.also_archive and not args.dry_run else [])
    base_url = str(cfg.get("worker_base_url") or "").rstrip("/")
    st_tok = str(cfg.get("status_token") or "").strip()
    if offline:
        status = json.loads(args.status_file.read_text("utf-8"))
        outages = json.loads(args.outages_file.read_text("utf-8")).get("outages") or []
    else:
        hdr = {"Authorization": f"Bearer {st_tok}"}
        s_c, status = _http_json(f"{base_url}/status", headers=hdr)
        o_c, o_d = _http_json(f"{base_url}/outages", headers=hdr)
        if s_c != 200 or o_c != 200:
            probs = [f"worker_api_error status_http={s_c} outages_http={o_c}", *arch_probs]
            if rt == "report" and not args.dry_run:
                sync_fallback_issue(probs, repo=repo, token=gh_tok)
            print("ERROR: " + probs[0], file=sys.stderr)
            return 1
        outages = o_d.get("outages") or []
    with tempfile.TemporaryDirectory() as td:
        inc, now_ms = Path(td) / "incidents.jsonl", int(datetime.now(UTC).timestamp() * 1000)
        inc.write_text("\n".join(map(json.dumps, outages_to_incidents(outages, now_ms))) + "\n")
        ledger = compute_ledger(args.priors, inc)
    if rt == "health":
        probs = assess_watchdog_health(status)
        return _emit(build_report_card("on-demand", status, ledger, probs, promotion_note()),
                     probs, ledger=ledger)
    gov_lines, gov_probs = assess_governance(cfg, repo=repo, gh_token=gh_tok, offline=offline)
    problems = [*assess_watchdog_health(status), *gov_probs, *arch_probs]
    card = build_report_card(mode, status, ledger, problems, promotion_note(), gov_lines)
    if args.dry_run:
        print(json.dumps({"problems": problems, "ledger": ledger, "card": card}, indent=2))
        return 0
    delivery_err = ""
    try:
        send_feishu_report(cfg, card)
    except Exception as exc:
        problems.append(delivery_err := f"report_delivery_failed({exc})")
    hb_ok = False
    if base_url and (hb_tok := str(cfg.get("heartbeat_token") or "").strip()):
        hb_st, hb_b = _http_json(
            f"{base_url}/heartbeat", method="POST", headers={"Authorization": f"Bearer {hb_tok}"},
            body={"schema": 2, "environment": "production", "name": "ops-checks-scheduler",
                  "ok": not delivery_err, "report_mode": mode,
                  "detail": delivery_err or f"{mode}_report_sent"})
        if not (hb_ok := 200 <= hb_st < 300):
            problems.append(f"scheduler_heartbeat_failed(status={hb_st}, err={hb_b.get('error')})")
    if hb_ok and not delivery_err:
        if not offline and base_url and st_tok:
            sc, sb = _http_json(f"{base_url}/status", headers={"Authorization": f"Bearer {st_tok}"})
            status = sb if 200 <= sc < 300 and isinstance(sb, dict) else status
        problems = [*assess_watchdog_health(status, ignore_alert_ids=frozenset({
            "production:ops-checks-scheduler:heartbeat-stale"})), *gov_probs, *arch_probs]
    sync_fallback_issue(problems, repo=repo, token=gh_tok)
    print(json.dumps({"request_type": "report", "mode": mode, "ok": not problems,
                      "codes": sanitize_public_problems(problems),
                      "failed_checks": extract_public_check_names(problems)}, indent=2))
    if delivery_err:
        print(f"ERROR: {delivery_err}", file=sys.stderr)
    return 1 if (delivery_err or arch_probs) else 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
