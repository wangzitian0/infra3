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
        for row in rows if isinstance(rows, list) else ():
            if isinstance(row, dict) and row.get("name") == "platform-alerting-probes" and (
                val := int(row["maxAgeSeconds"])) > 0:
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
    ("governance_drift", "governance_policy_drift"),
    ("archive_failed", "archive_failed"),
)
KNOWN_GOVERNANCE_CHECKS = frozenset({
    "governance_config", "gh_governance", "gh_main_ruleset", "gh_owner_bypass",
    "gh_prod_env_lock", "gh_admin_switches", "gh_env_secrets_drift", "cf_governance_config",
    "cf_access_apps", "cf_r2_dual_account_split", "cf_r2_backups_worm", "cf_r2_s3_worm",
    "cf_r2_meta_worm", "cf_r2_bot_lock", "cf_r2_token_isolation", "cf_r2_prefix_freshness"})
_GOV_CHECK_RE = re.compile(r"^governance_(?:drift|cannot_tell)\(([a-z0-9_]+):")
MIN_WORM_LOCK_SEC, MAX_SLA_EXPORT_BYTES, DEFAULT_PREFIX_MAX_AGE_SEC = 65 * 86400, 51200, 172800
DEFAULT_META_PREFIXES = ("expire-97d/openbao/", "keep/tfstate/", "keep/d1-ledger/")
_PLAINTEXT_TFSTATE_KEYS = frozenset({"resources", "version", "outputs", "lineage"})
_SAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9._-]+")
_DDL_SLA_HOURLY = (
    "CREATE TABLE IF NOT EXISTS sla_hourly (source TEXT NOT NULL, hour_bucket INTEGER NOT NULL,"
    + " expected INTEGER NOT NULL, received INTEGER NOT NULL, healthy INTEGER NOT NULL,"
    + " PRIMARY KEY (source, hour_bucket)) WITHOUT ROWID;")
_DDL_SCHEDULES = (
    "CREATE TABLE IF NOT EXISTS schedules (name TEXT PRIMARY KEY, period_sec INTEGER NOT NULL,"
    + " last_sent_sec INTEGER NOT NULL, meta_json TEXT NOT NULL DEFAULT '{}');")
GOV_PROD_REPO, REPORT_MODES = "wangzitian0/infra3", ("daily", "weekly", "monthly")
REQUEST_TYPES = ("report", "governance", "health", "archive", "worker_probe",
                 "worker_evaluate", "worker_run", "notify_test", "email_heartbeat")


def sanitize_public_problems(problems: list[str]) -> list[str]:
    """Map raw findings to closed enum fault codes for public issue hygiene (Q39, R-017)."""
    codes: list[str] = []
    for item in problems:
        raw = str(item)
        matched = next(
            (code for prefix, code in PUBLIC_PROBLEM_CODES if raw.startswith(prefix)),
            "watchdog_check_degraded",
        )
        if matched not in codes:
            codes.append(matched)
    return codes


def extract_public_check_names(problems: list[str]) -> list[str]:
    """Return deduplicated allowlisted governance check names safe for public output."""
    names: list[str] = []
    for item in problems:
        raw = str(item)
        name = "governance_config" if raw == "governance_config_missing" else ""
        if not name and (m := _GOV_CHECK_RE.match(raw)) and m.group(1) in KNOWN_GOVERNANCE_CHECKS:
            name = m.group(1)
        if name and name not in names:
            names.append(name)
    return names


def _http_json(
    url: str, *, method: str = "GET", headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None, timeout: float = 15.0,
) -> tuple[int, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Accept": "application/json", "User-Agent": "infra3-watchdog-report/1.0",
            **({"Content-Type": "application/json"} if body is not None else {}), **(headers or {})}
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = {"error": f"http_{exc.code}"}
        return exc.code, parsed
    except (OSError, urllib.error.URLError, TimeoutError, ValueError) as exc:
        return 0, {"error": type(exc).__name__}


def _http_bytes(
    url: str, *, method: str = "GET", headers: dict[str, str] | None = None,
    data: bytes | None = None, timeout: float = 30.0,
) -> tuple[int, bytes, dict[str, str]]:
    req = urllib.request.Request(url, data=data, method=method, headers={
        "User-Agent": "infra3-watchdog-report/1.0", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(), {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), {k.lower(): v for k, v in exc.headers.items()}
    except (OSError, urllib.error.URLError, TimeoutError):
        return 0, b"", {}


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


def assess_watchdog_health(
    status: dict[str, Any], *, ignore_alert_ids: frozenset[str] = frozenset()
) -> list[str]:
    problems: list[str] = []
    age, tri = status.get("age_sec"), status.get("tri_state")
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
    if status.get("active_alerts") and (rem := sorted(
        set(status["active_alerts"].keys()) - set(ignore_alert_ids))):
        problems.append(f"active_alerts={rem}")
    return problems


def promotion_note(root: Path = REPO_ROOT) -> str:
    prod_path = root / "production.json"
    if not prod_path.is_file():
        return "production.json missing"
    try:
        pin = json.loads(prod_path.read_text(encoding="utf-8")).get("iac", "")
        head = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
        if pin and head:
            return f"in sync ({pin[:8]})" if pin == head else (
                f"pending promotion (main={head[:8]}, prod={pin[:8]})")
    except Exception:
        pass
    return "unknown"


def _check_gh_governance(repo: str, token: str, gov: dict[str, Any]) -> list[tuple[str, bool, str]]:
    if not repo:
        return [("gh_governance", False, "cannot_tell:missing_repo")]
    hdrs = {"Accept": "application/vnd.github+json"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    base = f"https://api.github.com/repos/{repo}"
    admin_tok = str(gov.get("gh_admin_ro_token") or "").strip()
    ahdrs = {"Authorization": f"Bearer {admin_tok}", "Accept": "application/vnd.github+json"} if (
        admin_tok) else {}
    rs_hdrs = ahdrs if admin_tok else hdrs
    checks: list[tuple[str, bool, str]] = []
    rs_code, rs_list = _http_json(f"{base}/rulesets", headers=rs_hdrs)
    if rs_code != 200 or not isinstance(rs_list, list):
        checks.append(("gh_main_ruleset", False, f"cannot_tell:http_{rs_code}"))
    else:
        import scripts.probe_live_facts as plf
        active_rs, rs_err = [], ""
        for item in rs_list:
            if not isinstance(item, dict) or item.get("enforcement") != "active":
                continue
            d_code, rs = _http_json(f"{base}/rulesets/{item.get('id')}", headers=rs_hdrs)
            if d_code != 200 or not isinstance(rs, dict):
                rs_err = f"cannot_tell:ruleset_http_{d_code}"
                continue
            active_rs.append(rs)
        co_ok = plf.main_requires_codeowner(active_rs)
        chk_ok = plf.main_requires_checks(active_rs, plf.REQUIRED_MAIN_CHECKS)
        byp_ok = plf.main_grants_admin_bypass(active_rs)
        if rs_err and not (co_ok and chk_ok):
            checks.append(("gh_main_ruleset", False, rs_err))
        elif co_ok and chk_ok:
            checks.append(("gh_main_ruleset", True, "codeowners+ci+iac_gate"))
        else:
            checks.append(("gh_main_ruleset", False, f"codeowners={co_ok},checks_ok={chk_ok}"))
        def_rs = [rs for rs in active_rs if plf._is_active_default_branch_ruleset(rs)]
        if byp_ok:
            checks.append(("gh_owner_bypass", True, "admin_bypass"))
        elif rs_err:
            checks.append(("gh_owner_bypass", False, rs_err))
        elif def_rs and any(not isinstance(rs.get("bypass_actors"), list) for rs in def_rs):
            checks.append(("gh_owner_bypass", False, "cannot_tell:missing_bypass_actors"))
        else:
            checks.append(("gh_owner_bypass", False, "missing_bypass"))
    ep_code, ep_data = _http_json(
        f"{base}/environments/production/deployment-branch-policies", headers=hdrs)
    if ep_code != 200 or not isinstance(ep_data, dict):
        checks.append(("gh_prod_env_lock", False, f"cannot_tell:http_{ep_code}"))
    else:
        bps = [(p.get("type"), p.get("name")) for p in (ep_data.get("branch_policies") or ())
               if isinstance(p, dict)]
        ok_ep = bps == [("branch", "main")]
        checks.append(("gh_prod_env_lock", ok_ep, "main_only" if ok_ep else f"policies={bps}"))
    if admin_tok:
        il_code, il_data = _http_json(f"{base}/interaction-limits", headers=ahdrs)
        fp_code, fp_data = _http_json(
            f"{base}/actions/permissions/fork-pr-contributor-approval", headers=ahdrs)
        if il_code != 200 or fp_code != 200:
            checks.append(("gh_admin_switches", False, f"cannot_tell:http_{il_code}_{fp_code}"))
        else:
            il_ok = isinstance(il_data, dict) and il_data.get("limit") == "collaborators_only"
            fp_ok = isinstance(fp_data, dict) and (
                fp_data.get("approval_policy") == "all_external_contributors")
            checks.append(("gh_admin_switches", il_ok and fp_ok,
                           "ok" if il_ok and fp_ok else f"collab={il_ok},fork_approval={fp_ok}"))
        import formal.model.extractors.env_workflow as ew
        import scripts.probe_live_facts as plf
        env_keys, env_err = {}, ""
        for env_name in sorted(plf.GH_ENVS):
            ec, ed = _http_json(
                f"{base}/environments/{env_name}/secrets?per_page=100", headers=ahdrs)
            if ec == 404:
                env_keys[env_name] = []
            elif ec != 200 or not isinstance(ed, dict):
                env_err = f"cannot_tell:{env_name}_http_{ec}"
                break
            else:
                env_keys[env_name] = sorted(
                    {str(s["name"]) for s in (ed.get("secrets") or ()) if isinstance(s, dict)})
        if env_err:
            checks.append(("gh_env_secrets_drift", False, env_err))
        else:
            refs, _fb = ew.extract_wf_secret_refs(REPO_ROOT / ".github" / "workflows")
            orphans, missing = ew.compute_gh_env_key_diffs(env_keys, refs)
            ok_env = not orphans and not missing
            checks.append(("gh_env_secrets_drift", ok_env,
                           "in_sync" if ok_env else f"orphans={orphans},missing={missing}"))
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


def build_tfstate_archive_key(stack: str, etag: str, ts_utc: datetime | None = None) -> str:
    """Return immutable key keep/tfstate/<stack>/<YYYYMMDDTHHMMSSZ>-<etag>.tfstate."""
    val = str(stack or "").strip().strip("/")
    parts = [_SAFE_SEGMENT_RE.sub("-", p).strip("-") for p in val.split("/") if p and p != "."]
    if not val or ".." in val.split("/") or not parts or not all(parts):
        raise ValueError(f"invalid stack: {stack!r}")
    clean_etag = _SAFE_SEGMENT_RE.sub("-", str(etag or "").strip().strip('"')).strip("-")
    if not clean_etag:
        raise ValueError("etag must be non-empty")
    ts = (ts_utc or datetime.now(UTC)).astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"keep/tfstate/{'/'.join(parts)}/{ts}-{clean_etag}.tfstate"


def build_d1_archive_key(ts_utc: datetime | None = None, *, ext: str = "sql.gz") -> str:
    """Return immutable key keep/d1-ledger/<YYYYMMDDTHHMMSSZ>-sla.<ext>."""
    ts = (ts_utc or datetime.now(UTC)).astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"keep/d1-ledger/{ts}-sla.{str(ext or 'sql.gz').lstrip('.')}"


def _sql_literal(val: Any) -> str:
    if val is None:
        return "NULL"
    if isinstance(val, (bool, int)):
        return str(int(val))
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
    if not isinstance(export_doc, dict):
        raise ValueError("export_doc must be a JSON object")
    sla_rows, sched_rows = export_doc.get("sla_hourly"), export_doc.get("schedules")
    if not isinstance(sla_rows, list) or not isinstance(sched_rows, list):
        raise ValueError("export_doc must contain list fields 'sla_hourly' and 'schedules'")
    lines = ["BEGIN TRANSACTION;", _DDL_SLA_HOURLY, _DDL_SCHEDULES]
    for r in sla_rows:
        vals = ", ".join(_sql_literal(r[k] if k == "source" else int(r[k]))
                         for k in ("source", "hour_bucket", "expected", "received", "healthy"))
        lines.append("INSERT OR REPLACE INTO sla_hourly (source, hour_bucket, expected, received,"
                     + f" healthy) VALUES ({vals});")
    for r in sched_rows:
        v = (_sql_literal(r["name"]), _sql_literal(int(r["period_sec"])),
             _sql_literal(int(r["last_sent_sec"])),
             _sql_literal("{}" if r.get("meta_json") is None else r.get("meta_json", "{}")))
        lines.append("INSERT OR REPLACE INTO schedules (name, period_sec, last_sent_sec,"
                     + f" meta_json) VALUES ({', '.join(v)});")
    return "\n".join((*lines, "COMMIT;")) + "\n"


def _rclone_env(prefix: str, ep: str, ak: str, sk: str) -> dict[str, str]:
    p = f"RCLONE_CONFIG_{prefix}_"
    return {**os.environ, f"{p}TYPE": "s3", f"{p}PROVIDER": "Cloudflare", f"{p}ENDPOINT": ep,
            f"{p}ACCESS_KEY_ID": ak, f"{p}SECRET_ACCESS_KEY": sk, f"{p}NO_CHECK_BUCKET": "true"}


def _arch_err(msg: str) -> dict[str, Any]:
    return {"ok": False, "problems": [f"archive_failed({msg})"], "tfstate_archived": [],
            "tfstate_skipped": [], "d1_key": "", "d1_bytes": 0, "warnings": []}


def archive_tfstate_and_d1(
    cfg: dict[str, Any], *, now_utc: datetime | None = None,
    http_bytes_fn: Any = None, state_get_fn: Any = None, r2_put_fn: Any = None,
) -> dict[str, Any]:
    """Archive ETag-changed encrypted .tfstate blobs and gzipped D1 /sla-export to -meta."""
    now = (now_utc or datetime.now(UTC)).astimezone(UTC)
    arch = cfg.get("archive") if isinstance(cfg.get("archive"), dict) else {}
    gov = cfg.get("governance") if isinstance(cfg.get("governance"), dict) else {}
    b_bkp = str(gov.get("r2_backups_bucket") or "").strip()
    meta_bkt = str(arch.get("meta_bucket") or gov.get("r2_backups_meta_bucket")
                   or (f"{b_bkp}-meta" if b_bkp else "")).strip()
    if not meta_bkt:
        return _arch_err("missing_meta_bucket")
    rclone_bin = shutil.which("rclone")
    def _cfg(p: str) -> tuple[str, str, str]:
        return tuple(str(arch.get(f"{p}_s3_{k}") or "").rstrip("/") if k == "endpoint"
                     else str(arch.get(f"{p}_s3_{k}") or "")
                     for k in ("endpoint", "access_key", "secret_key"))  # type: ignore[return-value]
    m_ep, m_ak, m_sk = _cfg("meta")
    s_ep, s_ak, s_sk = _cfg("state")
    def _put(bkt: str, key: str, body: bytes, _ctype: str) -> tuple[int, str]:
        if not (rclone_bin and m_ep and m_ak and m_sk and bkt):
            return 0, "missing_rclone" if not rclone_bin else "missing_meta_s3_credentials"
        try:
            r = subprocess.run([rclone_bin, "rcat", f":s3:{bkt}/{key.lstrip('/')}"], input=body,
                               env=_rclone_env("DST", m_ep, m_ak, m_sk),
                               capture_output=True, timeout=60)
        except subprocess.TimeoutExpired:
            return 0, "rclone_timeout"
        return (200, "") if r.returncode == 0 else (502, f"rclone_rc_{r.returncode}")
    def _get_state(it: dict[str, Any]) -> tuple[int, bytes, str]:
        if url := str(it.get("source_url") or "").strip():
            c, body, rh = _http_bytes(url)
            et = str(rh.get("etag") or "").strip().strip('"')
            return c, body, et or (hashlib.sha256(body).hexdigest()[:16] if body else "")
        bkt, key = str(it.get("bucket") or "").strip(), str(it.get("key") or "").lstrip("/")
        if not (rclone_bin and s_ep and s_ak and s_sk and bkt and key):
            return 0, b"", "missing_rclone" if not rclone_bin else ""
        env = _rclone_env("SRC", s_ep, s_ak, s_sk)
        try:
            cat = subprocess.run([rclone_bin, "cat", f":s3:{bkt}/{key}"], env=env,
                                 capture_output=True, timeout=60)
            if cat.returncode != 0:
                return 502, b"", f"rclone_rc_{cat.returncode}"
            lsj = subprocess.run([rclone_bin, "lsjson", "--hash", f":s3:{bkt}/{key}"],
                                 env=env, capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            return 0, b"", "rclone_timeout"
        et = ""
        if lsj.returncode == 0:
            try:
                rows = json.loads(lsj.stdout or "[]")
                h = (rows[0].get("Hashes") or {}) if rows and isinstance(rows[0], dict) else {}
                et = str(h.get("md5") or h.get("MD5") or "").strip()
            except ValueError:
                et = ""  # malformed lsjson output falls back to content SHA-256
        return 200, cat.stdout, et or hashlib.sha256(cat.stdout).hexdigest()[:16]
    do_http, do_put = http_bytes_fn or _http_bytes, r2_put_fn or _put
    do_get = state_get_fn or _get_state
    problems, warnings, archived, skipped = [], [], [], []
    for it in (arch.get("state_objects") or ()):
        if not isinstance(it, dict):
            continue
        if not (stack := str(it.get("stack") or "").strip()):
            problems.append("archive_failed(missing_stack_name)")
            continue
        code, blob, etag = do_get(it)
        if code != 200 or not blob:
            problems.append(f"archive_failed(state_fetch:{stack}:{etag or f'http_{code}'})")
        elif not is_encrypted_opentofu_state(blob):
            problems.append(f"archive_failed(plaintext_tfstate_refused:{stack})")
        elif (last := str(it.get("last_etag") or "").strip().strip('"')) and etag == last:
            skipped.append(stack)
        else:
            key = build_tfstate_archive_key(
                stack, etag or hashlib.sha256(blob).hexdigest()[:16], now)
            pc, pe = do_put(meta_bkt, key, blob, "application/json")
            (archived.append(key) if 200 <= pc < 300
             else problems.append(f"archive_failed(state_put:{stack}:{pe or f'http_{pc}'})"))
    d1_key, d1_bytes = "", 0
    base_url, auth_tok = str(cfg.get("worker_base_url") or "").rstrip("/"), str(
        cfg.get("auth_token") or "").strip()
    if not (base_url and auth_tok):
        problems.append("archive_failed(missing_worker_auth_token)")
    else:
        sc, raw_gz, _rh = do_http(f"{base_url}/sla-export", method="GET", headers={
            "Authorization": f"Bearer {auth_tok}", "Accept": "application/gzip"})
        if sc != 200 or not raw_gz:
            problems.append(f"archive_failed(sla_export:http_{sc})")
        else:
            try:
                doc = json.loads(gzip.decompress(raw_gz).decode("utf-8"))
                if isinstance(doc, dict) and doc.get("schema_ready") is False:
                    raise RuntimeError("schema_not_ready")
                sql_gz = gzip.compress(render_d1_restore_sql(doc).encode("utf-8"), mtime=0)
            except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
                problems.append(f"archive_failed(sla_export_invalid:{type(exc).__name__})")
            else:
                d1_bytes = len(sql_gz)
                if d1_bytes >= MAX_SLA_EXPORT_BYTES:
                    warnings.append(f"sla_export_size_warning({d1_bytes}_bytes)")
                ck = build_d1_archive_key(now, ext="sql.gz")
                pc, pe = do_put(meta_bkt, ck, sql_gz, "application/gzip")
                if 200 <= pc < 300:
                    d1_key = ck
                else:
                    problems.append(f"archive_failed(d1_put:{pe or f'http_{pc}'})")
    return {"ok": not problems, "meta_bucket": meta_bkt, "tfstate_archived": archived,
            "tfstate_skipped": skipped, "d1_key": d1_key, "d1_bytes": d1_bytes,
            "warnings": warnings, "problems": problems}


def _check_r2_lock(acct: str, bkt: str, label: str, hdrs: dict[str, str]) -> tuple[str, bool, str]:
    code, body = _http_json(
        f"https://api.cloudflare.com/client/v4/accounts/{acct}/r2/buckets/{bkt}/lock", headers=hdrs)
    if code != 200 or not isinstance(body, dict) or not body.get("success"):
        return (label, False, f"cannot_tell:http_{code}")
    rules = (body.get("result") or {}).get("rules") or ()
    ok = any(
        isinstance(r, dict) and r.get("enabled") is True and not str(r.get("prefix") or "").strip()
        and int(((r.get("condition") or {}).get("maxAgeSeconds")) or 0) >= MIN_WORM_LOCK_SEC
        for r in rules
    )
    return (label, ok, f"rules={len(rules)}" if ok else "missing_enabled_65d_lock")


def _is_bucket_resource_key(rk: str, bucket: str) -> bool:
    prefix = "com.cloudflare.edge.r2.bucket."
    if not rk.startswith(prefix) or "*" in rk:
        return False
    pat = r"(?:[0-9a-f]{32}_[a-z0-9-]+_)?" + re.escape(bucket)
    return bool(re.fullmatch(pat, rk[len(prefix):]))


def _audit_token_specs(
    hdrs: dict[str, str], specs: tuple[tuple[str, str, tuple[str, ...]], ...]
) -> tuple[bool, list[str], str]:
    code, body = _http_json(
        "https://api.cloudflare.com/client/v4/user/tokens?per_page=50", headers=hdrs)
    if code != 200 or not isinstance(body, dict) or not body.get("success"):
        return False, [], f"cannot_tell:http_{code}"
    result = body.get("result") or ()
    info = body.get("result_info") or {}
    if isinstance(info, dict) and (
        int(info.get("total_pages") or 1) > 1 or int(info.get("count") or 0) > len(result)
    ):
        return False, [], "cannot_tell:truncated_tokens"
    by_name: dict[str, dict[str, Any]] = {}
    bad: list[str] = []
    dups: set[str] = set()
    for t in result:
        if not isinstance(t, dict) or t.get("status") != "active":
            continue
        tname = str(t.get("name"))
        if tname in by_name:
            dups.add(tname)
        else:
            by_name[tname] = t
    for name, must_have, forbidden in specs:
        if name in dups:
            bad.append(f"duplicate:{name}")
            continue
        if not (tok := by_name.get(name)):
            bad.append(f"missing:{name}")
            continue
        pols = [p for p in (tok.get("policies") or ()) if isinstance(p, dict)]
        allow_keys = [str(rk) for p in pols if p.get("effect", "allow") != "deny"
                      for rk in (p.get("resources") or {})]
        all_keys = [str(rk) for p in pols for rk in (p.get("resources") or {})]
        pgs = {str(pg.get("name")) for p in pols if p.get("effect", "allow") != "deny"
               for pg in (p.get("permission_groups") or ()) if isinstance(pg, dict)}
        if any(_is_bucket_resource_key(rk, fb) for fb in forbidden if fb for rk in all_keys):
            bad.append(f"cross_bucket:{name}")
        if not allow_keys or not all(_is_bucket_resource_key(rk, must_have) for rk in allow_keys):
            bad.append(f"wildcard_or_unscoped:{name}")
        if "Workers R2 Storage Write" in pgs:
            bad.append(f"acct_write:{name}")
    return (not bad), bad, ""


def _check_cf_token_isolation(
    b_prod: str, b_nonprod: str, b_bkp: str, b_bot: str, hdrs: dict[str, str],
    *, b_s3: str = "", b_meta: str = "", owner_hdrs: dict[str, str] | None = None,
    owner_token_specs: tuple[tuple[str, str], ...] | None = None,
) -> tuple[str, bool, str]:
    eff_s3 = b_s3 or (f"{b_bkp}-s3" if b_bkp else "")
    eff_meta = b_meta or (f"{b_bkp}-meta" if b_bkp else "")
    bkp_forb = tuple(x for x in (b_prod, b_bkp, eff_s3, eff_meta) if x)
    ai_specs = (("infra3-r2-state-nonprod", b_nonprod, bkp_forb),
                ("infra3-bot-memory-rw", b_bot, bkp_forb))
    _ai_ok, bad, ai_err = _audit_token_specs(hdrs, ai_specs)
    if ai_err:
        return ("cf_r2_token_isolation", False, ai_err)
    total = len(ai_specs)
    if owner_hdrs is not None:
        pairs = owner_token_specs or (("infra3-owner-prod00-w", b_bkp),
                                      ("infra3-owner-data00-w", eff_s3),
                                      ("infra3-owner-dokploy00-w", eff_meta),
                                      ("infra3-owner-watchdog-w", eff_meta))
        pool = {x for _, x in pairs if x} | {x for x in (b_prod, b_nonprod, b_bot) if x}
        o_specs = tuple((n, b, tuple(sorted(pool - {b}))) for n, b in pairs if b)
        _o_ok, o_bad, o_err = _audit_token_specs(owner_hdrs, o_specs)
        if o_err:
            return ("cf_r2_token_isolation", False, o_err)
        bad.extend(o_bad)
        total += len(o_specs)
    return ("cf_r2_token_isolation", not bad, ",".join(bad) if bad else f"{total}/{total} scoped")


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _list_cf_r2_prefix(
    acct: str, bkt: str, pfx: str, hdrs: dict[str, str]
) -> tuple[int, list[dict[str, Any]]]:
    items, cursor = [], ""
    for _ in range(10):
        qs = f"prefix={urllib.parse.quote(pfx, safe='')}&per_page=1000" + (
            f"&cursor={urllib.parse.quote(cursor, safe='')}" if cursor else "")
        code, body = _http_json(
            f"https://api.cloudflare.com/client/v4/accounts/{acct}/r2/buckets/{bkt}/objects?{qs}",
            headers=hdrs)
        if code != 200 or not isinstance(body, dict) or not body.get("success"):
            return code, []
        res = body.get("result")
        batch = (res.get("objects") or []) if isinstance(res, dict) else (
            res if isinstance(res, list) else [])
        items.extend(o for o in batch if isinstance(o, dict))
        info = body.get("result_info") or {}
        if not (isinstance(info, dict) and info.get("is_truncated") and info.get("cursor")):
            break
        cursor = str(info["cursor"])
    return 200, items


def _check_r2_prefix_freshness(
    bkt: str, prefixes: tuple[str, ...] | list[str], *, acct: str, hdrs: dict[str, str],
    max_age_sec: int = DEFAULT_PREFIX_MAX_AGE_SEC, now_utc: datetime | None = None,
    list_fn: Any = None,
) -> list[str]:
    """Verify every expected prefix independently has a fresh, non-empty latest object."""
    now = (now_utc or datetime.now(UTC)).astimezone(UTC)
    if not prefixes:
        return [f"empty_prefix_spec:{bkt}"]
    bad: list[str] = []
    for raw_pfx in prefixes:
        if not (pfx := str(raw_pfx or "").strip()):
            bad.append(f"empty_prefix_spec:{bkt}")
            continue
        code, objs = list_fn(bkt, pfx) if list_fn else _list_cf_r2_prefix(acct, bkt, pfx, hdrs)
        if code != 200:
            bad.append(f"cannot_tell:{bkt}/{pfx}:http_{code}")
            continue
        matching = [o for o in objs if str(o.get("key") or "").startswith(pfx)]
        if not matching:
            bad.append(f"empty:{bkt}/{pfx}")
            continue
        dated = [(dt, int(o["size"]) if isinstance(o.get("size"), (int, float)) else 0)
                 for o in matching
                 if (dt := _parse_iso_utc(o.get("last_modified") or o.get("uploaded"))) is not None]
        if not dated:
            bad.append(f"cannot_tell:{bkt}/{pfx}:bad_timestamp")
        elif (latest := max(dated, key=lambda pair: pair[0]))[1] <= 0:
            bad.append(f"zero_bytes:{bkt}/{pfx}")
        elif (now - latest[0]).total_seconds() > max_age_sec:
            bad.append(f"stale:{bkt}/{pfx}:{round((now - latest[0]).total_seconds() / 3600, 1)}h")
    return bad


def _check_cf_governance(
    gov: dict[str, Any], *, now_utc: datetime | None = None
) -> list[tuple[str, bool, str]]:
    def g(k: str, d: str = "") -> str:
        return str(gov.get(k) or d).strip()
    cf_tok, acct = g("cf_watchdog_ro_token"), g("cf_account_id")
    b_prod, b_nonprod = g("r2_state_prod_bucket"), g("r2_state_nonprod_bucket")
    b_bkp, b_bot = g("r2_backups_bucket"), g("r2_bot_bucket")
    b_s3 = g("r2_backups_s3_bucket", f"{b_bkp}-s3" if b_bkp else "")
    b_meta = g("r2_backups_meta_bucket", f"{b_bkp}-meta" if b_bkp else "")
    o_acct, o_tok = g("owner_cf_account_id"), g("owner_cf_watchdog_ro_token")
    if not all((cf_tok, acct, b_prod, b_nonprod, b_bkp, b_bot)):
        return [("cf_governance_config", False, "cannot_tell:missing_cf_governance_fields")]
    if not o_acct or not o_tok:
        return [("cf_r2_dual_account_split", False, "cannot_tell:missing_owner_cf_account")]
    hdrs, o_hdrs = {"Authorization": f"Bearer {cf_tok}"}, {"Authorization": f"Bearer {o_tok}"}
    split_ok = o_acct != acct
    a_code, a_body = _http_json(
        f"https://api.cloudflare.com/client/v4/accounts/{acct}/access/apps", headers=hdrs)
    if a_code != 200 or not isinstance(a_body, dict) or not a_body.get("success"):
        access_res = ("cf_access_apps", False, f"cannot_tell:http_{a_code}")
    else:
        cnt = len(a_body.get("result") or ())
        access_res = ("cf_access_apps", cnt >= int(gov.get("min_access_apps", 5)), f"count={cnt}")
    raw_ot = gov.get("owner_r2_token_specs")
    o_specs: tuple[tuple[str, str], ...] | None = None
    if isinstance(raw_ot, list):
        o_specs = tuple((str(it["name"]), str(it["bucket"])) for it in raw_ot
                        if isinstance(it, dict) and it.get("name") and it.get("bucket"))
    if isinstance(raw_ot, list) and len({n for n, _ in (o_specs or ())}) < 4:
        tok_res = ("cf_r2_token_isolation", False, "cannot_tell:insufficient_owner_token_specs")
    else:
        tok_res = _check_cf_token_isolation(b_prod, b_nonprod, b_bkp, b_bot, hdrs,
                                            b_s3=b_s3, b_meta=b_meta, owner_hdrs=o_hdrs,
                                            owner_token_specs=o_specs)
    max_age = int(gov.get("r2_prefix_max_age_sec", DEFAULT_PREFIX_MAX_AGE_SEC))
    meta_pfx = gov["meta_prefixes"] if "meta_prefixes" in gov else list(DEFAULT_META_PREFIXES)
    bkp_pfx = gov.get("backups_prefixes") if isinstance(gov.get("backups_prefixes"), list) else []
    s3_pfx = gov.get("s3_prefixes") if isinstance(gov.get("s3_prefixes"), list) else []
    fresh_bad = [
        err for bkt, pfxs in ((b_meta, meta_pfx), (b_bkp, bkp_pfx), (b_s3, s3_pfx))
        if pfxs or bkt == b_meta
        for err in _check_r2_prefix_freshness(
            bkt, pfxs, acct=o_acct, hdrs=o_hdrs, max_age_sec=max_age, now_utc=now_utc)
    ]
    if fresh_bad:
        p = "cannot_tell:" if any(x.startswith("cannot_tell:") for x in fresh_bad) else ""
        fresh_res = ("cf_r2_prefix_freshness", False, p + ",".join(fresh_bad))
    else:
        n = len(meta_pfx) + len(bkp_pfx) + len(s3_pfx)
        fresh_res = ("cf_r2_prefix_freshness", True, f"{n}/{n} fresh")
    return [
        ("cf_r2_dual_account_split", split_ok,
         "distinct_accounts" if split_ok else "same_account_forbidden"), access_res,
        _check_r2_lock(o_acct, b_bkp, "cf_r2_backups_worm", o_hdrs),
        _check_r2_lock(o_acct, b_s3, "cf_r2_s3_worm", o_hdrs),
        _check_r2_lock(o_acct, b_meta, "cf_r2_meta_worm", o_hdrs),
        _check_r2_lock(acct, b_bot, "cf_r2_bot_lock", hdrs), tok_res, fresh_res]


def assess_governance(
    cfg: dict[str, Any], *, repo: str, gh_token: str,
    offline: bool = False, require_config: bool = False,
) -> tuple[list[str], list[str]]:
    gov = cfg.get("governance")
    if not isinstance(gov, dict):
        return ([], []) if (not require_config and (offline or repo != GOV_PROD_REPO)) else (
            ["  - `governance_config`: `FAIL` (missing `governance` block in config)"],
            ["governance_config_missing"])
    results = [*_check_gh_governance(repo, gh_token, gov), *_check_cf_governance(gov)]
    lines = [f"  - Summary: `{sum(1 for _, ok, _ in results if ok)}/{len(results)} OK`"]
    problems: list[str] = []
    for name, ok, detail in results:
        lines.append(f"  - `{name}`: `{'OK' if ok else 'FAIL'}` ({detail})")
        if not ok:
            pfx = "governance_cannot_tell" if detail.startswith("cannot_tell:") else (
                "governance_drift")
            problems.append(f"{pfx}({name}:{detail})")
    return lines, problems


def _feishu_card(title: str, lines: list[str], problems: list[str]) -> dict[str, Any]:
    return {"config": {"wide_screen_mode": True},
            "header": {"title": {"tag": "plain_text", "content": title},
                       "template": "red" if problems else "green"},
            "elements": [{"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(lines)}}]}


def build_report_card(
    mode: str, status: dict[str, Any], ledger: dict[str, Any], problems: list[str],
    promo: str, governance_lines: list[str] | None = None,
) -> dict[str, Any]:
    state_txt = "DEGRADED" if problems else "HEALTHY"
    hb = ((status.get("heartbeats") or {}).get("production:platform-alerting-probes")) or {}
    summary = hb.get("summary") or {}
    d1_p = ((status.get("sla_rollups") or {}).get("production:platform-alerting-probes")) or {}
    r7, r30 = d1_p.get("hours_7d") or {}, d1_p.get("hours_30d") or {}
    if int(r7.get("expected") or 0) > 0 or int(r30.get("expected") or 0) > 0:
        a7, a30, den, tag = r7, r30, "expected", " (D1 hourly)"
    else:
        a7, a30, den, tag = summary.get("days_7d") or {}, summary.get("days_30d") or {}, "total", ""
    lines = [
        f"**Status:** `{state_txt}` ({mode} report)",
        f"**Worker:** ok=`{status.get('ok')}` age=`{status.get('age_sec')}s`",
        f"**In-band checks:** 7d={a7.get('healthy', 0)}/{a7.get(den, 0)} · "
        f"30d={a30.get('healthy', 0)}/{a30.get(den, 0)}{tag}",
        f"**SLA (R-003):** 365d=`{ledger['trailing_365d_availability_pct']}%` "
        f"({ledger['trailing_365d_downtime_hours']}h / {ledger['annual_budget_hours']}h budget)",
        f"**Release pin:** {promo}",
    ]
    hosts = summary.get("hosts") or {}
    if hosts:
        lines.append("**Hosts:**\n" + "\n".join(
            f"  - `{h}`: disk={v.get('disk')}% bkp_h={v.get('bkp_h')} age={v.get('age_s')}s"
            for h, v in sorted(hosts.items())))
    if governance_lines:
        lines.append("**Governance & Permissions:**\n" + "\n".join(governance_lines))
    if problems:
        lines.append("**Findings:**\n" + "\n".join(f"  - {p}" for p in problems))
    return _feishu_card(f"[infra3] {mode.title()} Stability Report ({state_txt})", lines, problems)


def build_governance_card(
    governance_lines: list[str], problems: list[str], promo: str
) -> dict[str, Any]:
    state_txt = "DEGRADED" if problems else "HEALTHY"
    lines = [f"**Status:** `{state_txt}` (on-demand governance check)", f"**Release pin:** {promo}"]
    if governance_lines:
        lines.append("**Governance & Permissions:**\n" + "\n".join(governance_lines))
    if problems:
        lines.append("**Findings:**\n" + "\n".join(f"  - {p}" for p in problems))
    return _feishu_card(f"[infra3] Governance Check ({state_txt})", lines, problems)


def resolve_request_options(args: argparse.Namespace) -> dict[str, Any]:
    raw_json = (args.request_json if args.request_json is not None
                else os.environ.get("WATCHDOG_TRIGGER_JSON", "")).strip()
    payload: dict[str, Any] = {}
    if raw_json and raw_json != "null":
        try:
            parsed = json.loads(raw_json)
        except ValueError as exc:
            raise ValueError(f"invalid request JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("request JSON must be an object")
        payload = parsed
    req_type = str(args.request_type or payload.get("request_type") or "report").strip()
    mode = str(args.mode or payload.get("mode") or "daily").strip()
    if req_type not in REQUEST_TYPES or mode not in REPORT_MODES:
        raise ValueError(f"unsupported request_type={req_type!r} mode={mode!r}")
    raw_target = args.target if args.target is not None else payload.get("target")
    target = "" if raw_target is None else str(raw_target).strip()
    if len(target) > 200 or any(ch.isspace() or ord(ch) < 32 for ch in target):
        raise ValueError("invalid target identifier")
    force_val = payload.get("force_notify")
    return {"request_type": req_type, "mode": mode, "target": target,
            "force_notify": bool(args.force_notify) or (
                force_val is True or str(force_val).strip().lower() in ("1", "true"))}


def _run_worker_trigger(
    cfg: dict[str, Any], *, request_type: str, target: str, force_notify: bool, dry_run: bool
) -> int:
    if request_type in ("notify_test", "email_heartbeat") and dry_run:
        print(json.dumps({"request_type": request_type, "dry_run": True,
                          "ok": True, "skipped_delivery": True}, indent=2))
        return 0
    worker_map = {"worker_probe": "probe", "worker_evaluate": "evaluate",
                  "worker_run": "evaluate" if dry_run else "run",
                  "notify_test": "notify_test", "email_heartbeat": "email_heartbeat"}
    worker_type = worker_map[request_type]
    base_url = str(cfg.get("worker_base_url") or "").rstrip("/")
    tok = str(cfg.get("auth_token") or cfg.get("status_token") or "").strip()
    if not (base_url and tok):
        print("ERROR: worker_base_url and auth_token/status_token are required", file=sys.stderr)
        return 1
    body: dict[str, Any] = {"type": worker_type}
    if target:
        body["target"] = target
    if force_notify and worker_type == "run":
        body["force_notify"] = True
    code, resp_body = _http_json(f"{base_url}/trigger", method="POST",
                                 headers={"Authorization": f"Bearer {tok}"}, body=body)
    ok = 200 <= code < 300
    safe_resp: dict[str, Any] = {}
    if isinstance(resp_body, dict):
        for k in ("type", "ok", "delivery_ok", "tri_state", "checked", "notified",
                  "channels", "error"):
            if k in resp_body:
                safe_resp[k] = resp_body[k]
        for lk, ck in (("failures", "failure_count"), ("target_failures", "target_failure_count"),
                       ("heartbeat_failures", "heartbeat_failure_count"),
                       ("suppressed", "suppressed_count")):
            if isinstance(resp_body.get(lk), list):
                safe_resp[ck] = len(resp_body[lk])
    print(json.dumps({"request_type": request_type, "dry_run": dry_run, "ok": ok,
                      "worker_http_status": code, "worker_response": safe_resp}, indent=2))
    return 0 if ok else 1


def send_feishu_report(cfg: dict[str, Any], card: dict[str, Any]) -> None:
    api_base = str(cfg.get("feishu_api_base") or "https://open.feishu.cn").rstrip("/")
    app_id = str(cfg.get("feishu_app_id") or "").strip()
    app_secret = str(cfg.get("feishu_app_secret") or "").strip()
    chat_id = str(cfg.get("feishu_reports_chat_id") or "").strip()
    if not (app_id and app_secret and chat_id):
        raise RuntimeError("missing feishu report credentials")
    st, tok = _http_json(f"{api_base}/open-apis/auth/v3/tenant_access_token/internal",
                         method="POST", body={"app_id": app_id, "app_secret": app_secret})
    if st != 200 or tok.get("code", -1) != 0:
        raise RuntimeError(f"feishu_token_failed status={st} code={tok.get('code')}")
    st, msg = _http_json(
        f"{api_base}/open-apis/im/v1/messages?receive_id_type=chat_id", method="POST",
        headers={"Authorization": f"Bearer {tok['tenant_access_token']}"},
        body={"receive_id": chat_id, "msg_type": "interactive", "content": json.dumps(card)})
    if st != 200 or msg.get("code", -1) != 0:
        raise RuntimeError(f"feishu_report_failed status={st} code={msg.get('code')}")


def sync_fallback_issue(problems: list[str], *, repo: str, token: str) -> None:
    if not (repo and token):
        return
    hdr = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    st, issues = _http_json(
        f"https://api.github.com/repos/{repo}/issues?state=open&per_page=100", headers=hdr)
    if st != 200 or not isinstance(issues, list):
        return
    existing = next((i for i in issues if i.get("title") == ISSUE_TITLE), None)
    now_str = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    if problems:
        safe_codes = sanitize_public_problems(problems)
        check_names = extract_public_check_names(problems)
        lines = [f"- `{code}`" for code in safe_codes]
        if check_names:
            lines.append("- Failing checks: " + ", ".join(f"`{n}`" for n in check_names))
        body = (f"Observed at `{now_str}`:\n\n" + "\n".join(lines)
                + "\n\nThis issue closes automatically once the scheduled report succeeds.")
        if existing:
            _http_json(f"https://api.github.com/repos/{repo}/issues/{existing['number']}/comments",
                       method="POST", headers=hdr, body={"body": body})
        else:
            _http_json(f"https://api.github.com/repos/{repo}/issues", method="POST",
                       headers=hdr, body={"title": ISSUE_TITLE, "body": body})
    elif existing:
        res_msg = f"Resolved at `{now_str}`: watchdog and report checks are healthy."
        _http_json(f"https://api.github.com/repos/{repo}/issues/{existing['number']}/comments",
                   method="POST", headers=hdr, body={"body": res_msg})
        _http_json(f"https://api.github.com/repos/{repo}/issues/{existing['number']}",
                   method="PATCH", headers=hdr, body={"state": "closed"})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag, kw in (("--request-type", {"choices": REQUEST_TYPES}),
                     ("--mode", {"choices": REPORT_MODES}), ("--target", {}),
                     ("--request-json", {}), ("--status-file", {"type": Path}),
                     ("--outages-file", {"type": Path})):
        parser.add_argument(flag, default=None, **kw)
    for flag in ("--force-notify", "--dry-run", "--bootstrap-skip-if-unconfigured"):
        parser.add_argument(flag, action="store_true")
    parser.add_argument("--priors", type=Path, default=REPO_ROOT / "formal/pinned/priors.yaml")
    args = parser.parse_args(argv)
    try:
        req = resolve_request_options(args)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    request_type, mode, target, force_notify = (
        req["request_type"], req["mode"], req["target"], req["force_notify"])
    cfg = load_config()
    offline = bool(args.status_file and args.outages_file)
    if not offline and not cfg and not (
        request_type in ("notify_test", "email_heartbeat") and args.dry_run
    ):
        if args.dry_run and args.bootstrap_skip_if_unconfigured:
            print("SKIP: WATCHDOG_REPORT_CONFIG_JSON not configured during dry-run bootstrap")
            return 0
        print("ERROR: WATCHDOG_REPORT_CONFIG_JSON is required", file=sys.stderr)
        return 1
    repo, gh_token = os.environ.get("GITHUB_REPOSITORY", ""), os.environ.get("GITHUB_TOKEN", "")
    if request_type in ("worker_probe", "worker_evaluate", "worker_run",
                        "notify_test", "email_heartbeat"):
        return _run_worker_trigger(cfg, request_type=request_type, target=target,
                                   force_notify=force_notify, dry_run=bool(args.dry_run))
    if request_type == "archive":
        if args.dry_run:
            print(json.dumps({"request_type": "archive", "dry_run": True, "ok": True,
                              "skipped_writes": True}, indent=2))
            return 0
        arch_res = archive_tfstate_and_d1(cfg)
        if not arch_res["ok"]:
            sync_fallback_issue(arch_res["problems"], repo=repo, token=gh_token)
        print(json.dumps({"request_type": "archive", **arch_res}, indent=2))
        return 0 if arch_res["ok"] else 1
    def _send_and_print(card: dict[str, Any], probs: list[str], **extra: Any) -> int:
        if args.dry_run:
            print(json.dumps({"request_type": request_type, "ok": not probs,
                              "problems": probs, **extra, "card": card}, indent=2))
            return 0
        send_feishu_report(cfg, card)
        print(json.dumps({"request_type": request_type, "ok": not probs,
                          "problems": probs, "delivered": True}, indent=2))
        return 0 if not probs else 1

    if request_type == "governance":
        gl, probs = assess_governance(
            cfg, repo=repo, gh_token=gh_token, offline=offline, require_config=not offline)
        return _send_and_print(build_governance_card(gl, probs, promotion_note()), probs,
                               sanitized_problems=sanitize_public_problems(probs))

    now_ms = int(datetime.now(UTC).timestamp() * 1000)
    if offline:
        status = json.loads(args.status_file.read_text(encoding="utf-8"))
        outages = json.loads(args.outages_file.read_text(encoding="utf-8")).get("outages") or []
    else:
        base_url = str(cfg.get("worker_base_url") or "").rstrip("/")
        hdr = {"Authorization": f"Bearer {str(cfg.get('status_token') or '').strip()}"}
        s_code, status = _http_json(f"{base_url}/status", headers=hdr)
        o_code, o_data = _http_json(f"{base_url}/outages", headers=hdr)
        if s_code != 200 or o_code != 200:
            probs = [f"worker_api_error status_http={s_code} outages_http={o_code}"]
            if request_type == "report" and not args.dry_run:
                sync_fallback_issue(probs, repo=repo, token=gh_token)
            print("ERROR: " + probs[0], file=sys.stderr)
            return 1
        outages = o_data.get("outages") or []
    with tempfile.TemporaryDirectory() as td:
        inc_tmp = Path(td) / "incidents.jsonl"
        inc_tmp.write_text("\n".join(json.dumps(x) for x in outages_to_incidents(
            outages, now_ms)) + "\n", encoding="utf-8")
        ledger = compute_ledger(args.priors, inc_tmp)
    if request_type == "health":
        probs = assess_watchdog_health(status)
        return _send_and_print(build_report_card("on-demand", status, ledger, probs,
                                                 promotion_note()), probs, ledger=ledger)
    gov_lines, gov_problems = assess_governance(cfg, repo=repo, gh_token=gh_token, offline=offline)
    problems = [*assess_watchdog_health(status), *gov_problems]
    card = build_report_card(mode, status, ledger, problems, promotion_note(), gov_lines)
    if args.dry_run:
        print(json.dumps({"problems": problems, "ledger": ledger, "card": card}, indent=2))
        return 0
    delivery_err = ""
    try:
        send_feishu_report(cfg, card)
    except Exception as exc:
        delivery_err = f"report_delivery_failed({exc})"
        problems.append(delivery_err)
    hb_ok, base_url = False, str(cfg.get("worker_base_url") or "").rstrip("/")
    if base_url and (hb_tok := str(cfg.get("heartbeat_token") or "").strip()):
        hb_st, hb_body = _http_json(
            f"{base_url}/heartbeat", method="POST", headers={"Authorization": f"Bearer {hb_tok}"},
            body={"schema": 2, "environment": "production", "name": "ops-checks-scheduler",
                  "ok": not delivery_err, "report_mode": mode,
                  "detail": delivery_err or f"{mode}_report_sent"})
        hb_ok = 200 <= hb_st < 300
        if not hb_ok:
            problems.append(
                f"scheduler_heartbeat_failed(status={hb_st}, err={hb_body.get('error')})")
    if hb_ok and not delivery_err:
        st_tok = str(cfg.get("status_token") or "").strip()
        if not offline and base_url and st_tok:
            st_code, st_body = _http_json(
                f"{base_url}/status", headers={"Authorization": f"Bearer {st_tok}"})
            status = st_body if 200 <= st_code < 300 and isinstance(st_body, dict) else status
        problems = [*assess_watchdog_health(
            status, ignore_alert_ids=frozenset({"production:ops-checks-scheduler:heartbeat-stale"}),
        ), *gov_problems]
    sync_fallback_issue(problems, repo=repo, token=gh_token)
    print(json.dumps({"request_type": "report", "mode": mode, "ok": not problems,
                      "codes": sanitize_public_problems(problems),
                      "failed_checks": extract_public_check_names(problems)}, indent=2))
    if delivery_err:
        print(f"ERROR: {delivery_err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
