#!/usr/bin/env python3
"""Scheduled daily/weekly/monthly report and Worker watchdog audit (R-003, R-022)."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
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
            if isinstance(row, dict) and row.get("name") == "platform-alerting-probes":
                if (val := int(row["maxAgeSeconds"])) > 0:
                    return val
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return 180


MAX_WORKER_AGE_SEC = 480
MAX_PROD_HB_AGE_SEC = _load_prod_hb_max_age_sec()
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
)
KNOWN_GOVERNANCE_CHECKS = frozenset(
    {
        "governance_config",
        "gh_governance",
        "gh_main_ruleset",
        "gh_owner_bypass",
        "gh_prod_env_lock",
        "gh_admin_switches",
        "gh_env_secrets_drift",
        "cf_governance_config",
        "cf_access_apps",
        "cf_r2_backups_worm",
        "cf_r2_bot_lock",
        "cf_r2_token_isolation",
    }
)
_GOV_CHECK_RE = re.compile(r"^governance_(?:drift|cannot_tell)\(([a-z0-9_]+):")
MIN_WORM_LOCK_SEC = 2592000
GOV_PROD_REPO = "wangzitian0/infra3"
REPORT_MODES = ("daily", "weekly", "monthly")
REQUEST_TYPES = (
    "report",
    "governance",
    "health",
    "worker_probe",
    "worker_evaluate",
    "worker_run",
    "notify_test",
    "email_heartbeat",
)


def sanitize_public_problems(problems: list[str]) -> list[str]:
    """Map raw findings to closed enum fault codes for public issue hygiene (Q39, R-017)."""
    codes: list[str] = []
    for item in problems:
        raw = str(item)
        matched = next(
            (enum_code for prefix, enum_code in PUBLIC_PROBLEM_CODES if raw.startswith(prefix)),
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
        name = ""
        if raw == "governance_config_missing":
            name = "governance_config"
        elif m := _GOV_CHECK_RE.match(raw):
            cand = m.group(1)
            if cand in KNOWN_GOVERNANCE_CHECKS:
                name = cand
        if name and name not in names:
            names.append(name)
    return names


def _http_json(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
    timeout: float = 15.0,
) -> tuple[int, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Accept": "application/json", "User-Agent": "infra3-watchdog-report/1.0"}
    if body is not None:
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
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


def load_config() -> dict[str, Any]:
    raw = (os.environ.get("WATCHDOG_REPORT_CONFIG_JSON") or "").strip()
    if not raw:
        return {}
    data = json.loads(raw)
    return data if isinstance(data, dict) else {}


def outages_to_incidents(outages: list[dict[str, Any]], now_ms: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for o in outages:
        start_ms = o.get("start")
        if not isinstance(start_ms, (int, float)):
            continue
        end_ms = o.get("end") if isinstance(o.get("end"), (int, float)) else now_ms
        dur_min = max(0.0, (float(end_ms) - float(start_ms)) / 60000.0)
        ts = datetime.fromtimestamp(float(start_ms) / 1000.0, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        out.append({"timestamp": ts, "duration_minutes": round(dur_min, 2)})
    return out


def assess_watchdog_health(
    status: dict[str, Any], *, ignore_alert_ids: frozenset[str] = frozenset()
) -> list[str]:
    problems: list[str] = []
    age = status.get("age_sec")
    tri = status.get("tri_state")
    if not status.get("ok") or tri == "UNKNOWN" or age is None or int(age) > MAX_WORKER_AGE_SEC:
        problems.append(f"worker_unhealthy_or_stale(ok={status.get('ok')}, tri={tri}, age={age})")
    prod_hb = (status.get("heartbeats") or {}).get("production:platform-alerting-probes")
    if not isinstance(prod_hb, dict):
        problems.append("missing_prod_probe_heartbeat")
    else:
        raw_hb_age = prod_hb.get("age_sec")
        hb_age = (
            int(raw_hb_age)
            if isinstance(raw_hb_age, (int, float)) and not isinstance(raw_hb_age, bool)
            else 999999
        )
        if hb_age > MAX_PROD_HB_AGE_SEC:
            problems.append(f"prod_probe_heartbeat_stale({hb_age}s)")
        p_ok, p_tri = prod_hb.get("ok"), prod_hb.get("tri_state")
        if p_ok is False:
            problems.append(f"prod_alert_pipeline_unhealthy({prod_hb.get('detail')})")
        elif p_ok is not True or p_tri in ("UNKNOWN", "FAULT"):
            problems.append(f"prod_probe_heartbeat_unknown(tri_state={p_tri}, ok={p_ok})")
    if status.get("active_alerts"):
        rem = sorted(set(status["active_alerts"].keys()) - set(ignore_alert_ids))
        if rem:
            problems.append(f"active_alerts={rem}")
    return problems


def promotion_note(root: Path = REPO_ROOT) -> str:
    prod_path = root / "production.json"
    if not prod_path.is_file():
        return "production.json missing"
    try:
        pin = json.loads(prod_path.read_text(encoding="utf-8")).get("iac", "")
        head = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
        ).strip()
        if pin and head:
            if pin == head:
                return f"in sync ({pin[:8]})"
            return f"pending promotion (main={head[:8]}, prod={pin[:8]})"
    except Exception:
        pass
    return "unknown"


def _check_gh_governance(
    repo: str, token: str, gov: dict[str, Any]
) -> list[tuple[str, bool, str]]:
    if not repo:
        return [("gh_governance", False, "cannot_tell:missing_repo")]
    hdrs: dict[str, str] = {"Accept": "application/vnd.github+json"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    base = f"https://api.github.com/repos/{repo}"
    admin_tok = str(gov.get("gh_admin_ro_token") or "").strip()
    ahdrs = (
        {"Authorization": f"Bearer {admin_tok}", "Accept": "application/vnd.github+json"}
        if admin_tok
        else {}
    )
    rs_hdrs = ahdrs if admin_tok else hdrs
    checks: list[tuple[str, bool, str]] = []
    rs_code, rs_list = _http_json(f"{base}/rulesets", headers=rs_hdrs)
    if rs_code != 200 or not isinstance(rs_list, list):
        checks.append(("gh_main_ruleset", False, f"cannot_tell:http_{rs_code}"))
    else:
        from scripts.probe_live_facts import (
            REQUIRED_MAIN_CHECKS,
            _is_active_default_branch_ruleset,
            main_grants_admin_bypass,
            main_requires_checks,
            main_requires_codeowner,
        )

        active_rulesets: list[dict[str, Any]] = []
        rs_err = ""
        for item in rs_list:
            if not isinstance(item, dict) or item.get("enforcement") != "active":
                continue
            d_code, rs = _http_json(f"{base}/rulesets/{item.get('id')}", headers=rs_hdrs)
            if d_code != 200 or not isinstance(rs, dict):
                rs_err = f"cannot_tell:ruleset_http_{d_code}"
                continue
            active_rulesets.append(rs)
        co_ok = main_requires_codeowner(active_rulesets)
        chk_ok = main_requires_checks(active_rulesets, REQUIRED_MAIN_CHECKS)
        byp_ok = main_grants_admin_bypass(active_rulesets)
        if rs_err and not (co_ok and chk_ok):
            checks.append(("gh_main_ruleset", False, rs_err))
        elif co_ok and chk_ok:
            checks.append(("gh_main_ruleset", True, "codeowners+ci+iac_gate"))
        else:
            checks.append(("gh_main_ruleset", False, f"codeowners={co_ok},checks_ok={chk_ok}"))
        default_rulesets = [
            rs for rs in active_rulesets if _is_active_default_branch_ruleset(rs)
        ]
        if byp_ok:
            checks.append(("gh_owner_bypass", True, "admin_bypass"))
        elif rs_err:
            checks.append(("gh_owner_bypass", False, rs_err))
        elif default_rulesets and any(
            not isinstance(rs.get("bypass_actors"), list) for rs in default_rulesets
        ):
            checks.append(("gh_owner_bypass", False, "cannot_tell:missing_bypass_actors"))
        else:
            checks.append(("gh_owner_bypass", False, "missing_bypass"))

    ep_code, ep_data = _http_json(
        f"{base}/environments/production/deployment-branch-policies", headers=hdrs
    )
    if ep_code != 200 or not isinstance(ep_data, dict):
        checks.append(("gh_prod_env_lock", False, f"cannot_tell:http_{ep_code}"))
    else:
        bps = [
            (p.get("type"), p.get("name"))
            for p in (ep_data.get("branch_policies") or ())
            if isinstance(p, dict)
        ]
        ok_ep = bps == [("branch", "main")]
        checks.append(("gh_prod_env_lock", ok_ep, "main_only" if ok_ep else f"policies={bps}"))

    if admin_tok:
        il_code, il_data = _http_json(f"{base}/interaction-limits", headers=ahdrs)
        fp_code, fp_data = _http_json(
            f"{base}/actions/permissions/fork-pr-contributor-approval", headers=ahdrs
        )
        if il_code != 200 or fp_code != 200:
            checks.append(("gh_admin_switches", False, f"cannot_tell:http_{il_code}_{fp_code}"))
        else:
            il_ok = isinstance(il_data, dict) and il_data.get("limit") == "collaborators_only"
            fp_ok = (
                isinstance(fp_data, dict)
                and fp_data.get("approval_policy") == "all_external_contributors"
            )
            ok_adm = il_ok and fp_ok
            detail = "ok" if ok_adm else f"collab={il_ok},fork_approval={fp_ok}"
            checks.append(("gh_admin_switches", ok_adm, detail))
        from formal.model.extractors.env_workflow import (
            compute_gh_env_key_diffs,
            extract_wf_secret_refs,
        )
        from scripts.probe_live_facts import GH_ENVS

        env_keys: dict[str, list[str]] = {}
        env_err = ""
        for env_name in sorted(GH_ENVS):
            ec, ed = _http_json(
                f"{base}/environments/{env_name}/secrets?per_page=100", headers=ahdrs
            )
            if ec == 404:
                env_keys[env_name] = []
            elif ec != 200 or not isinstance(ed, dict):
                env_err = f"cannot_tell:{env_name}_http_{ec}"
                break
            else:
                env_keys[env_name] = sorted(
                    {str(s["name"]) for s in (ed.get("secrets") or ()) if isinstance(s, dict)}
                )
        if env_err:
            checks.append(("gh_env_secrets_drift", False, env_err))
        else:
            refs, _fb = extract_wf_secret_refs(REPO_ROOT / ".github" / "workflows")
            orphans, missing = compute_gh_env_key_diffs(env_keys, refs)
            ok_env = not orphans and not missing
            detail = "in_sync" if ok_env else f"orphans={orphans},missing={missing}"
            checks.append(("gh_env_secrets_drift", ok_env, detail))
    return checks


def _check_r2_lock(
    acct: str, bucket: str, label: str, hdrs: dict[str, str]
) -> tuple[str, bool, str]:
    code, body = _http_json(
        f"https://api.cloudflare.com/client/v4/accounts/{acct}/r2/buckets/{bucket}/lock",
        headers=hdrs,
    )
    if code != 200 or not isinstance(body, dict) or not body.get("success"):
        return (label, False, f"cannot_tell:http_{code}")
    rules = ((body.get("result") or {}).get("rules") or ())
    ok = any(
        isinstance(r, dict)
        and r.get("enabled") is True
        and int(((r.get("condition") or {}).get("maxAgeSeconds")) or 0) >= MIN_WORM_LOCK_SEC
        for r in rules
    )
    return (label, ok, f"rules={len(rules)}" if ok else "missing_enabled_30d_lock")


def _is_bucket_resource_key(rk: str, bucket: str) -> bool:
    prefix = "com.cloudflare.edge.r2.bucket."
    if not rk.startswith(prefix) or "*" in rk:
        return False
    suffix = rk[len(prefix) :]
    pattern = r"(?:[0-9a-f]{32}_[a-z0-9-]+_)?" + re.escape(bucket)
    return bool(re.fullmatch(pattern, suffix))


def _check_cf_token_isolation(
    b_prod: str, b_nonprod: str, b_bkp: str, b_bot: str, hdrs: dict[str, str]
) -> tuple[str, bool, str]:
    code, body = _http_json(
        "https://api.cloudflare.com/client/v4/user/tokens?per_page=50", headers=hdrs
    )
    if code != 200 or not isinstance(body, dict) or not body.get("success"):
        return ("cf_r2_token_isolation", False, f"cannot_tell:http_{code}")
    by_name = {
        str(t.get("name")): t
        for t in (body.get("result") or ())
        if isinstance(t, dict) and t.get("status") == "active"
    }
    specs = (
        ("infra3-r2-state-nonprod", b_nonprod, (b_prod, b_bkp)),
        ("infra3-bot-memory-rw", b_bot, (b_prod, b_bkp)),
        ("infra3-backups-runtime-rw", b_bkp, ()),
    )
    bad: list[str] = []
    for name, must_have, forbidden in specs:
        tok = by_name.get(name)
        if not tok:
            bad.append(f"missing:{name}")
            continue
        pols = [p for p in (tok.get("policies") or ()) if isinstance(p, dict)]
        allow_keys = [
            str(rk)
            for p in pols
            if p.get("effect", "allow") != "deny"
            for rk in (p.get("resources") or {})
        ]
        all_keys = [str(rk) for p in pols for rk in (p.get("resources") or {})]
        pg_names = {
            str(pg.get("name"))
            for p in pols
            if p.get("effect", "allow") != "deny"
            for pg in (p.get("permission_groups") or ())
            if isinstance(pg, dict)
        }
        if any(fb in rk for fb in forbidden for rk in all_keys):
            bad.append(f"cross_bucket:{name}")
        if not allow_keys or not all(_is_bucket_resource_key(rk, must_have) for rk in allow_keys):
            bad.append(f"wildcard_or_unscoped:{name}")
        if "Workers R2 Storage Write" in pg_names:
            bad.append(f"acct_write:{name}")
    if bad:
        return ("cf_r2_token_isolation", False, ",".join(bad))
    return ("cf_r2_token_isolation", True, "3/3 scoped")


def _check_cf_governance(gov: dict[str, Any]) -> list[tuple[str, bool, str]]:
    cf_tok = str(gov.get("cf_watchdog_ro_token") or "").strip()
    acct = str(gov.get("cf_account_id") or "").strip()
    b_prod = str(gov.get("r2_state_prod_bucket") or "").strip()
    b_nonprod = str(gov.get("r2_state_nonprod_bucket") or "").strip()
    b_bkp = str(gov.get("r2_backups_bucket") or "").strip()
    b_bot = str(gov.get("r2_bot_bucket") or "").strip()
    if not all((cf_tok, acct, b_prod, b_nonprod, b_bkp, b_bot)):
        return [("cf_governance_config", False, "cannot_tell:missing_cf_governance_fields")]
    hdrs = {"Authorization": f"Bearer {cf_tok}"}
    min_apps = int(gov.get("min_access_apps", 5))
    a_code, a_body = _http_json(
        f"https://api.cloudflare.com/client/v4/accounts/{acct}/access/apps", headers=hdrs
    )
    if a_code != 200 or not isinstance(a_body, dict) or not a_body.get("success"):
        access_res = ("cf_access_apps", False, f"cannot_tell:http_{a_code}")
    else:
        cnt = len(a_body.get("result") or ())
        access_res = ("cf_access_apps", cnt >= min_apps, f"count={cnt}")
    return [
        access_res,
        _check_r2_lock(acct, b_bkp, "cf_r2_backups_worm", hdrs),
        _check_r2_lock(acct, b_bot, "cf_r2_bot_lock", hdrs),
        _check_cf_token_isolation(b_prod, b_nonprod, b_bkp, b_bot, hdrs),
    ]


def assess_governance(
    cfg: dict[str, Any],
    *,
    repo: str,
    gh_token: str,
    offline: bool = False,
    require_config: bool = False,
) -> tuple[list[str], list[str]]:
    gov = cfg.get("governance")
    if not isinstance(gov, dict):
        if not require_config and (offline or repo != GOV_PROD_REPO):
            return [], []
        return (
            ["  - `governance_config`: `FAIL` (missing `governance` block in config)"],
            ["governance_config_missing"],
        )
    results = [
        *_check_gh_governance(repo, gh_token, gov),
        *_check_cf_governance(gov),
    ]
    ok_count = sum(1 for _name, ok, _detail in results if ok)
    lines = [f"  - Summary: `{ok_count}/{len(results)} OK`"]
    problems: list[str] = []
    for name, ok, detail in results:
        tag = "OK" if ok else "FAIL"
        lines.append(f"  - `{name}`: `{tag}` ({detail})")
        if not ok:
            prefix = (
                "governance_cannot_tell"
                if detail.startswith("cannot_tell:")
                else "governance_drift"
            )
            problems.append(f"{prefix}({name}:{detail})")
    return lines, problems


def build_report_card(
    mode: str,
    status: dict[str, Any],
    ledger: dict[str, Any],
    problems: list[str],
    promo: str,
    governance_lines: list[str] | None = None,
) -> dict[str, Any]:
    template = "red" if problems else "green"
    state_txt = "DEGRADED" if problems else "HEALTHY"
    hb = ((status.get("heartbeats") or {}).get("production:platform-alerting-probes")) or {}
    summary = hb.get("summary") or {}
    w7 = summary.get("days_7d") or {}
    w30 = summary.get("days_30d") or {}
    hosts = summary.get("hosts") or {}
    host_lines = [
        f"  - `{h}`: disk={v.get('disk')}% bkp_h={v.get('bkp_h')} age={v.get('age_s')}s"
        for h, v in sorted(hosts.items())
    ]
    d1_p = ((status.get("sla_rollups") or {}).get("production:platform-alerting-probes")) or {}
    r7, r30 = d1_p.get("hours_7d") or {}, d1_p.get("hours_30d") or {}
    if int(r7.get("expected") or 0) > 0 or int(r30.get("expected") or 0) > 0:
        a7, a30, den, tag = r7, r30, "expected", " (D1 hourly)"
    else:
        a7, a30, den, tag = w7, w30, "total", ""
    probe_line = (
        f"7d={a7.get('healthy', 0)}/{a7.get(den, 0)} · "
        f"30d={a30.get('healthy', 0)}/{a30.get(den, 0)}{tag}"
    )
    lines = [
        f"**Status:** `{state_txt}` ({mode} report)",
        f"**Worker:** ok=`{status.get('ok')}` age=`{status.get('age_sec')}s`",
        f"**In-band checks:** {probe_line}",
        f"**SLA (R-003):** 365d=`{ledger['trailing_365d_availability_pct']}%` "
        f"({ledger['trailing_365d_downtime_hours']}h / {ledger['annual_budget_hours']}h budget)",
        f"**Release pin:** {promo}",
    ]
    if host_lines:
        lines.append("**Hosts:**\n" + "\n".join(host_lines))
    if governance_lines:
        lines.append("**Governance & Permissions:**\n" + "\n".join(governance_lines))
    if problems:
        lines.append("**Findings:**\n" + "\n".join(f"  - {p}" for p in problems))
    return {
        "config": {"wide_screen_mode": True},
        "header": {
            "title": {
                "tag": "plain_text",
                "content": f"[infra3] {mode.title()} Stability Report ({state_txt})",
            },
            "template": template,
        },
        "elements": [{"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(lines)}}],
    }


def build_governance_card(
    governance_lines: list[str], problems: list[str], promo: str
) -> dict[str, Any]:
    template = "red" if problems else "green"
    state_txt = "DEGRADED" if problems else "HEALTHY"
    lines = [
        f"**Status:** `{state_txt}` (on-demand governance check)",
        f"**Release pin:** {promo}",
    ]
    if governance_lines:
        lines.append("**Governance & Permissions:**\n" + "\n".join(governance_lines))
    if problems:
        lines.append("**Findings:**\n" + "\n".join(f"  - {p}" for p in problems))
    return {
        "config": {"wide_screen_mode": True},
        "header": {
            "title": {
                "tag": "plain_text",
                "content": f"[infra3] Governance Check ({state_txt})",
            },
            "template": template,
        },
        "elements": [{"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(lines)}}],
    }


def resolve_request_options(args: argparse.Namespace) -> dict[str, Any]:
    raw_json = (
        args.request_json
        if args.request_json is not None
        else os.environ.get("WATCHDOG_TRIGGER_JSON", "")
    ).strip()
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
    if req_type not in REQUEST_TYPES:
        raise ValueError(f"unsupported request_type={req_type!r}")
    mode = str(args.mode or payload.get("mode") or "daily").strip()
    if mode not in REPORT_MODES:
        raise ValueError(f"unsupported mode={mode!r}")
    raw_target = args.target if args.target is not None else payload.get("target")
    target = "" if raw_target is None else str(raw_target).strip()
    if len(target) > 200 or any(ch.isspace() or ord(ch) < 32 for ch in target):
        raise ValueError("invalid target identifier")
    force_val = payload.get("force_notify")
    force_notify = bool(args.force_notify) or (
        force_val is True or str(force_val).strip().lower() in ("1", "true")
    )
    return {
        "request_type": req_type,
        "mode": mode,
        "target": target,
        "force_notify": force_notify,
    }


def _run_worker_trigger(
    cfg: dict[str, Any],
    *,
    request_type: str,
    target: str,
    force_notify: bool,
    dry_run: bool,
) -> int:
    if request_type in ("notify_test", "email_heartbeat") and dry_run:
        print(
            json.dumps(
                {
                    "request_type": request_type,
                    "dry_run": True,
                    "ok": True,
                    "skipped_delivery": True,
                },
                indent=2,
            )
        )
        return 0
    worker_map = {
        "worker_probe": "probe",
        "worker_evaluate": "evaluate",
        "worker_run": "evaluate" if dry_run else "run",
        "notify_test": "notify_test",
        "email_heartbeat": "email_heartbeat",
    }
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
    code, resp_body = _http_json(
        f"{base_url}/trigger",
        method="POST",
        headers={"Authorization": f"Bearer {tok}"},
        body=body,
    )
    ok = 200 <= code < 300
    safe_resp: dict[str, Any] = {}
    if isinstance(resp_body, dict):
        for key in (
            "type",
            "ok",
            "delivery_ok",
            "tri_state",
            "checked",
            "notified",
            "channels",
            "error",
        ):
            if key in resp_body:
                safe_resp[key] = resp_body[key]
        for list_key, count_key in (
            ("failures", "failure_count"),
            ("target_failures", "target_failure_count"),
            ("heartbeat_failures", "heartbeat_failure_count"),
            ("suppressed", "suppressed_count"),
        ):
            if isinstance(resp_body.get(list_key), list):
                safe_resp[count_key] = len(resp_body[list_key])
    print(
        json.dumps(
            {
                "request_type": request_type,
                "dry_run": dry_run,
                "ok": ok,
                "worker_http_status": code,
                "worker_response": safe_resp,
            },
            indent=2,
        )
    )
    return 0 if ok else 1


def send_feishu_report(cfg: dict[str, Any], card: dict[str, Any]) -> None:
    api_base = str(cfg.get("feishu_api_base") or "https://open.feishu.cn").rstrip("/")
    app_id = str(cfg.get("feishu_app_id") or "").strip()
    app_secret = str(cfg.get("feishu_app_secret") or "").strip()
    chat_id = str(cfg.get("feishu_reports_chat_id") or "").strip()
    if not (app_id and app_secret and chat_id):
        raise RuntimeError("missing feishu report credentials")
    st, tok = _http_json(
        f"{api_base}/open-apis/auth/v3/tenant_access_token/internal",
        method="POST",
        body={"app_id": app_id, "app_secret": app_secret},
    )
    if st != 200 or tok.get("code", -1) != 0:
        raise RuntimeError(f"feishu_token_failed status={st} code={tok.get('code')}")
    st, msg = _http_json(
        f"{api_base}/open-apis/im/v1/messages?receive_id_type=chat_id",
        method="POST",
        headers={"Authorization": f"Bearer {tok['tenant_access_token']}"},
        body={
            "receive_id": chat_id,
            "msg_type": "interactive",
            "content": json.dumps(card),
        },
    )
    if st != 200 or msg.get("code", -1) != 0:
        raise RuntimeError(f"feishu_report_failed status={st} code={msg.get('code')}")


def sync_fallback_issue(problems: list[str], *, repo: str, token: str) -> None:
    if not (repo and token):
        return
    hdr = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
    }
    st, issues = _http_json(
        f"https://api.github.com/repos/{repo}/issues?state=open&per_page=100",
        headers=hdr,
    )
    if st != 200 or not isinstance(issues, list):
        return
    existing = next((i for i in issues if i.get("title") == ISSUE_TITLE), None)
    now_str = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    if problems:
        safe_codes = sanitize_public_problems(problems)
        check_names = extract_public_check_names(problems)
        lines = [f"- `{code}`" for code in safe_codes]
        if check_names:
            lines.append("- Failing checks: " + ", ".join(f"`{name}`" for name in check_names))
        body = (
            f"Observed at `{now_str}`:\n\n"
            + "\n".join(lines)
            + "\n\nThis issue closes automatically once the scheduled report succeeds."
        )
        if existing:
            _http_json(
                f"https://api.github.com/repos/{repo}/issues/{existing['number']}/comments",
                method="POST",
                headers=hdr,
                body={"body": body},
            )
        else:
            _http_json(
                f"https://api.github.com/repos/{repo}/issues",
                method="POST",
                headers=hdr,
                body={"title": ISSUE_TITLE, "body": body},
            )
    elif existing:
        _http_json(
            f"https://api.github.com/repos/{repo}/issues/{existing['number']}/comments",
            method="POST",
            headers=hdr,
            body={"body": f"Resolved at `{now_str}`: watchdog and report checks are healthy."},
        )
        _http_json(
            f"https://api.github.com/repos/{repo}/issues/{existing['number']}",
            method="PATCH",
            headers=hdr,
            body={"state": "closed"},
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request-type", choices=REQUEST_TYPES, default=None)
    parser.add_argument("--mode", choices=REPORT_MODES, default=None)
    parser.add_argument("--target", default=None)
    parser.add_argument("--force-notify", action="store_true")
    parser.add_argument("--request-json", default=None)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--status-file", type=Path)
    parser.add_argument("--outages-file", type=Path)
    parser.add_argument("--bootstrap-skip-if-unconfigured", action="store_true")
    parser.add_argument("--priors", type=Path, default=REPO_ROOT / "formal/pinned/priors.yaml")
    args = parser.parse_args(argv)

    try:
        req = resolve_request_options(args)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    request_type = req["request_type"]
    mode = req["mode"]
    target = req["target"]
    force_notify = req["force_notify"]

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

    repo = os.environ.get("GITHUB_REPOSITORY", "")
    gh_token = os.environ.get("GITHUB_TOKEN", "")
    if request_type in (
        "worker_probe",
        "worker_evaluate",
        "worker_run",
        "notify_test",
        "email_heartbeat",
    ):
        return _run_worker_trigger(
            cfg,
            request_type=request_type,
            target=target,
            force_notify=force_notify,
            dry_run=bool(args.dry_run),
        )
    if request_type == "governance":
        gov_lines, gov_problems = assess_governance(
            cfg, repo=repo, gh_token=gh_token, offline=offline, require_config=not offline
        )
        card = build_governance_card(gov_lines, gov_problems, promotion_note())
        if args.dry_run:
            print(
                json.dumps(
                    {
                        "request_type": "governance",
                        "ok": not gov_problems,
                        "problems": gov_problems,
                        "sanitized_problems": sanitize_public_problems(gov_problems),
                        "card": card,
                    },
                    indent=2,
                )
            )
            return 0
        send_feishu_report(cfg, card)
        print(
            json.dumps(
                {
                    "request_type": "governance",
                    "ok": not gov_problems,
                    "problems": gov_problems,
                    "delivered": True,
                },
                indent=2,
            )
        )
        return 0 if not gov_problems else 1

    now_ms = int(datetime.now(UTC).timestamp() * 1000)
    if offline:
        status = json.loads(args.status_file.read_text(encoding="utf-8"))
        outages = json.loads(args.outages_file.read_text(encoding="utf-8")).get("outages") or []
    else:
        base_url = str(cfg.get("worker_base_url") or "").rstrip("/")
        st_tok = str(cfg.get("status_token") or "").strip()
        hdr = {"Authorization": f"Bearer {st_tok}"}
        s_code, status = _http_json(f"{base_url}/status", headers=hdr)
        o_code, o_data = _http_json(f"{base_url}/outages", headers=hdr)
        if s_code != 200 or o_code != 200:
            probs = [f"worker_api_error status_http={s_code} outages_http={o_code}"]
            if request_type == "report" and not args.dry_run:
                sync_fallback_issue(probs, repo=repo, token=gh_token)
            print("ERROR: " + probs[0], file=sys.stderr)
            return 1
        outages = o_data.get("outages") or []

    incidents = outages_to_incidents(outages, now_ms)
    with tempfile.TemporaryDirectory() as td:
        inc_tmp = Path(td) / "incidents.jsonl"
        inc_tmp.write_text("\n".join(json.dumps(x) for x in incidents) + "\n", encoding="utf-8")
        ledger = compute_ledger(args.priors, inc_tmp)

    if request_type == "health":
        problems = assess_watchdog_health(status)
        card = build_report_card("on-demand", status, ledger, problems, promotion_note())
        if args.dry_run:
            print(
                json.dumps(
                    {
                        "request_type": "health",
                        "ok": not problems,
                        "problems": problems,
                        "ledger": ledger,
                        "card": card,
                    },
                    indent=2,
                )
            )
            return 0
        send_feishu_report(cfg, card)
        print(
            json.dumps(
                {
                    "request_type": "health",
                    "ok": not problems,
                    "problems": problems,
                    "delivered": True,
                },
                indent=2,
            )
        )
        return 0 if not problems else 1

    gov_lines, gov_problems = assess_governance(
        cfg, repo=repo, gh_token=gh_token, offline=offline
    )
    problems = [*assess_watchdog_health(status), *gov_problems]
    card = build_report_card(
        mode, status, ledger, problems, promotion_note(), governance_lines=gov_lines
    )
    if args.dry_run:
        print(json.dumps({"problems": problems, "ledger": ledger, "card": card}, indent=2))
        return 0

    delivery_err = ""
    try:
        send_feishu_report(cfg, card)
    except Exception as exc:
        delivery_err = f"report_delivery_failed({exc})"
        problems.append(delivery_err)

    hb_ok = False
    base_url = str(cfg.get("worker_base_url") or "").rstrip("/")
    hb_tok = str(cfg.get("heartbeat_token") or "").strip()
    if base_url and hb_tok:
        hb_st, hb_body = _http_json(
            f"{base_url}/heartbeat",
            method="POST",
            headers={"Authorization": f"Bearer {hb_tok}"},
            body={
                "schema": 2,
                "environment": "production",
                "name": "ops-checks-scheduler",
                "ok": not delivery_err,
                "report_mode": mode,
                "detail": delivery_err or f"{mode}_report_sent",
            },
        )
        if 200 <= hb_st < 300:
            hb_ok = True
        else:
            problems.append(
                f"scheduler_heartbeat_failed(status={hb_st}, err={hb_body.get('error')})"
            )

    if hb_ok and not delivery_err:
        status_tok = str(cfg.get("status_token") or "").strip()
        if not offline and base_url and status_tok:
            st_code, st_body = _http_json(
                f"{base_url}/status", headers={"Authorization": f"Bearer {status_tok}"}
            )
            if 200 <= st_code < 300 and isinstance(st_body, dict):
                status = st_body
        problems = [
            *assess_watchdog_health(
                status,
                ignore_alert_ids=frozenset({"production:ops-checks-scheduler:heartbeat-stale"}),
            ),
            *gov_problems,
        ]

    sync_fallback_issue(problems, repo=repo, token=gh_token)
    print(
        json.dumps(
            {
                "request_type": "report",
                "mode": mode,
                "ok": not problems,
                "codes": sanitize_public_problems(problems),
                "failed_checks": extract_public_check_names(problems),
            },
            indent=2,
        )
    )
    if delivery_err:
        print(f"ERROR: {delivery_err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
