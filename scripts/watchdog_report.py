#!/usr/bin/env python3
"""Scheduled daily/weekly/monthly report and Worker watchdog audit (R-003, R-022)."""

from __future__ import annotations

import argparse
import json
import os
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
MAX_WORKER_AGE_SEC = 1200
MAX_PROD_HB_AGE_SEC = 900
PUBLIC_PROBLEM_CODES = (
    ("worker_unhealthy_or_stale", "worker_unhealthy_or_stale"),
    ("worker_api_error", "worker_unhealthy_or_stale"),
    ("missing_prod_probe_heartbeat", "missing_prod_probe_heartbeat"),
    ("prod_probe_heartbeat_stale", "prod_probe_heartbeat_stale"),
    ("prod_alert_pipeline_unhealthy", "prod_alert_pipeline_unhealthy"),
    ("active_alerts=", "active_watchdog_alerts_present"),
    ("report_delivery_failed", "report_delivery_failed"),
    ("scheduler_heartbeat_failed", "scheduler_heartbeat_failed"),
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


def _http_json(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, Any]]:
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
    if not status.get("ok") or age is None or int(age) > MAX_WORKER_AGE_SEC:
        problems.append(f"worker_unhealthy_or_stale(ok={status.get('ok')}, age_sec={age})")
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
        if prod_hb.get("ok") is False:
            problems.append(f"prod_alert_pipeline_unhealthy({prod_hb.get('detail')})")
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


def build_report_card(
    mode: str,
    status: dict[str, Any],
    ledger: dict[str, Any],
    problems: list[str],
    promo: str,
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
    probe_line = (
        f"7d={w7.get('healthy', 0)}/{w7.get('total', 0)} · "
        f"30d={w30.get('healthy', 0)}/{w30.get('total', 0)}"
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
        body = (
            f"Observed at `{now_str}`:\n\n"
            + "\n".join(f"- `{code}`" for code in safe_codes)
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
    parser.add_argument("--mode", choices=("daily", "weekly", "monthly"), default="daily")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--status-file", type=Path)
    parser.add_argument("--outages-file", type=Path)
    parser.add_argument("--bootstrap-skip-if-unconfigured", action="store_true")
    parser.add_argument("--priors", type=Path, default=REPO_ROOT / "laws" / "priors.yaml")
    args = parser.parse_args(argv)

    cfg = load_config()
    offline = bool(args.status_file and args.outages_file)
    if not offline and not cfg:
        if args.dry_run and args.bootstrap_skip_if_unconfigured:
            print("SKIP: WATCHDOG_REPORT_CONFIG_JSON not configured during dry-run bootstrap")
            return 0
        print("ERROR: WATCHDOG_REPORT_CONFIG_JSON is required", file=sys.stderr)
        return 1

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
            if not args.dry_run:
                sync_fallback_issue(
                    probs,
                    repo=os.environ.get("GITHUB_REPOSITORY", ""),
                    token=os.environ.get("GITHUB_TOKEN", ""),
                )
            print("ERROR: " + probs[0], file=sys.stderr)
            return 1
        outages = o_data.get("outages") or []

    incidents = outages_to_incidents(outages, now_ms)
    with tempfile.TemporaryDirectory() as td:
        inc_tmp = Path(td) / "incidents.jsonl"
        inc_tmp.write_text("\n".join(json.dumps(x) for x in incidents) + "\n", encoding="utf-8")
        ledger = compute_ledger(args.priors, inc_tmp)

    problems = assess_watchdog_health(status)
    card = build_report_card(args.mode, status, ledger, problems, promotion_note())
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
                "detail": delivery_err or f"{args.mode}_report_sent",
            },
        )
        if 200 <= hb_st < 300:
            hb_ok = True
        else:
            problems.append(
                f"scheduler_heartbeat_failed(status={hb_st}, err={hb_body.get('error')})"
            )

    if hb_ok and not delivery_err:
        problems = assess_watchdog_health(
            status,
            ignore_alert_ids=frozenset({"production:ops-checks-scheduler:heartbeat-stale"}),
        )

    sync_fallback_issue(
        problems,
        repo=os.environ.get("GITHUB_REPOSITORY", ""),
        token=os.environ.get("GITHUB_TOKEN", ""),
    )
    if delivery_err:
        print(f"ERROR: {delivery_err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
