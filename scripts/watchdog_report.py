#!/usr/bin/env python3
"""Scheduled daily/weekly/monthly report and Worker watchdog trigger CLI (R-003, R-022)."""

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
)
GOV_PROD_REPO, REPORT_MODES = "wangzitian0/infra3", ("daily", "weekly", "monthly")
REQUEST_TYPES = ("report", "health", "worker_probe", "worker_evaluate",
                 "worker_run", "notify_test", "email_heartbeat")


def sanitize_public_problems(problems: list[str]) -> list[str]:
    """Map raw findings to closed enum fault codes for public issue hygiene (Q39, R-017)."""
    return list(dict.fromkeys(
        next((c for p, c in PUBLIC_PROBLEM_CODES if str(item).startswith(p)),
             "watchdog_check_degraded") for item in problems))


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
        head = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
        ).strip()
        if pin and head:
            return (f"in sync ({pin[:8]})" if pin == head
                    else f"pending promotion (main={head[:8]}, prod={pin[:8]})")
    except Exception:
        pass
    return "unknown"


def _feishu_card(title: str, lines: list[str], problems: list[str]) -> dict[str, Any]:
    findings = ["**Findings:**\n" + "\n".join(f"  - {p}" for p in problems)] if problems else []
    body = [*lines, *findings]
    return {"config": {"wide_screen_mode": True},
            "header": {"title": {"tag": "plain_text", "content": title},
                       "template": "red" if problems else "green"},
            "elements": [{"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(body)}}]}


def build_report_card(mode: str, status: dict[str, Any], ledger: dict[str, Any],
                      problems: list[str], promo: str) -> dict[str, Any]:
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
    return _feishu_card(f"[infra3] {mode.title()} Stability Report ({st})", lines, problems)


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
        body = (f"Observed at `{now_str}`:\n\n" + "\n".join(f"- `{c}`" for c in safe_codes)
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
    for f in ("--force-notify", "--dry-run", "--bootstrap-skip-if-unconfigured"):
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
    if rt not in ("report", "health"):
        return _run_worker_trigger(cfg, request_type=rt, target=req["target"],
                                   force_notify=req["force_notify"], dry_run=bool(args.dry_run))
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
            probs = [f"worker_api_error status_http={s_c} outages_http={o_c}"]
            if rt == "report" and not args.dry_run:
                sync_fallback_issue(probs, repo=repo, token=gh_tok)
            print("ERROR: " + probs[0], file=sys.stderr)
            return 1
        outages = o_d.get("outages") or []
    with tempfile.TemporaryDirectory() as td:
        inc, now_ms = Path(td) / "incidents.jsonl", int(datetime.now(UTC).timestamp() * 1000)
        inc.write_text("\n".join(map(json.dumps, outages_to_incidents(outages, now_ms))) + "\n")
        ledger = compute_ledger(args.priors, inc)
    problems = assess_watchdog_health(status)
    card = build_report_card("on-demand" if rt == "health" else mode, status, ledger,
                             problems, promotion_note())
    if rt == "health":
        if not args.dry_run:
            send_feishu_report(cfg, card)
        print(json.dumps({"request_type": rt, "ok": not problems, "problems": problems, **({
            "card": card, "ledger": ledger} if args.dry_run else {"delivered": True})}, indent=2))
        return 0 if (args.dry_run or not problems) else 1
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
    if hb_ok and not delivery_err and not offline and base_url and st_tok:
        sc, sb = _http_json(f"{base_url}/status", headers={"Authorization": f"Bearer {st_tok}"})
        status = sb if 200 <= sc < 300 and isinstance(sb, dict) else status
        problems = assess_watchdog_health(status, ignore_alert_ids=frozenset({
            "production:ops-checks-scheduler:heartbeat-stale"}))
    sync_fallback_issue(problems, repo=repo, token=gh_tok)
    print(json.dumps({"request_type": "report", "mode": mode, "ok": not problems,
                      "codes": sanitize_public_problems(problems)}, indent=2))
    if delivery_err:
        print(f"ERROR: {delivery_err}", file=sys.stderr)
    return 1 if delivery_err else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
