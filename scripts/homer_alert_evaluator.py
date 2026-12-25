#!/usr/bin/env python3
"""Evaluate Homer operational snapshot against services/homer/alerts.yaml (R-021, R-023)."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import socket
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ALERTS = REPO_ROOT / "services" / "homer" / "alerts.yaml"
DEFAULT_MAX_AGE_SEC = 300
REQUIRED_METRICS = (
    "disk_pct",
    "oom_count",
    "daily_backup_age_hours",
    "weekly_backup_age_hours",
    "arp_conflicts",
    "open_breakers",
    "retry_errors",
    "cf_rescue_ok",
    "ts_rescue_ok",
)


def evaluate_snapshot(
    snapshot: dict[str, Any],
    alerts_cfg: dict[str, int],
    *,
    now_ts: int | None = None,
    max_age_sec: int = DEFAULT_MAX_AGE_SEC,
) -> dict[str, Any]:
    now = int(time.time()) if now_ts is None else now_ts
    ts = snapshot.get("generated_at_unix")
    if not isinstance(ts, (int, float)) or (now - int(ts)) > max_age_sec:
        return {"status": "UNKNOWN", "alerts": [], "reason": "snapshot_missing_or_stale"}

    snapshot = {k: v for k, v in snapshot.items() if v is not None}
    missing = [k for k in REQUIRED_METRICS if k not in snapshot]
    alerts: list[dict[str, Any]] = []
    if int(snapshot.get("disk_pct", 0)) >= int(alerts_cfg["STORAGE_WARN_PCT"]):
        alerts.append({"code": "DISK_WARN", "level": "RED", "value": snapshot.get("disk_pct")})
    if int(snapshot.get("oom_count", 0)) >= 2:
        alerts.append({"code": "CONTAINER_OOM", "level": "RED", "value": snapshot.get("oom_count")})
    if int(snapshot.get("daily_backup_age_hours", 0)) > int(
        alerts_cfg["DAILY_BACKUP_STALE_ALERT_HOURS"]
    ):
        alerts.append(
            {
                "code": "DAILY_BACKUP_STALE",
                "level": "RED",
                "value": snapshot.get("daily_backup_age_hours"),
            }
        )
    if int(snapshot.get("weekly_backup_age_hours", 0)) > int(
        alerts_cfg["WEEKLY_BACKUP_STALE_ALERT_HOURS"]
    ):
        alerts.append(
            {
                "code": "WEEKLY_BACKUP_STALE",
                "level": "RED",
                "value": snapshot.get("weekly_backup_age_hours"),
            }
        )
    if int(snapshot.get("arp_conflicts", 0)) > 0:
        alerts.append(
            {"code": "ARP_CONFLICT", "level": "RED", "value": snapshot.get("arp_conflicts")}
        )
    if int(snapshot.get("open_breakers", 0)) > 0 or int(snapshot.get("retry_errors", 0)) >= int(
        alerts_cfg["ERROR_PAGE_THRESHOLD"]
    ):
        alerts.append(
            {
                "code": "L4_BREAKER_OPEN",
                "level": "RED",
                "value": {
                    "open_breakers": snapshot.get("open_breakers", 0),
                    "retry_errors": snapshot.get("retry_errors", 0),
                },
            }
        )
    if not snapshot.get("cf_rescue_ok", True) or not snapshot.get("ts_rescue_ok", True):
        alerts.append(
            {
                "code": "RESCUE_DOOR_DOWN",
                "level": "RED",
                "value": {
                    "cf_rescue_ok": snapshot.get("cf_rescue_ok", True),
                    "ts_rescue_ok": snapshot.get("ts_rescue_ok", True),
                },
            }
        )

    return {
        "status": "RED" if alerts else "UNKNOWN" if missing else "GREEN",
        "alerts": alerts,
        "missing_metrics": missing,
        "age_sec": now - int(ts),
    }


def send_feishu(webhook_url: str, text: str) -> None:
    """POST one text message; Feishu reports a rejected message as HTTP 200 with code != 0."""
    body = json.dumps({"msg_type": "text", "content": {"text": text}}).encode()
    try:
        req = urllib.request.Request(
            webhook_url, data=body, headers={"Content-Type": "application/json"}, method="POST"
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            reply = json.loads(resp.read())
    except (OSError, ValueError, http.client.HTTPException) as exc:
        # The original message can hold the webhook URL, which is a secret.
        raise RuntimeError(f"alert webhook failed: {type(exc).__name__}") from None
    if reply.get("code", 0) != 0:
        raise RuntimeError(f"alert webhook rejected the message: code={reply.get('code')}")


def notify_new_alerts(result: dict[str, Any], state_file: Path, webhook_url: str) -> list[str]:
    """Send each alert code once while it stays red; a failed send is retried on the next run."""
    current = {a["code"]: a["value"] for a in result["alerts"]}
    try:
        previous = set(json.loads(state_file.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        previous = set()
    if "reason" in result:  # no usable snapshot: earlier alerts are neither confirmed nor cleared
        current = {**dict.fromkeys(previous), "GUARD_SNAPSHOT_STALE": result["reason"]}
    new = sorted(current.keys() - previous)
    if new:
        lines = [f"{code}: {json.dumps(current[code])}" for code in new]
        send_feishu(webhook_url, "\n".join([f"[infra3] RED on {socket.gethostname()}", *lines]))
    if current.keys() != previous:
        state_file.parent.mkdir(parents=True, exist_ok=True)
        state_file.write_text(json.dumps(sorted(current)), encoding="utf-8")
    return new


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--alerts", type=Path, default=DEFAULT_ALERTS)
    parser.add_argument("--max-age-sec", type=int, default=DEFAULT_MAX_AGE_SEC)
    parser.add_argument(
        "--notify-state", type=Path, help="send new alerts to $ALERT_WEBHOOK_URL; keep state here"
    )
    args = parser.parse_args(argv)
    alerts_cfg = yaml.safe_load(args.alerts.read_text(encoding="utf-8"))
    if args.snapshot.is_file():
        try:
            snapshot = dict(json.loads(args.snapshot.read_text(encoding="utf-8")))
        except (TypeError, ValueError):
            snapshot = {}  # unreadable counts as stale
        result = evaluate_snapshot(snapshot, alerts_cfg, max_age_sec=args.max_age_sec)
    else:
        result = {"status": "UNKNOWN", "alerts": [], "reason": "snapshot_missing"}
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.notify_state:
        webhook_url = os.environ.get("ALERT_WEBHOOK_URL", "")
        if not webhook_url:
            print("ERROR: ALERT_WEBHOOK_URL is not set, no alert can be sent", file=sys.stderr)
            return 1
        notify_new_alerts(result, args.notify_state, webhook_url)
    if result["status"] == "UNKNOWN":
        return 3
    return 2 if result["status"] == "RED" else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
