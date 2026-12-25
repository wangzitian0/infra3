#!/usr/bin/env python3
"""L4 bot_os circuit breaker, upstream spend quota guard, and egress recall queue (R-002, R-023)."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import uuid
from pathlib import Path
from typing import Any

RETRY_BREAKER_LIMIT = 3
EGRESS_RECALL_DELAY_SEC = 600

DEFAULT_STATE_FILE = Path("/var/lib/infra3-bot-guardian/state.json")


def _load_state(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {
            "heartbeat_ts": int(time.time()),
            "tasks": {},
            "egress_queue": [],
            "last_spend_cents": 0,
            "last_cap_cents": 0,
        }
    return json.loads(path.read_text(encoding="utf-8"))


def _save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    state["heartbeat_ts"] = int(time.time())
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def _cmd_record_error(args: argparse.Namespace) -> int:
    state = _load_state(args.state_file)
    fp = hashlib.sha256(args.error.strip().encode("utf-8")).hexdigest()[:16]
    tasks = state.setdefault("tasks", {})
    entry = tasks.get(args.task) or {"fingerprint": "", "count": 0, "breaker": "CLOSED"}
    if entry.get("fingerprint") == fp:
        entry["count"] = int(entry.get("count", 0)) + 1
    else:
        entry = {"fingerprint": fp, "count": 1, "breaker": "CLOSED"}
    if entry["count"] >= RETRY_BREAKER_LIMIT:
        entry["breaker"] = "OPEN"
    tasks[args.task] = entry
    _save_state(args.state_file, state)
    out = {"task": args.task, **entry, "limit": RETRY_BREAKER_LIMIT}
    print(json.dumps(out))
    return 2 if entry["breaker"] == "OPEN" else 0


def _cmd_reset_task(args: argparse.Namespace) -> int:
    state = _load_state(args.state_file)
    state.setdefault("tasks", {}).pop(args.task, None)
    _save_state(args.state_file, state)
    print(json.dumps({"task": args.task, "breaker": "CLOSED", "count": 0}))
    return 0


def _cmd_check_quota(args: argparse.Namespace) -> int:
    if args.monthly_cap_cents <= 0:
        print(json.dumps({"ok": False, "reason": "monthly_cap_cents must be positive"}))
        return 2
    state = _load_state(args.state_file)
    state["last_spend_cents"] = args.spend_cents
    state["last_cap_cents"] = args.monthly_cap_cents
    _save_state(args.state_file, state)
    pct = round(100.0 * args.spend_cents / args.monthly_cap_cents, 2)
    allowed = args.spend_cents < args.monthly_cap_cents
    print(
        json.dumps(
            {
                "ok": allowed,
                "spend_cents": args.spend_cents,
                "monthly_cap_cents": args.monthly_cap_cents,
                "quota_pct": pct,
            }
        )
    )
    return 0 if allowed else 2


def _cmd_enqueue_egress(args: argparse.Namespace) -> int:
    state = _load_state(args.state_file)
    now = int(time.time())
    allow = {a.strip().lower() for a in (args.allowlist or "").split(",") if a.strip()}
    recipient = args.recipient.strip().lower()
    is_allowlisted = recipient in allow
    msg_id = uuid.uuid4().hex[:12]
    record = {
        "id": msg_id,
        "recipient": recipient,
        "subject": args.subject,
        "body_sha256": hashlib.sha256(args.body.encode("utf-8")).hexdigest()[:16],
        "status": "READY" if is_allowlisted else "PENDING_RECALL",
        "created_at": now,
        "recall_until": now if is_allowlisted else now + EGRESS_RECALL_DELAY_SEC,
        "delay_sec": 0 if is_allowlisted else EGRESS_RECALL_DELAY_SEC,
    }
    state.setdefault("egress_queue", []).append(record)
    _save_state(args.state_file, state)
    print(json.dumps(record))
    return 0


def _cmd_recall_egress(args: argparse.Namespace) -> int:
    state = _load_state(args.state_file)
    now = int(time.time())
    for item in state.get("egress_queue", []):
        if item.get("id") != args.id:
            continue
        if item.get("status") != "PENDING_RECALL":
            print(json.dumps({"ok": False, "id": args.id, "status": item.get("status")}))
            return 2
        if now > int(item.get("recall_until", 0)):
            print(json.dumps({"ok": False, "id": args.id, "reason": "recall window expired"}))
            return 2
        item["status"] = "RECALLED"
        item["recalled_at"] = now
        _save_state(args.state_file, state)
        print(json.dumps({"ok": True, "id": args.id, "status": "RECALLED"}))
        return 0
    print(json.dumps({"ok": False, "id": args.id, "reason": "not found"}))
    return 1


def _cmd_status(args: argparse.Namespace) -> int:
    state = _load_state(args.state_file)
    tasks = state.get("tasks", {})
    open_breakers = sorted(k for k, v in tasks.items() if v.get("breaker") == "OPEN")
    max_retry = max((int(v.get("count", 0)) for v in tasks.values()), default=0)
    pending_egress = sum(
        1 for m in state.get("egress_queue", []) if m.get("status") == "PENDING_RECALL"
    )
    cap = int(state.get("last_cap_cents", 0))
    spend = int(state.get("last_spend_cents", 0))
    quota_pct = round(100.0 * spend / cap, 2) if cap > 0 else 0.0
    print(
        json.dumps(
            {
                "heartbeat_ts": int(state.get("heartbeat_ts", 0)),
                "open_breakers": len(open_breakers),
                "open_breaker_tasks": open_breakers,
                "max_retry_count": max_retry,
                "pending_egress_count": pending_egress,
                "quota_pct": quota_pct,
                "retry_breaker_limit": RETRY_BREAKER_LIMIT,
                "egress_recall_delay_sec": EGRESS_RECALL_DELAY_SEC,
            }
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--state-file", type=Path, default=DEFAULT_STATE_FILE)
    sub = p.add_subparsers(dest="cmd", required=True)

    re_p = sub.add_parser("record-error")
    re_p.add_argument("--task", required=True)
    re_p.add_argument("--error", required=True)
    re_p.set_defaults(func=_cmd_record_error)

    rs_p = sub.add_parser("reset-task")
    rs_p.add_argument("--task", required=True)
    rs_p.set_defaults(func=_cmd_reset_task)

    q_p = sub.add_parser("check-quota")
    q_p.add_argument("--spend-cents", type=int, required=True)
    q_p.add_argument("--monthly-cap-cents", type=int, required=True)
    q_p.set_defaults(func=_cmd_check_quota)

    en_p = sub.add_parser("enqueue-egress")
    en_p.add_argument("--recipient", required=True)
    en_p.add_argument("--subject", required=True)
    en_p.add_argument("--body", required=True)
    en_p.add_argument("--allowlist", default="")
    en_p.set_defaults(func=_cmd_enqueue_egress)

    rc_p = sub.add_parser("recall-egress")
    rc_p.add_argument("--id", required=True)
    rc_p.set_defaults(func=_cmd_recall_egress)

    st_p = sub.add_parser("status")
    st_p.set_defaults(func=_cmd_status)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
