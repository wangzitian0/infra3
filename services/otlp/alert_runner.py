#!/usr/bin/env python3
"""Central in-band Feishu alert bridge, probe loop, and ledger writer on data00 (R-022, R-023)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shlex
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

DEFAULT_ENV_FILE = Path(os.getenv("ALERTING_ENV_FILE", "/secrets/app.env"))
DEFAULT_ALERTS_FILE = Path(os.getenv("ALERTS_CONFIG_FILE", "/app/alerts.yaml"))
STATE_DIR = Path(os.getenv("ALERT_STATE_DIR", "/var/lib/infra3-alert"))
STATE_FILE = STATE_DIR / "runner_state.json"
LEDGER_FILE = STATE_DIR / "ledger.json"
LOOP_INTERVAL_SEC = max(15, int(os.getenv("INFRA_PROBE_INTERVAL_SECONDS", "60")))
FAILURE_THRESHOLD = max(1, int(os.getenv("INFRA_PROBE_FAILURE_THRESHOLD", "3")))
RECOVERY_THRESHOLD = max(1, int(os.getenv("INFRA_PROBE_RECOVERY_THRESHOLD", "2")))
HOST_STALE_SEC = 300
RETENTION_DAYS = 35
DEFAULT_EXPECTED_HOSTS = ("gateway00", "dokploy00", "data00", "prod00", "ubuntu100")
EXPECTED_HOSTS = DEFAULT_EXPECTED_HOSTS
DEFAULT_OPTIONAL_HOSTS = ("ubuntu102",)
DEFAULT_EXPECTED_PROD_APP_CONTAINERS: tuple[str, ...] = ()
NO_BACKUP_HOSTS = frozenset({"gateway00", "data00", "prod00", "ubuntu100"})
NO_DOCKER_HOSTS = frozenset({"gateway00"})
STAGING_HOSTS = frozenset({"ubuntu100", "ubuntu102"})
BACKUP_VERIFY_UNITS = frozenset({"systemd:infra3-backup-verify.service"})
# The report fields each host fault is read from. With one of them null, the fault is not over.
FAULT_SOURCES = {
    "disk": ("disk_pct",),
    "oom": ("oom_count",),
    "containers": ("unhealthy_containers",),
    "backup": ("unhealthy_containers", "failed_backup_units"),
    "rescue_door": ("cf_rescue_ok", "ts_rescue_ok"),
}


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)
DEFAULT_THRESHOLDS = {
    "STORAGE_WARN_PCT": 75,
    "DAILY_BACKUP_STALE_ALERT_HOURS": 48,
    "WEEKLY_BACKUP_STALE_ALERT_HOURS": 192,
}
DAILY_COLD_COPY_MAX_AGE_HOURS = 27
ONEPASSWORD_COLD_COPY_MAX_AGE_HOURS = 192
MIN_R2_LOCK_DAYS = 30
AUX_CHECK_INTERVAL_SEC = 1800
OWNER_USER_ID = 8103666
REQUIRED_MAIN_CHECKS = frozenset({"ci", "iac_gate"})
DEFAULT_COLD_DAILY_PREFIXES = ("keep/", "d1-ledger/", "openbao/")

_TOKEN_CACHE: dict[str, Any] = {"token": "", "expires_at": 0.0, "app_id": ""}
_STATE_LOCK = threading.Lock()


def load_env_file(path: Path) -> dict[str, str]:
    merged = {k: v for k, v in os.environ.items()}
    if not path.is_file():
        return merged
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, val_raw = line.split("=", 1)
        key = key.strip()
        try:
            parts = shlex.split(val_raw)
            val = parts[0] if len(parts) == 1 else val_raw.strip().strip("'\"")
        except ValueError:
            val = val_raw.strip().strip("'\"")
        merged[key] = val
    return merged


def load_thresholds(path: Path) -> dict[str, int]:
    cfg = dict(DEFAULT_THRESHOLDS)
    if not path.is_file():
        return cfg
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k, v = k.strip(), v.strip()
        if k in cfg and v.isdigit():
            cfg[k] = int(v)
    return cfg


def _http_req(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 8.0,
) -> tuple[int, str]:
    hdrs = {"User-Agent": "infra3-alert-runner/1.0"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def build_feishu_card(
    title: str,
    *,
    level: str,
    env: str,
    target: str,
    symptom: str,
    next_step: str,
    template: str = "red",
    since_unix: float | None = None,
) -> dict[str, Any]:
    since_str = (
        datetime.fromtimestamp(since_unix, UTC).strftime("%Y-%m-%d %H:%M UTC")
        if since_unix
        else datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    )
    body = (
        f"**Level:** `{level}`\n"
        f"**Env:** `{env}`\n"
        f"**Target:** `{target}`\n"
        f"**Symptom:** {symptom}\n"
        f"**Since:** `{since_str}`\n"
        f"**Next:** {next_step}"
    )
    return {
        "config": {"wide_screen_mode": True},
        "header": {"title": {"tag": "plain_text", "content": title}, "template": template},
        "elements": [{"tag": "div", "text": {"tag": "lark_md", "content": body}}],
    }


def _get_tenant_token(cfg: dict[str, str]) -> str:
    app_id = cfg.get("FEISHU_APP_ID", "").strip()
    app_secret = cfg.get("FEISHU_APP_SECRET", "").strip()
    api_base = (cfg.get("FEISHU_API_BASE") or "https://open.feishu.cn").rstrip("/")
    now = time.time()
    if (
        _TOKEN_CACHE["token"]
        and _TOKEN_CACHE["app_id"] == app_id
        and _TOKEN_CACHE["expires_at"] > now + 60
    ):
        return str(_TOKEN_CACHE["token"])
    payload = json.dumps({"app_id": app_id, "app_secret": app_secret}).encode("utf-8")
    status, text = _http_req(
        f"{api_base}/open-apis/auth/v3/tenant_access_token/internal",
        method="POST",
        headers={"Content-Type": "application/json"},
        body=payload,
        timeout=10.0,
    )
    data = json.loads(text) if text else {}
    if status != 200 or data.get("code", -1) != 0 or not data.get("tenant_access_token"):
        raise RuntimeError(f"feishu_token_error status={status} code={data.get('code')}")
    _TOKEN_CACHE["token"] = data["tenant_access_token"]
    _TOKEN_CACHE["app_id"] = app_id
    _TOKEN_CACHE["expires_at"] = now + int(data.get("expire", 3600))
    return str(_TOKEN_CACHE["token"])


def deliver_card(
    cfg: dict[str, str], card: dict[str, Any], *, env_name: str = "production"
) -> None:
    mode = (cfg.get("ALERT_DELIVERY_MODE") or "feishu_app").strip()
    if mode == "feishu_webhook":
        url = (cfg.get("FEISHU_WEBHOOK_URL") or "").strip()
        if not url:
            raise RuntimeError("delivery_unconfigured:webhook_url")
        body = json.dumps({"msg_type": "interactive", "card": card}).encode("utf-8")
        status, text = _http_req(
            url,
            method="POST",
            headers={"Content-Type": "application/json"},
            body=body,
            timeout=10.0,
        )
        reply = json.loads(text) if text else {}
        if status != 200 or reply.get("code", 0) != 0:
            raise RuntimeError(f"feishu_webhook_rejected status={status} code={reply.get('code')}")
        return

    api_base = (cfg.get("FEISHU_API_BASE") or "https://open.feishu.cn").rstrip("/")
    if env_name == "staging":
        chat_id = (cfg.get("FEISHU_STAGING_CHAT_ID") or "").strip()
        chat_key = "FEISHU_STAGING_CHAT_ID"
    elif env_name == "reports":
        chat_id = (cfg.get("FEISHU_REPORTS_CHAT_ID") or "").strip()
        chat_key = "FEISHU_REPORTS_CHAT_ID"
    else:
        chat_id = (cfg.get("FEISHU_PUSH_CHAT_ID") or "").strip()
        chat_key = "FEISHU_PUSH_CHAT_ID"
    if not (cfg.get("FEISHU_APP_ID") and cfg.get("FEISHU_APP_SECRET") and chat_id):
        raise RuntimeError(f"delivery_unconfigured:feishu_app:{chat_key}")
    token = _get_tenant_token(cfg)
    payload = json.dumps(
        {"receive_id": chat_id, "msg_type": "interactive", "content": json.dumps(card)}
    ).encode("utf-8")
    status, text = _http_req(
        f"{api_base}/open-apis/im/v1/messages?receive_id_type=chat_id",
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        body=payload,
        timeout=10.0,
    )
    reply = json.loads(text) if text else {}
    if status != 200 or reply.get("code", -1) != 0:
        raise RuntimeError(f"feishu_app_rejected status={status} code={reply.get('code')}")


def build_probe_specs(cfg: dict[str, str]) -> list[dict[str, Any]]:
    int_dom = cfg.get("INTERNAL_DOMAIN", "in.zitian.party").strip()
    ch_pw = cfg.get("OTLP_CLICKHOUSE_READER_PASSWORD") or ""
    gw_dns_host = (cfg.get("GATEWAY_DNS_HOST") or f"gateway00.{int_dom}").strip()
    specs: list[dict[str, Any]] = [
        {
            "name": "gateway-dns",
            "env": "production",
            "severity": "P0",
            "kind": "dns_tcp",
            "host": gw_dns_host,
            "port": 53,
            "depends_on": None,
            "is_public": False,
        },
        {
            "name": "openbao",
            "env": "production",
            "severity": "P0",
            "kind": "openbao",
            "url": f"http://bao.{int_dom}:8200/v1/sys/health",
            "depends_on": "gateway-dns",
            "is_public": False,
        },
        {
            "name": "clickhouse-otlp",
            "env": "production",
            "severity": "P0",
            "kind": "clickhouse_otlp",
            "ch_url": "http://otlp-clickhouse:8123/",
            "ch_pw": ch_pw,
            "depends_on": None,
            "is_public": False,
        },
        {
            "name": "signoz",
            "env": "production",
            "severity": "P1",
            "kind": "http",
            "url": "http://otlp-signoz:8080/api/v1/health",
            "statuses": (200,),
            "depends_on": "clickhouse-otlp",
            "is_public": False,
        },
        {
            "name": "openpanel",
            "env": "production",
            "severity": "P1",
            "kind": "http",
            "url": "http://op-dashboard:3000/",
            "statuses": (200, 302, 307),
            "depends_on": None,
            "is_public": False,
        },
        {
            "name": "rustfs",
            "env": "production",
            "severity": "P0",
            "kind": "http",
            "url": f"http://s3.{int_dom}:9000/",
            "statuses": (200, 400, 403),
            "depends_on": "gateway-dns",
            "is_public": False,
        },
        {
            "name": "portal",
            "env": "production",
            "severity": "P2",
            "kind": "http",
            "url": "http://homer-dashboard:8080/",
            "statuses": (200,),
            "depends_on": None,
            "is_public": False,
        },
    ]
    for entry in (cfg.get("PUBLIC_ROUTE_PROBES") or "").split(","):
        if "|" not in entry:
            continue
        pname, purl = (s.strip() for s in entry.split("|", 1))
        if pname and purl:
            specs.append(
                {
                    "name": pname,
                    "env": "production",
                    "severity": "P0",
                    "kind": "http",
                    "url": purl,
                    "statuses": (200, 302, 307, 308),
                    "depends_on": None,
                    "is_public": True,
                }
            )
    return specs


def run_probe(spec: dict[str, Any]) -> tuple[bool, str]:
    kind = spec["kind"]
    try:
        if kind == "dns_tcp":
            with socket.create_connection((spec["host"], int(spec["port"])), timeout=4.0):
                return True, "tcp_ok"
        if kind == "openbao":
            status, body = _http_req(spec["url"], timeout=6.0)
            data = json.loads(body) if body else {}
            if status == 200 and data.get("sealed") is False:
                return True, "unsealed"
            return False, f"http={status} sealed={data.get('sealed')}"
        if kind == "clickhouse_otlp":
            q = urllib.parse.urlencode({"query": "SELECT 1"})
            hdr = {"X-ClickHouse-User": "alert_reader", "X-ClickHouse-Key": spec["ch_pw"]}
            st_ch, _ = _http_req(f"{spec['ch_url']}?{q}", headers=hdr, timeout=6.0)
            return (st_ch == 200, "ok" if st_ch == 200 else f"clickhouse_http={st_ch}")
        status, _ = _http_req(spec["url"], timeout=6.0)
        ok = status in spec["statuses"]
        return ok, f"http={status}"
    except Exception as exc:
        return False, f"{type(exc).__name__}"


def fetch_host_snapshots(
    cfg: dict[str, str],
    expected_hosts: tuple[str, ...] = DEFAULT_EXPECTED_HOSTS,
    optional_hosts: tuple[str, ...] = (),
    service: str = "infra3-host-guard",
) -> dict[str, dict[str, Any]]:
    ch_pw = cfg.get("OTLP_CLICKHOUSE_READER_PASSWORD") or ""
    if not ch_pw:
        return {}
    now_ts = int(time.time())
    hdr = {"X-ClickHouse-User": "alert_reader", "X-ClickHouse-Key": ch_pw}
    latest: dict[str, dict[str, Any]] = {}
    for host in dict.fromkeys((*expected_hosts, *optional_hosts)):
        safe_host = host.replace("'", "")
        query = (
            "SELECT body FROM signoz_logs.logs_v2 "
            f"WHERE resources_string['service.name'] = '{service}' "
            f"AND resources_string['host.name'] = '{safe_host}' "
            "AND timestamp >= toUnixTimestamp64Nano(now64() - INTERVAL 15 MINUTE) "
            "ORDER BY timestamp DESC LIMIT 1 FORMAT JSONEachRow"
        )
        url = f"http://otlp-clickhouse:8123/?{urllib.parse.urlencode({'query': query})}"
        try:
            st, text = _http_req(url, headers=hdr, timeout=6.0)
        except Exception:
            continue
        if st != 200 or not text.strip():
            continue
        try:
            row = json.loads(text.splitlines()[0])
            snap = json.loads(row.get("body") or "{}")
            ts = int(snap.get("generated_at_unix") or 0)
            # Reject spoofed body host mismatch or future timestamps.
            if str(snap.get("host") or "").strip() != host or ts > now_ts + 60:
                continue
            latest[host] = snap
        except (TypeError, ValueError):
            continue
    return latest


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def evaluate_host_faults(
    snapshots: dict[str, dict[str, Any]],
    thresholds: dict[str, int],
    *,
    now_ts: int,
    expected_hosts: tuple[str, ...] = EXPECTED_HOSTS,
    optional_hosts: tuple[str, ...] = (),
    expected_prod_app_containers: tuple[str, ...] = DEFAULT_EXPECTED_PROD_APP_CONTAINERS,
    clickhouse_ok: bool = True,
) -> list[dict[str, Any]]:
    faults: list[dict[str, Any]] = []
    optional_set = set(optional_hosts)
    for host in dict.fromkeys((*expected_hosts, *optional_hosts)):
        is_optional = host in optional_set and host not in expected_hosts
        env_name = "staging" if host in STAGING_HOSTS else "production"
        snap = snapshots.get(host)
        if not isinstance(snap, dict) or not snap:
            if clickhouse_ok:
                sev = "INFO" if is_optional else ("P0" if env_name == "production" else "P2")
                faults.append(
                    {
                        "id": f"host:{host}:stale",
                        "env": env_name,
                        "status": "UNKNOWN",
                        "severity": sev,
                        "page": not is_optional,
                        "target": f"host/{host}",
                        "symptom": "No host guard snapshot received in last 15m",
                    }
                )
            continue
        gen_ts = snap.get("generated_at_unix")
        if not _is_strict_int(gen_ts):
            faults.append(
                {
                    "id": f"host:{host}:incomplete",
                    "env": env_name,
                    "status": "UNKNOWN",
                    "severity": "P0" if env_name == "production" else "P2",
                    "target": f"host/{host}",
                    "symptom": "Host guard snapshot missing valid generated_at_unix",
                }
            )
            continue
        age = now_ts - gen_ts
        if age > HOST_STALE_SEC:
            if not clickhouse_ok:
                continue
            sev = "INFO" if is_optional else ("P0" if env_name == "production" else "P2")
            faults.append(
                {
                    "id": f"host:{host}:stale",
                    "env": env_name,
                    "status": "UNKNOWN",
                    "severity": sev,
                    "page": not is_optional,
                    "target": f"host/{host}",
                    "symptom": f"Host guard snapshot stale ({age}s > {HOST_STALE_SEC}s)",
                }
            )
            if is_optional:
                continue
        missing_fields: list[str] = []
        disk_pct = snap.get("disk_pct")
        oom_count = snap.get("oom_count")
        unhealthy = snap.get("unhealthy_containers")
        failed_backup_units = snap.get("failed_backup_units")
        d_age = snap.get("daily_backup_age_hours")
        w_age = snap.get("weekly_backup_age_hours")
        cf_rescue = snap.get("cf_rescue_ok")
        ts_rescue = snap.get("ts_rescue_ok")
        if not _is_strict_int(disk_pct):
            missing_fields.append("disk_pct")
        if not _is_strict_int(oom_count) and host not in NO_DOCKER_HOSTS:
            missing_fields.append("oom_count")
        if not isinstance(unhealthy, list):
            missing_fields.append("unhealthy_containers")
        if failed_backup_units is not None and not isinstance(failed_backup_units, list):
            missing_fields.append("failed_backup_units")
        if d_age is not None and not _is_strict_int(d_age):
            missing_fields.append("daily_backup_age_hours")
        if w_age is not None and not _is_strict_int(w_age):
            missing_fields.append("weekly_backup_age_hours")
        if (
            not is_optional
            and host not in NO_BACKUP_HOSTS
            and not _is_strict_int(d_age)
            and not _is_strict_int(w_age)
        ):
            missing_fields.append("backup_age_hours")
        if (
            host == "prod00"
            and expected_prod_app_containers
            and not isinstance(snap.get("running_containers"), list)
        ):
            missing_fields.append("running_containers")
        if (cf_rescue is not None and not isinstance(cf_rescue, bool)) or (
            host == "pve_host" and not isinstance(cf_rescue, bool)
        ):
            missing_fields.append("cf_rescue_ok")
        if (ts_rescue is not None and not isinstance(ts_rescue, bool)) or (
            host == "pve_host" and not isinstance(ts_rescue, bool)
        ):
            missing_fields.append("ts_rescue_ok")
        if missing_fields:
            faults.append(
                {
                    "id": f"host:{host}:incomplete",
                    "env": env_name,
                    "status": "UNKNOWN",
                    "severity": "P0" if env_name == "production" else "P2",
                    "target": f"host/{host}",
                    "symptom": f"Missing or malformed metrics: {','.join(missing_fields)}",
                }
            )
        if _is_strict_int(disk_pct) and disk_pct >= thresholds["STORAGE_WARN_PCT"]:
            faults.append(
                {
                    "id": f"host:{host}:disk",
                    "env": env_name,
                    "severity": "P1",
                    "target": f"host/{host}",
                    "symptom": (
                        f"Disk usage {disk_pct}% >= {thresholds['STORAGE_WARN_PCT']}%"
                    ),
                }
            )
        if _is_strict_int(oom_count) and oom_count >= 1:
            faults.append(
                {
                    "id": f"host:{host}:oom",
                    "env": env_name,
                    "severity": "P1",
                    "target": f"host/{host}",
                    "symptom": f"OOMKilled container count={oom_count}",
                }
            )
        backup_unit_failures: list[str] = []
        non_backup_unhealthy: list[str] = []
        if isinstance(failed_backup_units, list):
            for x in failed_backup_units:
                s = str(x).strip()
                if s and s not in backup_unit_failures:
                    backup_unit_failures.append(s)
        if isinstance(unhealthy, list):
            for x in unhealthy:
                s = str(x)
                norm = s.strip()
                if norm in BACKUP_VERIFY_UNITS:
                    if norm not in backup_unit_failures:
                        backup_unit_failures.append(norm)
                else:
                    non_backup_unhealthy.append(s)
        backup_symptoms: list[str] = []
        backup_severity: str | None = None
        if _is_strict_int(d_age) and d_age > thresholds["DAILY_BACKUP_STALE_ALERT_HOURS"]:
            backup_symptoms.append(
                f"Daily backup stale ({d_age}h > "
                f"{thresholds['DAILY_BACKUP_STALE_ALERT_HOURS']}h)"
            )
            backup_severity = "P1"
        if _is_strict_int(w_age) and w_age > thresholds["WEEKLY_BACKUP_STALE_ALERT_HOURS"]:
            backup_symptoms.append(
                f"Weekly backup stale ({w_age}h > "
                f"{thresholds['WEEKLY_BACKUP_STALE_ALERT_HOURS']}h)"
            )
            if backup_severity is None:
                backup_severity = "P2"
        if backup_unit_failures:
            backup_symptoms.append(
                f"Failed backup unit(s): {','.join(backup_unit_failures[:5])}"
            )
            backup_severity = "P1"
        if backup_symptoms:
            faults.append(
                {
                    "id": f"host:{host}:backup",
                    "env": env_name,
                    "severity": backup_severity or "P1",
                    "target": f"host/{host}",
                    "symptom": "; ".join(backup_symptoms),
                }
            )
        if non_backup_unhealthy:
            faults.append(
                {
                    "id": f"host:{host}:containers",
                    "env": env_name,
                    "severity": "P1",
                    "target": f"host/{host}",
                    "symptom": (
                        "Unhealthy/restarting containers: "
                        f"{','.join(non_backup_unhealthy[:5])}"
                    ),
                }
            )
        if host == "prod00" and expected_prod_app_containers:
            running = snap.get("running_containers")
            if isinstance(running, list):
                running_set = {str(x) for x in running}
                for cname in expected_prod_app_containers:
                    if cname not in running_set:
                        faults.append(
                            {
                                "id": f"app:{cname}:down",
                                "env": "production",
                                "severity": "P0",
                                "target": f"app/{cname}",
                                "symptom": f"Expected production container not running: {cname}",
                            }
                        )
        if cf_rescue is False or ts_rescue is False:
            closed_doors = [
                name
                for name, flag in (("cf", cf_rescue), ("ts", ts_rescue))
                if flag is False
            ]
            faults.append(
                {
                    "id": f"host:{host}:rescue_door",
                    "env": env_name,
                    "severity": "P0" if env_name == "production" else "P1",
                    "target": f"host/{host}",
                    "symptom": f"Rescue door down: {','.join(closed_doors)}",
                }
            )
    return faults


def read_job_servers(
    cfg: dict[str, str],
) -> list[tuple[str, str, list[dict[str, str]] | None]]:
    """(environment, server, its failed and missed runs) of every Prefect server that has to report.

    None: no report of the last 15 minutes holds a reading of it, which never counts as healthy.
    The host of each server sends the reports (services/otlp/job_states.py).
    """
    raw = cfg.get("EXPECTED_JOB_SERVERS") or ""
    servers = [tuple(entry.split("|")) for entry in raw.split(",") if entry]
    if not servers:
        return []
    hosts = tuple(sorted({host for _, host, _ in servers}))
    reports = fetch_host_snapshots(cfg, expected_hosts=hosts, service="infra3-job-states")
    found = []
    for env, host, name in servers:
        try:
            runs = [
                {key: str(run[key]) for key in ("id", "what", "job")}
                for run in reports[host]["servers"][name]["runs"]
            ]
        except (KeyError, TypeError):
            runs = None
        found.append((env, name, runs))
    return found


def evaluate_probes_with_deps(
    specs: list[dict[str, Any]],
    runner=run_probe,
) -> tuple[list[dict[str, Any]], set[str]]:
    failed_names: set[str] = set()
    results: list[dict[str, Any]] = []
    for spec in specs:
        dep = spec.get("depends_on")
        if dep and dep in failed_names:
            results.append(
                {**spec, "ok": True, "suppressed": True, "detail": f"suppressed_by:{dep}"}
            )
            continue
        ok, detail = runner(spec)
        if not ok:
            failed_names.add(spec["name"])
        results.append({**spec, "ok": ok, "suppressed": False, "detail": detail})
    return results, failed_names


def _read_json(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    if not path.is_file():
        return dict(default)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else dict(default)
    except (OSError, ValueError):
        return dict(default)


def _write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def build_heartbeat_payload(
    *,
    ok: bool,
    detail: str,
    last_delivery_ok_at: int | None,
    failing_public_routes: list[str],
    ledger: dict[str, Any],
    hosts: dict[str, dict[str, Any]],
    optional_hosts: tuple[str, ...] = (),
    service_ok: bool | None = None,
) -> dict[str, Any]:
    now_d = datetime.now(UTC).date()
    days = ledger.get("days") or {}

    def _window(n: int) -> dict[str, int]:
        total = healthy = 0
        for off in range(n):
            key = (now_d - timedelta(days=off)).isoformat()
            d = days.get(key) or {}
            total += int(d.get("total") or 0)
            healthy += int(d.get("healthy") or 0)
        return {"total": total, "healthy": healthy}

    now_unix = int(time.time())
    host_sum: dict[str, dict[str, Any]] = {}
    for h, s in sorted(hosts.items()):
        age_s = max(0, now_unix - int(s.get("generated_at_unix") or 0))
        host_sum[h] = {
            "status": "UNKNOWN" if age_s > HOST_STALE_SEC else "OK",
            "disk": s["disk_pct"] if _is_strict_int(s.get("disk_pct")) else None,
            "bkp_h": s.get("daily_backup_age_hours")
            if s.get("daily_backup_age_hours") is not None
            else s.get("weekly_backup_age_hours"),
            "age_s": age_s,
        }
    for h in sorted(set(optional_hosts) - set(host_sum)):
        host_sum[h] = {"status": "UNKNOWN", "disk": None, "bkp_h": None, "age_s": None}
    payload: dict[str, Any] = {
        "schema": 2,
        "environment": "production",
        "name": "platform-alerting-probes",
        "ok": bool(ok),
        "detail": detail[:280],
        "last_delivery_ok_at": last_delivery_ok_at,
        "failing_public_routes": sorted(failing_public_routes)[:32],
        "summary": {
            "days_7d": _window(7),
            "days_30d": _window(30),
            "hosts": host_sum,
        },
    }
    if service_ok is not None:
        payload["service_ok"] = bool(service_ok)
    return payload


def _parse_iso_ts(raw: str) -> float | None:
    try:
        dt = datetime.fromisoformat(str(raw).strip().replace("Z", "+00:00"))
        return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).timestamp()
    except ValueError:
        return None


def _sigv4_s3_list_v2(
    endpoint: str, bucket: str, ak: str, sk: str, prefix: str, *, http_fn=_http_req
) -> list[dict[str, Any]]:
    now = datetime.now(UTC)
    amz_date, date_stamp = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    u = urllib.parse.urlsplit(endpoint.rstrip("/"))
    host = u.netloc
    path = f"/{bucket}"
    qs = urllib.parse.urlencode(
        sorted([("list-type", "2"), ("max-keys", "100"), ("prefix", prefix)]),
        quote_via=urllib.parse.quote,
    )
    payload_hash = hashlib.sha256(b"").hexdigest()
    canon_hdr = f"host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
    signed_hdr = "host;x-amz-content-sha256;x-amz-date"
    canon_req = "\n".join(("GET", path, qs, canon_hdr, signed_hdr, payload_hash))
    scope = f"{date_stamp}/auto/s3/aws4_request"
    sts = "\n".join(
        ("AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canon_req.encode()).hexdigest())
    )
    k = hmac.new(f"AWS4{sk}".encode(), date_stamp.encode(), hashlib.sha256).digest()
    for part in ("auto", "s3", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    auth = f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed_hdr}, Signature={sig}"
    url = f"{u.scheme}://{host}{path}?{qs}"
    st, text = http_fn(
        url,
        headers={
            "Authorization": auth,
            "x-amz-date": amz_date,
            "x-amz-content-sha256": payload_hash,
        },
        timeout=10.0,
    )
    if st != 200:
        raise RuntimeError(f"s3_list_http_{st}")
    root = ET.fromstring(text)
    out: list[dict[str, Any]] = []
    for elem in root.iter():
        if not elem.tag.endswith("Contents"):
            continue
        row: dict[str, Any] = {}
        for child in elem:
            tag = child.tag.rsplit("}", 1)[-1]
            if tag in ("Key", "LastModified", "Size"):
                row[tag] = child.text or ""
        if row.get("Key"):
            out.append(
                {
                    "key": row["Key"],
                    "size": int(row.get("Size") or 0),
                    "mod_time": row.get("LastModified") or "",
                }
            )
    return out


def check_cold_backup_health(
    cfg: dict[str, str],
    *,
    now_ts: int | None = None,
    http_fn=_http_req,
    list_fn=None,
    require_complete: bool = False,
) -> list[dict[str, Any]]:
    now = int(time.time()) if now_ts is None else int(now_ts)
    acct = (cfg.get("CF_ACCOUNT_ID") or "").strip()
    bkt = (cfg.get("COLD_R2_BUCKET") or "").strip()
    cf_tok = (cfg.get("CF_WATCHDOG_RO_TOKEN") or "").strip()
    s3_ep = (cfg.get("COLD_R2_S3_ENDPOINT") or "").strip()
    s3_ak = (cfg.get("COLD_R2_ACCESS_KEY") or "").strip()
    s3_sk = (cfg.get("COLD_R2_SECRET_KEY") or "").strip()
    has_list = list_fn is not None or bool(s3_ep and s3_ak and s3_sk)
    if not (bkt and acct and cf_tok and has_list):
        if not require_complete:
            if not (bkt and ((acct and cf_tok) or has_list)):
                return []
        else:
            return [
                {
                    "id": "host:storage:backup",
                    "env": "production",
                    "severity": "P1",
                    "page": True,
                    "target": "backup/cold-r2",
                    "symptom": "cold_r2_config_missing",
                }
            ]
    problems: list[str] = []
    if acct and cf_tok:
        url = f"https://api.cloudflare.com/client/v4/accounts/{acct}/r2/buckets/{bkt}/lock"
        try:
            st, text = http_fn(url, headers={"Authorization": f"Bearer {cf_tok}"}, timeout=10.0)
            body = json.loads(text) if text else {}
            res = body.get("result") if st == 200 and body.get("success") else None
            rules = res.get("rules") if isinstance(res, dict) else res
            if not isinstance(rules, list):
                problems.append(f"lock_unreadable:http_{st}")
            else:
                min_sec = MIN_R2_LOCK_DAYS * 86400
                ok_lock = any(
                    isinstance(r, dict)
                    and r.get("enabled") is True
                    and r.get("prefix") in (None, "")
                    and isinstance((r.get("condition") or {}).get("maxAgeSeconds"), (int, float))
                    and r["condition"]["maxAgeSeconds"] >= min_sec
                    for r in rules
                )
                if not ok_lock:
                    problems.append(f"lock_below_{MIN_R2_LOCK_DAYS}d")
        except Exception as exc:
            problems.append(f"lock_check_error:{type(exc).__name__}")
    lister = list_fn
    if lister is None and s3_ep and s3_ak and s3_sk:
        lister = lambda pfx: _sigv4_s3_list_v2(  # noqa: E731
            s3_ep, bkt, s3_ak, s3_sk, pfx, http_fn=http_fn
        )
    if lister is not None:
        raw_pfx = (cfg.get("COLD_R2_DAILY_PREFIXES") or "").strip()
        daily_pfx = (
            tuple(p.strip() for p in raw_pfx.split(",") if p.strip())
            if raw_pfx
            else DEFAULT_COLD_DAILY_PREFIXES
        )
        checks = [(p, DAILY_COLD_COPY_MAX_AGE_HOURS) for p in daily_pfx]
        if (cfg.get("COLD_R2_CHECK_1PASSWORD") or "").strip() == "1":
            checks.append(("1password/", ONEPASSWORD_COLD_COPY_MAX_AGE_HOURS))
        for pfx, max_h in checks:
            try:
                objs = lister(pfx)
            except Exception as exc:
                problems.append(f"list_error:{pfx}:{type(exc).__name__}")
                continue
            dated = [
                (ts, int(o.get("size") or 0))
                for o in (objs or ())
                if isinstance(o, dict)
                and (ts := _parse_iso_ts(o.get("mod_time") or "")) is not None
            ]
            if not dated:
                problems.append(f"missing:{pfx}")
                continue
            latest_ts, latest_sz = max(dated, key=lambda pair: pair[0])
            age_h = max(0.0, (now - latest_ts) / 3600.0)
            if latest_sz <= 0:
                problems.append(f"zero_bytes:{pfx}")
            elif age_h > max_h:
                problems.append(f"stale:{pfx}:{age_h:.1f}h")
    if not problems:
        return []
    return [
        {
            "id": "host:storage:backup",
            "env": "production",
            "severity": "P1",
            "page": True,
            "target": "backup/cold-r2",
            "symptom": "; ".join(problems)[:280],
        }
    ]


def _is_bucket_resource_key(rk: str, bucket: str) -> bool:
    prefix = "com.cloudflare.edge.r2.bucket."
    if not rk.startswith(prefix) or "*" in rk:
        return False
    pat = r"(?:[0-9a-f]{32}_[a-z0-9-]+_)?" + re.escape(bucket)
    return bool(re.fullmatch(pat, rk[len(prefix):]))


def check_governance_drift(
    cfg: dict[str, str],
    *,
    repo: str = "wangzitian0/infra3",
    http_fn=_http_req,
    require_complete: bool = False,
) -> list[dict[str, Any]]:
    gh_tok = (cfg.get("GH_ADMIN_RO_TOKEN") or "").strip()
    cf_tok = (cfg.get("CF_WATCHDOG_RO_TOKEN") or "").strip()
    acct = (cfg.get("CF_ACCOUNT_ID") or "").strip()
    if not (gh_tok and cf_tok and acct):
        if require_complete:
            return [
                {
                    "id": "governance:drift",
                    "env": "production",
                    "severity": "P2",
                    "page": True,
                    "target": "governance",
                    "symptom": "governance_config_missing",
                }
            ]
        if not (gh_tok or (cf_tok and acct)):
            return []
    problems: list[str] = []
    if gh_tok:
        hdr = {"Authorization": f"Bearer {gh_tok}", "Accept": "application/vnd.github+json"}
        base = f"https://api.github.com/repos/{repo}"
        try:
            st, text = http_fn(f"{base}/rulesets", headers=hdr, timeout=10.0)
            rs_list = json.loads(text) if st == 200 and text else None
            if not isinstance(rs_list, list):
                problems.append(f"gh_rulesets:http_{st}")
            else:
                active = []
                for it in rs_list:
                    if isinstance(it, dict) and it.get("enforcement") == "active":
                        ds, dt = http_fn(f"{base}/rulesets/{it['id']}", headers=hdr, timeout=10.0)
                        if ds == 200 and dt:
                            active.append(json.loads(dt))
                        else:
                            problems.append(f"gh_ruleset_{it.get('id')}:http_{ds}")
                def_rs = [
                    r
                    for r in active
                    if "~DEFAULT_BRANCH"
                    in ((r.get("conditions") or {}).get("ref_name") or {}).get("include", ())
                    and not ((r.get("conditions") or {}).get("ref_name") or {}).get("exclude")
                ]
                co_ok = any(
                    ru.get("type") == "pull_request"
                    and (ru.get("parameters") or {}).get("require_code_owner_review") is True
                    for r in def_rs
                    for ru in (r.get("rules") or ())
                )
                checks = {
                    c.get("context")
                    for r in def_rs
                    for ru in (r.get("rules") or ())
                    if ru.get("type") == "required_status_checks"
                    for c in ((ru.get("parameters") or {}).get("required_status_checks") or ())
                    if isinstance(c, dict)
                }
                byp_ok = any(
                    isinstance(a, dict)
                    and a.get("bypass_mode") in {"always", "pull_request"}
                    and (
                        (a.get("actor_type") == "RepositoryRole" and a.get("actor_id") == 5)
                        or (a.get("actor_type") == "User" and a.get("actor_id") == OWNER_USER_ID)
                    )
                    for r in def_rs
                    for a in (r.get("bypass_actors") or ())
                )
                if not (co_ok and REQUIRED_MAIN_CHECKS <= checks):
                    problems.append("gh_main_ruleset_drift")
                if not byp_ok:
                    problems.append("gh_owner_bypass_missing")
            es, et = http_fn(
                f"{base}/environments/production/deployment-branch-policies",
                headers=hdr,
                timeout=10.0,
            )
            ep = json.loads(et) if es == 200 and et else {}
            bps = [
                (p.get("type"), p.get("name"))
                for p in (ep.get("branch_policies") or ())
                if isinstance(p, dict)
            ]
            if es != 200 or bps != [("branch", "main")]:
                problems.append("gh_prod_env_lock_drift")
            il_st, il_txt = http_fn(f"{base}/interaction-limits", headers=hdr, timeout=10.0)
            il_doc = json.loads(il_txt) if il_st == 200 and il_txt else {}
            fp_st, fp_txt = http_fn(
                f"{base}/actions/permissions/fork-pr-contributor-approval",
                headers=hdr,
                timeout=10.0,
            )
            fp_doc = json.loads(fp_txt) if fp_st == 200 and fp_txt else {}
            il_ok = isinstance(il_doc, dict) and il_doc.get("limit") == "collaborators_only"
            fp_ok = (
                isinstance(fp_doc, dict)
                and fp_doc.get("approval_policy") == "all_external_contributors"
            )
            if il_st != 200 or not il_ok or fp_st != 200 or not fp_ok:
                problems.append("gh_admin_switches_drift")
        except Exception as exc:
            problems.append(f"gh_gov_error:{type(exc).__name__}")
    if cf_tok and acct:
        try:
            url = f"https://api.cloudflare.com/client/v4/accounts/{acct}/access/apps"
            st, text = http_fn(url, headers={"Authorization": f"Bearer {cf_tok}"}, timeout=10.0)
            body = json.loads(text) if st == 200 and text else {}
            min_apps = int(cfg.get("MIN_ACCESS_APPS") or 5)
            cnt = len(body.get("result") or ()) if body.get("success") else -1
            if st != 200 or cnt < min_apps:
                problems.append(f"cf_access_apps:{cnt}")
            tok_url = "https://api.cloudflare.com/client/v4/user/tokens?per_page=100"
            ts, ttxt = http_fn(tok_url, headers={"Authorization": f"Bearer {cf_tok}"}, timeout=10.0)
            tdoc = json.loads(ttxt) if ts == 200 and ttxt else {}
            result = (tdoc.get("result") or ()) if isinstance(tdoc, dict) else ()
            info = (tdoc.get("result_info") or {}) if isinstance(tdoc, dict) else {}
            truncated = isinstance(info, dict) and (
                int(info.get("total_pages") or 1) > 1
                or int(info.get("count") or 0) > len(result)
            )
            if ts != 200 or not isinstance(tdoc, dict) or not tdoc.get("success") or truncated:
                problems.append(f"cf_r2_token_isolation:http_{ts}:truncated_{truncated}")
            else:
                b_prod = (cfg.get("R2_STATE_PROD_BUCKET") or "infra3-state-prod").strip()
                b_cold = (cfg.get("COLD_R2_BUCKET") or "infra3-cold-backups").strip()
                b_nonprod = (cfg.get("R2_STATE_NONPROD_BUCKET") or "infra3-state-nonprod").strip()
                b_bot = (cfg.get("R2_BOT_BUCKET") or "infra3-bot").strip()
                by_name: dict[str, dict[str, Any]] = {}
                dups: set[str] = set()
                for it in result:
                    if isinstance(it, dict) and it.get("status") == "active":
                        tn = str(it.get("name") or "")
                        if tn in by_name:
                            dups.add(tn)
                        else:
                            by_name[tn] = it
                specs = (
                    ("infra3-r2-state-nonprod", b_nonprod, (b_prod, b_cold)),
                    ("infra3-bot-memory-rw", b_bot, (b_prod, b_cold)),
                )
                for tn, must_have, forbidden in specs:
                    if tn in dups or not (tok := by_name.get(tn)):
                        tag = "duplicate" if tn in dups else "missing"
                        problems.append(f"cf_r2_token_isolation:{tag}:{tn}")
                        continue
                    pols = [p for p in (tok.get("policies") or ()) if isinstance(p, dict)]
                    allow = [p for p in pols if p.get("effect", "allow") != "deny"]
                    allow_keys = [str(rk) for p in allow for rk in (p.get("resources") or {})]
                    all_keys = [str(rk) for p in pols for rk in (p.get("resources") or {})]
                    pgs = {
                        str(pg.get("name"))
                        for p in allow
                        for pg in (p.get("permission_groups") or ())
                        if isinstance(pg, dict)
                    }
                    if any(
                        _is_bucket_resource_key(rk, fb) or fb in rk
                        for fb in forbidden
                        if fb
                        for rk in all_keys
                    ):
                        problems.append(f"cf_r2_token_isolation:cross_bucket:{tn}")
                    if not allow_keys or not all(
                        _is_bucket_resource_key(rk, must_have) for rk in allow_keys
                    ):
                        problems.append(f"cf_r2_token_isolation:wildcard_or_unscoped:{tn}")
                    if "Workers R2 Storage Write" in pgs:
                        problems.append(f"cf_r2_token_isolation:acct_write:{tn}")
        except Exception as exc:
            problems.append(f"cf_gov_error:{type(exc).__name__}")
    if not problems:
        return []
    return [
        {
            "id": "governance:drift",
            "env": "production",
            "severity": "P2",
            "page": True,
            "target": "governance",
            "symptom": "; ".join(problems)[:280],
        }
    ]


def maybe_send_periodic_report(
    cfg: dict[str, str],
    state: dict[str, Any],
    *,
    now_ts: int,
    ledger: dict[str, Any],
    aux_faults: list[dict[str, Any]],
    deliver_fn=deliver_card,
) -> list[str]:
    if not (cfg.get("FEISHU_REPORTS_CHAT_ID") or "").strip():
        return []
    dt = datetime.fromtimestamp(now_ts, UTC)
    sent_map = state.setdefault("last_report_periods", {})
    due: list[tuple[str, str]] = []
    if dt.hour > 2 or (dt.hour == 2 and dt.minute >= 17):
        due.append(("daily", dt.strftime("%Y-%m-%d")))
    if dt.weekday() == 0 and dt.hour >= 1:
        due.append(("weekly", f"{dt.isocalendar().year}-W{dt.isocalendar().week:02d}"))
    if dt.day == 1 and dt.hour >= 2:
        due.append(("monthly", dt.strftime("%Y-%m")))
    delivered: list[str] = []
    days = ledger.get("days") or {}
    recent = [days.get((dt.date() - timedelta(days=i)).isoformat()) or {} for i in range(30)]
    total = sum(int(d.get("total") or 0) for d in recent)
    healthy = sum(int(d.get("healthy") or 0) for d in recent)
    status = "DEGRADED" if aux_faults else "HEALTHY"
    for mode, key in due:
        if sent_map.get(mode) == key:
            continue
        card = build_feishu_card(
            f"[infra3] {mode.title()} Report ({status})",
            level="INFO" if not aux_faults else "P1",
            env="reports",
            target=f"report/{mode}",
            symptom=f"30d={healthy}/{total}; findings={len(aux_faults)}",
            next_step="Inspect alerts if degraded.",
            template="green" if not aux_faults else "orange",
            since_unix=now_ts,
        )
        deliver_fn(cfg, card, env_name="reports")
        sent_map[mode] = key
        delivered.append(mode)
    return delivered


def run_cycle(state_file: Path = STATE_FILE, ledger_file: Path = LEDGER_FILE) -> None:
    cfg = load_env_file(DEFAULT_ENV_FILE)
    thresholds = load_thresholds(DEFAULT_ALERTS_FILE)
    now_ts = int(time.time())
    state = _read_json(state_file, {"items": {}, "last_delivery_ok_at": None})
    items: dict[str, dict[str, Any]] = state.setdefault("items", {})
    ledger = _read_json(ledger_file, {"days": {}})

    specs = build_probe_specs(cfg)
    probe_results, failed_probes = evaluate_probes_with_deps(specs)
    clickhouse_ok = "clickhouse-otlp" not in failed_probes
    raw_expected = (cfg.get("EXPECTED_GUARD_HOSTS") or "").strip()
    expected_hosts = tuple(
        sorted(
            set(DEFAULT_EXPECTED_HOSTS)
            | {h.strip() for h in raw_expected.split(",") if h.strip()}
        )
    )
    raw_optional = (cfg.get("OPTIONAL_GUARD_HOSTS") or "").strip()
    optional_hosts = (
        tuple(sorted({h.strip() for h in raw_optional.split(",") if h.strip()}))
        if raw_optional
        else DEFAULT_OPTIONAL_HOSTS
    )
    snapshots = (
        fetch_host_snapshots(
            cfg, expected_hosts=expected_hosts, optional_hosts=optional_hosts
        )
        if clickhouse_ok
        else {}
    )
    raw_expected_apps = (cfg.get("EXPECTED_PROD_APP_CONTAINERS") or "").strip()
    expected_prod_apps = (
        tuple(sorted({a.strip() for a in raw_expected_apps.split(",") if a.strip()}))
        if raw_expected_apps
        else DEFAULT_EXPECTED_PROD_APP_CONTAINERS
    )
    host_faults = evaluate_host_faults(
        snapshots,
        thresholds,
        now_ts=now_ts,
        expected_hosts=expected_hosts,
        optional_hosts=optional_hosts,
        expected_prod_app_containers=expected_prod_apps,
        clickhouse_ok=clickhouse_ok,
    )

    signals: dict[str, dict[str, Any]] = {}
    for res in probe_results:
        if res["suppressed"]:
            continue
        sid = f"probe:{res['name']}"
        signals[sid] = {
            "ok": bool(res["ok"]),
            "status": "OK" if res["ok"] else "FAULT",
            "page": True,
            "env": res["env"],
            "severity": res["severity"],
            "target": res["name"],
            "symptom": res["detail"],
            "is_public": bool(res["is_public"]),
            "public_name": res["name"],
        }
    fault_map = {f["id"]: f for f in host_faults}
    aux_cache = state.setdefault("aux_checks", {"updated_at": 0, "faults": []})
    if now_ts - int(aux_cache.get("updated_at") or 0) >= AUX_CHECK_INTERVAL_SEC:
        req_aux = any(
            bool((cfg.get(k) or "").strip())
            for k in (
                "COLD_R2_BUCKET",
                "COLD_R2_S3_ENDPOINT",
                "GH_ADMIN_RO_TOKEN",
                "CF_WATCHDOG_RO_TOKEN",
                "CF_ACCOUNT_ID",
            )
        )
        aux_faults = [
            *check_cold_backup_health(cfg, now_ts=now_ts, require_complete=req_aux),
            *check_governance_drift(cfg, require_complete=req_aux),
        ]
        aux_cache["updated_at"] = now_ts
        aux_cache["faults"] = aux_faults
    else:
        aux_faults = list(aux_cache.get("faults") or [])
    for af in aux_faults:
        fault_map[af["id"]] = af
    for fid, f in fault_map.items():
        signals[fid] = {
            "ok": False,
            "status": str(f.get("status") or "FAULT"),
            "page": bool(f.get("page", True)),
            "env": f["env"],
            "severity": f["severity"],
            "target": f["target"],
            "symptom": f["symptom"],
            "is_public": False,
            "public_name": "",
        }
    # Without the store no report can be read, and the store has an alert of its own.
    job_servers = read_job_servers(cfg) if clickhouse_ok else []
    for env, server, runs in job_servers:
        signals[f"jobs:{server}:unread"] = {
            "ok": runs is not None,
            "status": "OK" if runs is not None else "UNKNOWN",
            "page": True,
            "env": env,
            "severity": "P1" if env == "production" else "P2",
            "target": f"jobs/{server}",
            "symptom": "Job states not read in the last 15m: a failed job would not show",
            "is_public": False,
            "public_name": "",
        }
    listed_hosts = (*expected_hosts, *optional_hosts)
    for prev_id in list(items.keys()):
        if prev_id in signals:
            continue
        # Only checks in a row count: the count starts again unless this one proves health.
        passes, items[prev_id]["passes"] = items[prev_id]["passes"], 0
        if not clickhouse_ok:
            continue
        kind, _, rest = prev_id.partition(":")
        name, _, fault = rest.partition(":")
        host = "prod00" if kind == "app" else name
        snap = snapshots.get(host) or {}
        gen_ts = snap.get("generated_at_unix")
        fresh = _is_strict_int(gen_ts) and now_ts - gen_ts <= HOST_STALE_SEC
        if kind == "app":
            # An app is back only when a fresh report of its host lists it as running and not as
            # restarting or unhealthy: `docker ps` lists those too.
            unhealthy = snap.get("unhealthy_containers")
            sound = isinstance(unhealthy, list) and name not in unhealthy
            if not (fresh and sound and name in (snap.get("running_containers") or [])):
                continue
        elif kind == "host":
            # Do not fabricate RESOLVED from a field that the last report did not measure.
            if any(k in snap and snap[k] is None for k in FAULT_SOURCES.get(fault, ())):
                continue
            # Nor from silence: a host that is still listed recovers only by a fresh report.
            if host in listed_hosts and not fresh:
                continue
        else:
            continue
        items[prev_id]["passes"] = passes
        signals[prev_id] = {
            "ok": True,
            "status": "OK",
            "page": True,
            "env": "staging" if host in STAGING_HOSTS else "production",
            "severity": "P1",
            "target": f"{kind}/{name}",
            "symptom": "ok",
            "is_public": False,
            "public_name": "",
        }

    delivery_ok = True
    delivery_err = ""
    failing_public: list[str] = []
    for sid, sig in sorted(signals.items()):
        rec = items.setdefault(
            sid, {"fails": 0, "passes": 0, "active": False, "since": None, "paged": False}
        )
        if sig["ok"]:
            rec["fails"] = 0
            rec["passes"] = int(rec["passes"]) + 1
            if rec["active"] and rec["passes"] >= RECOVERY_THRESHOLD:
                if rec.get("paged"):
                    card = build_feishu_card(
                        f"[infra3] RESOLVED: {sig['target']}",
                        level="RESOLVED",
                        env=sig["env"],
                        target=sig["target"],
                        symptom="Check recovered",
                        next_step="No action required.",
                        template="green",
                        since_unix=rec.get("since"),
                    )
                    try:
                        deliver_card(cfg, card, env_name=sig["env"])
                        if sig["env"] == "production":
                            state["last_delivery_ok_at"] = now_ts
                    except Exception as exc:
                        delivery_ok = False
                        delivery_err = str(exc)
                        continue
                rec["active"] = False
                rec["paged"] = False
                rec["since"] = None
            if not rec["active"]:
                rec["status"] = "OK"
        else:
            rec["passes"] = 0
            rec["fails"] = int(rec["fails"]) + 1
            rec["status"] = str(sig.get("status") or "FAULT")
            if not rec["active"] and rec["fails"] >= FAILURE_THRESHOLD:
                rec["active"] = True
                rec["since"] = now_ts
            if rec["active"] and not rec.get("paged") and sig.get("page", True):
                card = build_feishu_card(
                    f"[infra3] {sig['severity']}: {sig['target']}",
                    level=sig["severity"],
                    env=sig["env"],
                    target=sig["target"],
                    symptom=sig["symptom"],
                    next_step="Inspect container/host logs on data00 or target VM.",
                    template="red" if sig["severity"] == "P0" else "orange",
                    since_unix=rec.get("since"),
                )
                try:
                    deliver_card(cfg, card, env_name=sig["env"])
                    rec["paged"] = True
                    if sig["env"] == "production":
                        state["last_delivery_ok_at"] = now_ts
                except Exception as exc:
                    delivery_ok = False
                    delivery_err = str(exc)
        if rec.get("active") and rec.get("paged") and sig.get("is_public"):
            failing_public.append(sig["public_name"])

    # A run is told once: it stays on this list for as long as the reports name it.
    told: dict[str, int] = state.setdefault("jobs_told", {})
    for env, server, runs in job_servers:
        new: dict[str, str] = {}
        for run in runs or []:
            key = f"{run['id']}:{run['what']}"
            if key in told:
                told[key] = now_ts
            else:
                new[key] = f"{run['job']} {run['what']}"
        if not new:
            continue
        more = f" and {len(new) - 10} more" if len(new) > 10 else ""
        severity = "P1" if env == "production" else "P2"
        card = build_feishu_card(
            f"[infra3] {severity}: jobs/{server}",
            level=severity,
            env=env,
            target=f"jobs/{server}",
            symptom=f"{len(new)} job run(s): {', '.join([*new.values()][:10])}{more}",
            next_step="Read the runs in Prefect and the logs of the worker.",
            template="orange",
        )
        try:
            deliver_card(cfg, card, env_name=env)
            told.update(dict.fromkeys(new, now_ts))
            if env == "production":
                state["last_delivery_ok_at"] = now_ts
        except Exception as exc:
            delivery_ok = False
            delivery_err = str(exc)
    state["jobs_told"] = {k: seen for k, seen in told.items() if now_ts - seen < 2 * 86400}

    day_key = datetime.now(UTC).date().isoformat()
    day_entry = ledger.setdefault("days", {}).setdefault(day_key, {"total": 0, "healthy": 0})
    day_entry["total"] = int(day_entry["total"]) + 1
    prod_probes_ok = all(
        r["ok"] or r["suppressed"]
        for r in probe_results
        if r["env"] == "production" and r.get("severity") != "P2"
    )
    prod_hosts_ok = not any(
        f["env"] == "production" and not f["id"].endswith(":backup")
        for f in host_faults
    )
    service_ok = bool(prod_probes_ok and prod_hosts_ok)
    if service_ok:
        day_entry["healthy"] = int(day_entry["healthy"]) + 1
    cutoff = (datetime.now(UTC).date() - timedelta(days=RETENTION_DAYS)).isoformat()
    ledger["days"] = {k: v for k, v in ledger["days"].items() if k >= cutoff}
    _write_json(ledger_file, ledger)
    try:
        maybe_send_periodic_report(cfg, state, now_ts=now_ts, ledger=ledger, aux_faults=aux_faults)
    except Exception as exc:
        print(f"periodic_report_error err={type(exc).__name__}: {exc}", file=sys.stderr, flush=True)

    state["updated_at"] = now_ts
    state["ok"] = delivery_ok
    state["detail"] = delivery_err or "ok"
    state["failing_public_routes"] = sorted(failing_public)
    _write_json(state_file, state)

    hb_url = (cfg.get("HEARTBEAT_URL") or "").strip()
    hb_tok = (cfg.get("HEARTBEAT_TOKEN") or "").strip()
    if hb_url and hb_tok:
        hb = build_heartbeat_payload(
            ok=delivery_ok,
            service_ok=service_ok,
            detail=delivery_err or "ok",
            last_delivery_ok_at=state.get("last_delivery_ok_at"),
            failing_public_routes=failing_public,
            ledger=ledger,
            hosts=snapshots,
            optional_hosts=optional_hosts,
        )
        try:
            st, _ = _http_req(
                hb_url,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {hb_tok}",
                },
                body=json.dumps(hb).encode("utf-8"),
                timeout=10.0,
            )
            if st >= 300:
                print(f"heartbeat_post_failed status={st}", file=sys.stderr, flush=True)
        except Exception as exc:
            print(f"heartbeat_post_error err={type(exc).__name__}", file=sys.stderr, flush=True)


def _loop() -> None:
    while True:
        t0 = time.monotonic()
        try:
            with _STATE_LOCK:
                run_cycle()
        except Exception as exc:
            print(f"probe_cycle_error err={type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        time.sleep(max(1.0, LOOP_INTERVAL_SEC - (time.monotonic() - t0)))


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path != "/health":
            self._reply(404, {"error": "not_found"})
            return
        st = _read_json(STATE_FILE, {})
        age = int(time.time()) - int(st.get("updated_at") or 0)
        ok = bool(st.get("updated_at")) and age <= 180
        self._reply(
            200 if ok else 503, {"ok": ok, "state_age_sec": age, "detail": st.get("detail")}
        )

    def do_POST(self) -> None:
        if self.path != "/signoz/webhook":
            self._reply(404, {"error": "not_found"})
            return
        cfg = load_env_file(DEFAULT_ENV_FILE)
        expected_tok = (cfg.get("SIGNOZ_WEBHOOK_TOKEN") or "").strip()
        auth_hdr = self.headers.get("Authorization") or ""
        if not expected_tok or not hmac.compare_digest(auth_hdr, f"Bearer {expected_tok}"):
            self._reply(401, {"error": "unauthorized"})
            return
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self._reply(400, {"error": "invalid_content_length"})
            return
        if length <= 0 or length > 512 * 1024:
            self._reply(400, {"error": "invalid_body_length"})
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except ValueError:
            self._reply(400, {"error": "invalid_json"})
            return
        alerts = list(payload.get("alerts") or [payload])[:20]
        sent = 0
        prod_delivered = False
        err_msg: str | None = None
        for item in alerts:
            labels = item.get("labels") or payload.get("commonLabels") or {}
            ann = item.get("annotations") or {}
            status = str(item.get("status") or payload.get("status") or "firing").lower()
            env_name = str(
                labels.get("env") or labels.get("deployment.environment.name") or "production"
            )
            env_route = "staging" if "stag" in env_name.lower() else "production"
            sev = str(labels.get("severity") or ("RESOLVED" if status == "resolved" else "P1"))
            target = str(labels.get("alertname") or labels.get("service_name") or "signoz")
            symptom = str(ann.get("summary") or ann.get("description") or status)
            card = build_feishu_card(
                f"[infra3] {'RESOLVED' if status == 'resolved' else sev}: {target}",
                level="RESOLVED" if status == "resolved" else sev,
                env=env_route,
                target=target,
                symptom=symptom,
                next_step="Inspect SigNoz alerts UI for full context.",
                template="green" if status == "resolved" else "red",
            )
            try:
                deliver_card(cfg, card, env_name=env_route)
                sent += 1
                if env_route == "production":
                    prod_delivered = True
            except Exception as exc:
                err_msg = str(exc)
                break
        if prod_delivered:
            with _STATE_LOCK:
                st = _read_json(STATE_FILE, {"items": {}, "last_delivery_ok_at": None})
                st["last_delivery_ok_at"] = int(time.time())
                _write_json(STATE_FILE, st)
        if err_msg is not None:
            self._reply(502, {"error": err_msg, "sent": sent})
            return
        self._reply(200, {"status": "accepted", "sent": sent})

    def _reply(self, code: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args: Any) -> None:
        pass


def main() -> int:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    with _STATE_LOCK:
        try:
            run_cycle()
        except Exception as exc:
            print(
                f"initial_cycle_error err={type(exc).__name__}: {exc}",
                file=sys.stderr,
                flush=True,
            )
    t = threading.Thread(target=_loop, daemon=True)
    t.start()
    port = int(os.getenv("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
