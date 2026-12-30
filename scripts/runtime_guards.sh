#!/usr/bin/env bash
# Runtime storage pruning, mountpoint verification, OOM/systemd telemetry, and snapshot export (R-023).
# Delegates container lifecycle strictly to Docker Engine's native restart policy.
set -euo pipefail

STORAGE_HALT_PCT=85
MAX_DAILY_INGEST_GROWTH_PCT=5

usage() {
  cat <<'EOF'
Usage: runtime_guards.sh [--check-storage] [--path <dir>] [--mock-pct <int>]
                         [--mock-pct-after <int>]
                         [--snapshot-out <file>] [--backup-status-file <file>]
                         [--otlp-url <url>] [--weekly-backup] [--no-backup]
                         [--require-mountpoint] [--mock-unmounted] [--check-systemd]
                         [--host-name <name>] [--show-policy]
EOF
}

do_storage=0
do_policy=0
weekly_backup=0
no_backup=0
require_mountpoint=0
mock_unmounted=0
check_systemd=0
check_path="/"
mock_pct=""
mock_pct_after=""
snapshot_out=""
backup_status_file="/var/lib/infra3/backup-status.json"
otlp_url=""
host_name=""

if [ "$#" -eq 0 ]; then
  usage >&2
  exit 2
fi

while [ "$#" -gt 0 ]; do
  case "$1" in
    --check-storage) do_storage=1; shift ;;
    --path) check_path="$2"; shift 2 ;;
    --mock-pct) mock_pct="$2"; shift 2 ;;
    --mock-pct-after) mock_pct_after="$2"; shift 2 ;;
    --snapshot-out) snapshot_out="$2"; shift 2 ;;
    --backup-status-file) backup_status_file="$2"; shift 2 ;;
    --otlp-url) otlp_url="$2"; shift 2 ;;
    --weekly-backup) weekly_backup=1; shift ;;
    --no-backup) no_backup=1; shift ;;
    --require-mountpoint) require_mountpoint=1; shift ;;
    --mock-unmounted) mock_unmounted=1; shift ;;
    --check-systemd) check_systemd=1; shift ;;
    --host-name) host_name="$2"; shift 2 ;;
    --show-policy) do_policy=1; shift ;;
    *) usage >&2; exit 2 ;;
  esac
done

if [ -z "$host_name" ]; then
  host_name="$(hostname -s 2>/dev/null || hostname)"
fi

if [ "$do_policy" = "1" ]; then
  printf 'STORAGE_HALT_PCT=%s\nMAX_DAILY_INGEST_GROWTH_PCT=%s\n' \
    "$STORAGE_HALT_PCT" "$MAX_DAILY_INGEST_GROWTH_PCT"
fi

# A report has to leave on time, so its reads share one time budget. A read that is cut off is
# reported as not measured, never as empty or healthy (wangzitian0/infra3#425). The cleanup on
# its own, without --snapshot-out, is not bounded.
READ_BUDGET_SEC=10
read_deadline=$((SECONDS + READ_BUDGET_SEC))
bounded() {
  if [ -z "$snapshot_out" ]; then
    "$@"
    return
  fi
  local left=$((read_deadline - SECONDS))
  [ "$left" -ge 1 ] || return 124
  timeout --kill-after=1 "$left" "$@"
}

measure_disk_pct() {
  local override="${1:-}"
  if [ -n "$override" ]; then
    printf '%s\n' "$override"
    return
  fi
  local root_pct target_pct
  root_pct="$(bounded df -P / | awk 'NR==2 {gsub(/%/, "", $5); print $5}')" || return 1
  target_pct="$(bounded df -P "$check_path" | awk 'NR==2 {gsub(/%/, "", $5); print $5}')" || return 1
  if [ "$target_pct" -gt "$root_pct" ]; then
    printf '%s\n' "$target_pct"
  else
    printf '%s\n' "$root_pct"
  fi
}

pct=0
if [ "$do_storage" = "1" ] || [ -n "$snapshot_out" ]; then
  if ! pct="$(measure_disk_pct "$mock_pct")"; then
    [ -n "$snapshot_out" ] || exit 1
    pct=""
  fi
fi

if [ "$do_storage" = "1" ]; then
  if [ "$pct" -ge "$STORAGE_HALT_PCT" ]; then
    if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
      if docker image prune -a -f --filter "until=72h" >/dev/null; then
        if [ -n "$mock_pct_after" ]; then
          pct="$mock_pct_after"
        elif [ -z "$mock_pct" ]; then
          pct="$(measure_disk_pct)"
        fi
        read_deadline=$((SECONDS + READ_BUDGET_SEC))
        echo "STATUS=PRUNE pct=${pct} threshold=${STORAGE_HALT_PCT}"
        if [ "$pct" -ge "$STORAGE_HALT_PCT" ]; then
          echo "ALERT=DISK_OVER_THRESHOLD pct=${pct} threshold=${STORAGE_HALT_PCT}" >&2
        fi
      else
        echo "STATUS=PRUNE_FAILED pct=${pct} threshold=${STORAGE_HALT_PCT}"
      fi
    else
      echo "STATUS=PRUNE_SKIPPED pct=${pct} threshold=${STORAGE_HALT_PCT} reason=no_docker"
    fi
  else
    echo "STATUS=OK pct=${pct} threshold=${STORAGE_HALT_PCT}"
  fi
fi

if [ -n "$snapshot_out" ]; then
  oom_count=""
  unhealthy_raw=""
  failed_backup_raw=""
  running_raw=""
  runtime_oom=0
  runtime_ok=0
  containers_unread=0
  units_unread=0
  if command -v docker >/dev/null 2>&1 && bounded docker info >/dev/null 2>&1; then
    runtime_ok=1
    if ids="$(bounded docker ps -a --format '{{.ID}}' 2>/dev/null)"; then
      if [ -n "$ids" ]; then
        mapfile -t id_arr <<< "$ids"
        if insp="$(bounded docker inspect --format '{{.State.OOMKilled}}' "${id_arr[@]}" 2>/dev/null)"; then
          runtime_oom="$(printf '%s\n' "$insp" | grep -c '^true$' || true)"
        else
          runtime_ok=0
        fi
      fi
    else
      runtime_ok=0
    fi
    if states="$(bounded docker ps -a --format '{{.Names}}\t{{.State}}\t{{.Status}}' 2>/dev/null)" &&
      names="$(bounded docker ps --format '{{.Names}}' 2>/dev/null)"; then
      unhealthy_raw="$(printf '%s\n' "$states" | awk -F'\t' '$2 == "restarting" || $3 ~ /\(unhealthy\)/ {print $1}' | sort -u)"
      running_raw="$(printf '%s\n' "$names" | sort -u)"
    else
      containers_unread=1
    fi
  elif command -v podman >/dev/null 2>&1; then
    runtime_ok=1
    podman_cmd=(podman)
    if [ "$(id -u)" -eq 0 ] && id -u zitian >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
      z_uid="$(id -u zitian)"
      if [ -d "/run/user/${z_uid}" ]; then
        podman_cmd=(runuser -u zitian -- env "XDG_RUNTIME_DIR=/run/user/${z_uid}" podman)
      fi
    fi
    if ids="$(bounded "${podman_cmd[@]}" ps -a --format '{{.ID}}' 2>/dev/null)"; then
      if [ -n "$ids" ]; then
        mapfile -t id_arr <<< "$ids"
        if insp="$(bounded "${podman_cmd[@]}" inspect --format '{{.State.OOMKilled}}' -- "${id_arr[@]}" 2>/dev/null)"; then
          runtime_oom="$(printf '%s\n' "$insp" | grep -c '^true$' || true)"
        else
          runtime_ok=0
          containers_unread=1
        fi
      fi
    else
      runtime_ok=0
      containers_unread=1
    fi
  elif command -v docker >/dev/null 2>&1; then
    containers_unread=1
  fi
  if [ "$runtime_ok" = "1" ]; then
    if command -v journalctl >/dev/null 2>&1; then
      if klogs="$(bounded journalctl -k --since "-1 hour" --no-pager 2>/dev/null)"; then
        oom_summary="$(printf '%s\n' "$klogs" | grep -c 'oom-kill:' || true)"
        oom_killed="$(printf '%s\n' "$klogs" | grep -ci 'out of memory: Killed process' || true)"
        kernel_oom=$(( oom_summary >= oom_killed ? oom_summary : oom_killed ))
        oom_count=$(( runtime_oom >= kernel_oom ? runtime_oom : kernel_oom ))
      fi
    else
      oom_count="$runtime_oom"
    fi
  fi
  if [ "$require_mountpoint" = "1" ]; then
    if [ "$mock_unmounted" = "1" ] || ! bounded mountpoint -q "$check_path" 2>/dev/null; then
      unhealthy_raw="${unhealthy_raw:+$unhealthy_raw$'\n'}mount:${check_path}:unmounted"
    fi
  fi
  if [ "$check_systemd" = "1" ] && command -v systemctl >/dev/null 2>&1; then
    failed_svcs=""
    if failed_list="$(bounded systemctl --failed --plain --no-legend 2>/dev/null)"; then
      failed_svcs="$(printf '%s\n' "$failed_list" | awk '$1 ~ /\.service$/ {print "systemd:" $1}')"
    else
      units_unread=1
    fi
    if [ -n "$failed_svcs" ]; then
      while IFS= read -r svc; do
        [ -z "$svc" ] && continue
        if [ "$svc" = "systemd:infra3-backup-verify.service" ]; then
          failed_backup_raw="${failed_backup_raw:+$failed_backup_raw$'\n'}${svc}"
        else
          unhealthy_raw="${unhealthy_raw:+$unhealthy_raw$'\n'}${svc}"
        fi
      done <<< "$failed_svcs"
    fi
  fi
  mkdir -p "$(dirname "$snapshot_out")"
  python3 - "$snapshot_out" "$pct" "$oom_count" "$backup_status_file" "$weekly_backup" "$no_backup" "$host_name" "$unhealthy_raw" "$running_raw" "$otlp_url" "$failed_backup_raw" "$containers_unread" "$units_unread" <<'PY'
import json
import os
import sys
import time
from pathlib import Path

out_path = Path(sys.argv[1])
disk_pct: int | None = int(sys.argv[2]) if sys.argv[2].strip().isdigit() else None
oom_raw = sys.argv[3].strip()
oom_count: int | None = int(oom_raw) if oom_raw.isdigit() else None
bkp_path = Path(sys.argv[4])
is_weekly = sys.argv[5] == "1"
skip_backup = sys.argv[6] == "1"
host_name = sys.argv[7]
unhealthy = [line.strip() for line in sys.argv[8].splitlines() if line.strip()]
running = [line.strip() for line in sys.argv[9].splitlines() if line.strip()]
otlp_url = sys.argv[10].strip()
failed_backup_units = [line.strip() for line in sys.argv[11].splitlines() if line.strip()]
containers_unread = sys.argv[12] == "1"
units_unread = sys.argv[13] == "1"

now = int(time.time())
backup_age_h: int | None = None
if not skip_backup:
    backup_age_h = 999
    if bkp_path.is_file():
        try:
            last_ok = int(json.loads(bkp_path.read_text(encoding="utf-8"))["last_success_unix"])
            backup_age_h = max(0, (now - last_ok) // 3600)
        except Exception:
            backup_age_h = 999

# null = not measured on this host. The evaluator shows it as UNKNOWN, never as healthy.
payload = {
    "generated_at_unix": now,
    "host": host_name,
    "disk_pct": disk_pct,
    "oom_count": oom_count,
    "daily_backup_age_hours": None if (skip_backup or is_weekly) else backup_age_h,
    "weekly_backup_age_hours": backup_age_h if (is_weekly and not skip_backup) else None,
    "unhealthy_containers": None if (containers_unread or units_unread) else unhealthy,
    "failed_backup_units": None if units_unread else failed_backup_units,
    "running_containers": None if containers_unread else running,
    "cf_rescue_ok": None,
    "ts_rescue_ok": None,
}
body_text = json.dumps(payload, sort_keys=True)
tmp = out_path.with_suffix(".tmp")
tmp.write_text(body_text + "\n", encoding="utf-8")
os.replace(tmp, out_path)

if otlp_url:
    otlp_path = Path(f"{out_path}.otlp.json")
    now_ns = str(now * 1_000_000_000)
    otlp_payload = {
        "resourceLogs": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "infra3-host-guard"}},
                        {"key": "host.name", "value": {"stringValue": host_name}},
                    ]
                },
                "scopeLogs": [
                    {
                        "scope": {"name": "infra3.runtime_guards"},
                        "logRecords": [
                            {
                                "timeUnixNano": now_ns,
                                "severityText": "INFO",
                                "body": {"stringValue": body_text},
                            }
                        ],
                    }
                ],
            }
        ]
    }
    otlp_path.write_text(json.dumps(otlp_payload), encoding="utf-8")
PY
  if [ -n "$otlp_url" ]; then
    otlp_payload_file="${snapshot_out}.otlp.json"
    if [ -s "$otlp_payload_file" ] && command -v curl >/dev/null 2>&1; then
      curl -fsS --max-time 3 -H "Content-Type: application/json" --data-binary "@${otlp_payload_file}" "$otlp_url" >/dev/null 2>&1 || true
    fi
    rm -f "$otlp_payload_file"
  fi
  echo "SNAPSHOT_OK file=${snapshot_out} disk_pct=${pct} oom_count=${oom_count}"
fi
