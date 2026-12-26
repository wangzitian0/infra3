#!/usr/bin/env bash
# Runtime storage halt flag, OOM telemetry, ARP conflict detection, and alert snapshot export (R-023).
# Delegates container lifecycle strictly to Docker Engine's native restart policy.
set -euo pipefail

STORAGE_HALT_PCT=85
MAX_DAILY_INGEST_GROWTH_PCT=5

usage() {
  cat <<'EOF'
Usage: runtime_guards.sh [--check-storage] [--path <dir>] [--mock-pct <int>] [--halt-flag <file>]
                         [--check-arp] [--neigh-file <file>] [--snapshot-out <file>]
                         [--backup-status-file <file>] [--guardian-state-file <file>]
                         [--cf-rescue-ok <true|false>] [--ts-rescue-ok <true|false>]
                         [--check-rescue-doors]
                         [--otlp-url <url>] [--weekly-backup] [--no-backup]
                         [--host-name <name>] [--show-policy]
EOF
}

do_storage=0
do_arp=0
do_policy=0
weekly_backup=0
no_backup=0
check_path="/"
mock_pct=""
halt_flag="/tmp/infra3-crawler-halt.flag"
neigh_file=""
snapshot_out=""
backup_status_file="/var/lib/infra3/backup-status.json"
guardian_state_file="/var/lib/infra3-bot-guardian/state.json"
cf_rescue_ok=""
ts_rescue_ok=""
check_rescue_doors=0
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
    --halt-flag) halt_flag="$2"; shift 2 ;;
    --check-arp) do_arp=1; shift ;;
    --neigh-file) neigh_file="$2"; shift 2 ;;
    --snapshot-out) snapshot_out="$2"; shift 2 ;;
    --backup-status-file) backup_status_file="$2"; shift 2 ;;
    --guardian-state-file) guardian_state_file="$2"; shift 2 ;;
    --cf-rescue-ok) cf_rescue_ok="$2"; shift 2 ;;
    --ts-rescue-ok) ts_rescue_ok="$2"; shift 2 ;;
    --check-rescue-doors) check_rescue_doors=1; shift ;;
    --otlp-url) otlp_url="$2"; shift 2 ;;
    --weekly-backup) weekly_backup=1; shift ;;
    --no-backup) no_backup=1; shift ;;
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

pct=0
if [ "$do_storage" = "1" ] || [ -n "$snapshot_out" ]; then
  if [ -n "$mock_pct" ]; then
    pct="$mock_pct"
  else
    root_pct="$(df -P / | awk 'NR==2 {gsub(/%/, "", $5); print $5}')"
    target_pct="$(df -P "$check_path" | awk 'NR==2 {gsub(/%/, "", $5); print $5}')"
    pct="$root_pct"
    if [ "$target_pct" -gt "$pct" ]; then
      pct="$target_pct"
    fi
  fi
fi

if [ "$do_storage" = "1" ]; then
  if [ "$pct" -ge "$STORAGE_HALT_PCT" ]; then
    mkdir -p "$(dirname "$halt_flag")"
    printf 'halted_at=%s pct=%s threshold=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$pct" "$STORAGE_HALT_PCT" > "$halt_flag"
    if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
      docker image prune -f --filter "until=72h" >/dev/null || true
    fi
    echo "STATUS=HALT pct=${pct} threshold=${STORAGE_HALT_PCT} flag=${halt_flag}"
  else
    rm -f "$halt_flag"
    echo "STATUS=OK pct=${pct} threshold=${STORAGE_HALT_PCT}"
  fi
fi

conflicts=0
if [ "$do_arp" = "1" ] || [ -n "$snapshot_out" ]; then
  if [ -n "$neigh_file" ]; then
    neigh_data="$(cat "$neigh_file")"
  elif command -v ip >/dev/null 2>&1; then
    neigh_data="$(ip neigh show)"
  elif [ "$do_arp" = "1" ]; then
    echo "ERROR: ip command missing and --neigh-file not supplied" >&2
    exit 1
  else
    neigh_data=""
  fi
  conflicts="$(printf '%s\n' "$neigh_data" | awk '
    {
      ip=$1; mac=""
      for (i=1; i<=NF; i++) if ($i=="lladdr" && i+1<=NF) mac=tolower($(i+1))
      if (ip ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && mac != "") {
        key = ip " " mac
        if (!(key in pair_seen)) {
          pair_seen[key] = 1
          mac_count[ip]++
          mac_list[ip] = (mac_list[ip] == "" ? mac : mac_list[ip] "," mac)
        }
      }
    }
    END {
      n=0
      for (ip in mac_count) {
        if (mac_count[ip] > 1) {
          print "CONFLICT ip=" ip " macs=" mac_list[ip] > "/dev/stderr"
          n++
        }
      }
      print n
    }
  ')"
  if [ "$do_arp" = "1" ]; then
    echo "ARP_CONFLICTS=${conflicts}"
  fi
fi

if [ "$check_rescue_doors" = "1" ] && command -v systemctl >/dev/null 2>&1; then
  if [ -z "$cf_rescue_ok" ]; then
    if systemctl is-active --quiet cloudflared; then cf_rescue_ok="true"; else cf_rescue_ok="false"; fi
  fi
  if [ -z "$ts_rescue_ok" ]; then
    if systemctl is-active --quiet tailscaled; then ts_rescue_ok="true"; else ts_rescue_ok="false"; fi
  fi
fi

if [ -n "$snapshot_out" ]; then
  oom_count=""
  unhealthy_raw=""
  running_raw=""
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    oom_count="$(docker ps -a --format '{{.ID}}' | xargs -r docker inspect --format '{{.State.OOMKilled}}' | grep -c '^true$' || true)"
    unhealthy_raw="$(docker ps -a --format '{{.Names}}\t{{.State}}\t{{.Status}}' | awk -F'\t' '$2 == "restarting" || $3 ~ /\(unhealthy\)/ {print $1}' | sort -u || true)"
    running_raw="$(docker ps --format '{{.Names}}' | sort -u || true)"
  fi
  mkdir -p "$(dirname "$snapshot_out")"
  python3 - "$snapshot_out" "$pct" "$oom_count" "$conflicts" "$backup_status_file" "$guardian_state_file" "$weekly_backup" "$no_backup" "$host_name" "$unhealthy_raw" "$running_raw" "$cf_rescue_ok" "$ts_rescue_ok" "$otlp_url" <<'PY'
import json
import os
import sys
import time
from pathlib import Path

out_path = Path(sys.argv[1])
disk_pct, arp_conflicts = int(sys.argv[2]), int(sys.argv[4])
oom_raw = sys.argv[3].strip()
oom_count: int | None = int(oom_raw) if oom_raw.isdigit() else None
bkp_path = Path(sys.argv[5])
guardian_path = Path(sys.argv[6])
is_weekly = sys.argv[7] == "1"
skip_backup = sys.argv[8] == "1"
host_name = sys.argv[9]
unhealthy = [line.strip() for line in sys.argv[10].splitlines() if line.strip()]
running = [line.strip() for line in sys.argv[11].splitlines() if line.strip()]


def _opt_bool(raw: str) -> bool | None:
    low = raw.strip().lower()
    if low == "true":
        return True
    if low == "false":
        return False
    return None


cf_rescue = _opt_bool(sys.argv[12])
ts_rescue = _opt_bool(sys.argv[13])
otlp_url = sys.argv[14].strip()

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
    elif bkp_path.parent.is_dir():
        backup_age_h = max(0, (now - int(bkp_path.parent.stat().st_mtime)) // 3600)
    elif Path("/etc/machine-id").is_file():
        backup_age_h = max(0, (now - int(Path("/etc/machine-id").stat().st_mtime)) // 3600)

open_breakers: int | None = None
retry_errors: int | None = None
if guardian_path.is_file():
    try:
        gdata = json.loads(guardian_path.read_text(encoding="utf-8"))
        tasks = gdata.get("tasks") if isinstance(gdata, dict) else None
        if isinstance(tasks, dict):
            open_breakers = sum(
                1 for v in tasks.values() if isinstance(v, dict) and v.get("breaker") == "OPEN"
            )
            retry_errors = max(
                (int(v.get("count", 0)) for v in tasks.values() if isinstance(v, dict)),
                default=0,
            )
    except Exception:
        open_breakers = None
        retry_errors = None

# null = not measured on this host. The evaluator shows it as UNKNOWN, never as healthy.
payload = {
    "generated_at_unix": now,
    "host": host_name,
    "disk_pct": disk_pct,
    "oom_count": oom_count,
    "daily_backup_age_hours": None if (skip_backup or is_weekly) else backup_age_h,
    "weekly_backup_age_hours": backup_age_h if (is_weekly and not skip_backup) else None,
    "arp_conflicts": arp_conflicts,
    "unhealthy_containers": unhealthy,
    "running_containers": running,
    "open_breakers": open_breakers,
    "retry_errors": retry_errors,
    "cf_rescue_ok": cf_rescue,
    "ts_rescue_ok": ts_rescue,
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
  echo "SNAPSHOT_OK file=${snapshot_out} disk_pct=${pct} oom_count=${oom_count} arp_conflicts=${conflicts}"
fi
