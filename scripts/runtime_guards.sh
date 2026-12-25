#!/usr/bin/env bash
# Runtime storage halt, persistent container auto-start, OOM count, and ARP conflict checks (R-023).
set -euo pipefail

STORAGE_HALT_PCT=85
MAX_DAILY_INGEST_GROWTH_PCT=5

usage() {
  cat <<'EOF'
Usage: runtime_guards.sh [--check-storage] [--path <dir>] [--mock-pct <int>] [--halt-flag <file>]
                         [--autostart-containers] [--check-arp] [--neigh-file <file>] [--show-policy]
EOF
}

do_storage=0
do_autostart=0
do_arp=0
do_policy=0
check_path="/"
mock_pct=""
halt_flag="/tmp/infra3-crawler-halt.flag"
neigh_file=""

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
    --autostart-containers) do_autostart=1; shift ;;
    --check-arp) do_arp=1; shift ;;
    --neigh-file) neigh_file="$2"; shift 2 ;;
    --show-policy) do_policy=1; shift ;;
    *) usage >&2; exit 2 ;;
  esac
done

if [ "$do_policy" = "1" ]; then
  printf 'STORAGE_HALT_PCT=%s\nMAX_DAILY_INGEST_GROWTH_PCT=%s\n' \
    "$STORAGE_HALT_PCT" "$MAX_DAILY_INGEST_GROWTH_PCT"
fi

if [ "$do_storage" = "1" ]; then
  if [ -n "$mock_pct" ]; then
    pct="$mock_pct"
  else
    pct="$(df -P "$check_path" | awk 'NR==2 {gsub(/%/, "", $5); print $5}')"
  fi
  if [ "$pct" -ge "$STORAGE_HALT_PCT" ]; then
    mkdir -p "$(dirname "$halt_flag")"
    printf 'halted_at=%s pct=%s threshold=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$pct" "$STORAGE_HALT_PCT" > "$halt_flag"
    if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
      while IFS= read -r cname; do
        if [ -n "$cname" ]; then
          docker stop "$cname" >/dev/null || true
        fi
      done < <(docker ps --format '{{.Names}}' | grep -E '(crawler|data_engine)' || true)
      docker image prune -f --filter "until=72h" >/dev/null || true
    fi
    echo "STATUS=HALT pct=${pct} threshold=${STORAGE_HALT_PCT} flag=${halt_flag}"
  else
    rm -f "$halt_flag"
    echo "STATUS=OK pct=${pct} threshold=${STORAGE_HALT_PCT}"
  fi
fi

if [ "$do_autostart" = "1" ]; then
  restarted=0
  oom_count=0
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    while IFS=$'\t' read -r cname status policy oom; do
      [ -n "$cname" ] || continue
      if [ "$oom" = "true" ]; then
        oom_count=$((oom_count + 1))
      fi
      if [ "$policy" = "no" ]; then
        continue
      fi
      if printf '%s' "$cname" | grep -qE '(init|migrator)'; then
        continue
      fi
      if [ -f "$halt_flag" ] && printf '%s' "$cname" | grep -qE '(crawler|data_engine)'; then
        continue
      fi
      if [ "$status" = "exited" ]; then
        docker start "$cname" >/dev/null || true
        restarted=$((restarted + 1))
      fi
    done < <(docker ps -a --format '{{.ID}}' | xargs -r docker inspect --format '{{.Name}}{{"\t"}}{{.State.Status}}{{"\t"}}{{.HostConfig.RestartPolicy.Name}}{{"\t"}}{{.State.OOMKilled}}' | sed 's|^/||')
  fi
  echo "AUTOSTART_DONE restarted=${restarted} OOM_COUNT=${oom_count}"
fi

if [ "$do_arp" = "1" ]; then
  if [ -n "$neigh_file" ]; then
    neigh_data="$(cat "$neigh_file")"
  elif command -v ip >/dev/null 2>&1; then
    neigh_data="$(ip neigh show)"
  else
    echo "ERROR: ip command missing and --neigh-file not supplied" >&2
    exit 1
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
  echo "ARP_CONFLICTS=${conflicts}"
fi
