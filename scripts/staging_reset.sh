#!/usr/bin/env bash
# Reset staging databases, caches, and object data strictly on ubuntu100 within <= 180s (R-002).
# Usage: bash scripts/staging_reset.sh [--remote]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
RESET_SLA_SECONDS=180

if [ "${1:-}" = "--remote" ]; then
  domain="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["shared"]["bao"]["internal_host"].split(".in.", 1)[1])' "$REPO_ROOT/names.json")"
  target="ubuntu100.in.${domain}"
  exec ssh -o BatchMode=yes -o ConnectTimeout=10 -o ForwardAgent=no -l zitian "$target" "bash -s" < "$0"
fi

if [ "$(hostname -s)" != "ubuntu100" ]; then
  echo "ERROR: staging_reset.sh refuses to run on host '$(hostname -s)' (must be ubuntu100)" >&2
  exit 1
fi

start_ts="$(date +%s)"

echo "==> Stopping staging canary and rustfs containers"
for name in \
  canary-app-staging-worker \
  canary-app-staging \
  canary-postgres-staging \
  canary-redis-staging \
  rustfs-app-staging; do
  if sudo docker ps -a --format '{{.Names}}' | grep -qx "$name"; then
    sudo docker stop "$name" >/dev/null || true
  fi
done

echo "==> Clearing staging app database, cache, and object store directories"
for path in \
  /srv/infra3-staging/canary/postgres \
  /srv/infra3-staging/canary/redis \
  /srv/rustfs-staging; do
  if [ -d "$path" ]; then
    sudo find "$path" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
  fi
done

echo "==> Restarting staging containers"
for name in \
  rustfs-app-staging \
  canary-postgres-staging \
  canary-redis-staging \
  canary-app-staging \
  canary-app-staging-worker; do
  if sudo docker ps -a --format '{{.Names}}' | grep -qx "$name"; then
    sudo docker start "$name" >/dev/null || true
  fi
done

echo "==> Waiting for staging canary health endpoint"
deadline=$((start_ts + RESET_SLA_SECONDS))
if sudo docker ps -a --format '{{.Names}}' | grep -qx 'canary-app-staging'; then
  until sudo docker exec canary-app-staging python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=5).read()" >/dev/null 2>&1; do
    now="$(date +%s)"
    if [ "$now" -ge "$deadline" ]; then
      echo "ERROR: staging canary failed to become healthy within ${RESET_SLA_SECONDS}s" >&2
      exit 1
    fi
    sleep 2
  done
fi

elapsed=$(($(date +%s) - start_ts))
if [ "$elapsed" -gt "$RESET_SLA_SECONDS" ]; then
  echo "ERROR: staging reset exceeded ${RESET_SLA_SECONDS}s SLA (elapsed=${elapsed}s)" >&2
  exit 1
fi
echo "OK: staging reset complete on ubuntu100 in ${elapsed}s (<= ${RESET_SLA_SECONDS}s)"
