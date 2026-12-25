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
if [ -d /srv/rustfs-staging ]; then
  sudo chown 10001:10001 /srv/rustfs-staging
fi

deadline=$((start_ts + RESET_SLA_SECONDS))

wait_until() {
  local label="$1"
  shift
  until "$@" >/dev/null 2>&1; do
    if [ "$(date +%s)" -ge "$deadline" ]; then
      echo "ERROR: timed out waiting for ${label} within ${RESET_SLA_SECONDS}s" >&2
      exit 1
    fi
    sleep 2
  done
}

echo "==> Starting staging datastore and object store containers"
for name in \
  rustfs-app-staging \
  canary-postgres-staging \
  canary-redis-staging; do
  if sudo docker ps -a --format '{{.Names}}' | grep -qx "$name"; then
    sudo docker start "$name" >/dev/null || true
  fi
done

if sudo docker ps -a --format '{{.Names}}' | grep -qx 'rustfs-app-staging'; then
  echo "==> Waiting for staging RustFS live endpoint"
  wait_until "rustfs-app-staging" sudo docker exec rustfs-app-staging wget -q -O /dev/null http://127.0.0.1:9000/minio/health/live
fi

if sudo docker ps -a --format '{{.Names}}' | grep -qx 'canary-postgres-staging'; then
  echo "==> Waiting for staging Postgres readiness"
  # shellcheck disable=SC2016 # variables expand inside container after sourcing /secrets/app.env
  wait_until "canary-postgres-staging" sudo docker exec canary-postgres-staging sh -c '. /secrets/app.env && pg_isready -U "${POSTGRES_USER:-todo}" -d "${POSTGRES_DB:-todo}"'
fi

if sudo docker ps -a --format '{{.Names}}' | grep -qx 'canary-redis-staging'; then
  echo "==> Waiting for staging Redis readiness"
  # shellcheck disable=SC2016 # variables expand inside container after sourcing /secrets/app.env
  wait_until "canary-redis-staging" sudo docker exec canary-redis-staging sh -c '. /secrets/app.env && redis-cli -a "${REDIS_PASSWORD}" --no-auth-warning ping | grep -q PONG'
fi

s3_init_containers="$(sudo docker ps -a --filter label=com.docker.compose.service=s3-init --format '{{.Names}}' || true)"
if [ -n "$s3_init_containers" ]; then
  echo "==> Re-running staging s3-init to recreate bucket"
  for name in $s3_init_containers; do
    sudo docker start -a "$name" >/dev/null
  done
fi

echo "==> Starting staging canary app and worker"
for name in \
  canary-app-staging \
  canary-app-staging-worker; do
  if sudo docker ps -a --format '{{.Names}}' | grep -qx "$name"; then
    sudo docker start "$name" >/dev/null || true
  fi
done

echo "==> Waiting for staging canary health endpoint and S3 bucket check"
if sudo docker ps -a --format '{{.Names}}' | grep -qx 'canary-app-staging'; then
  wait_until "canary-app-staging /health" sudo docker exec canary-app-staging python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=5).read()"
  wait_until "canary-app-staging S3 bucket" sudo docker exec canary-app-staging sh -c '. /secrets/app.env && python -c "from infra2_sdk.storage import S3; S3.from_env().ensure_bucket()"'
fi

elapsed=$(($(date +%s) - start_ts))
if [ "$elapsed" -gt "$RESET_SLA_SECONDS" ]; then
  echo "ERROR: staging reset exceeded ${RESET_SLA_SECONDS}s SLA (elapsed=${elapsed}s)" >&2
  exit 1
fi
echo "OK: staging reset complete on ubuntu100 in ${elapsed}s (<= ${RESET_SLA_SECONDS}s)"
