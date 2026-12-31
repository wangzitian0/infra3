#!/usr/bin/env bash
# Hardened pull-based ciphertext export for prod00 (#361 Slice 3).
# Accepts zero CLI arguments and only empty or "export" SSH_ORIGINAL_COMMAND.
# Writes strictly age-encrypted zstd-compressed tar bytes to stdout; all diagnostics go to stderr.
set -euo pipefail

if [ "$#" -gt 0 ]; then
  echo "ERROR: CLI arguments are not permitted" >&2
  exit 2
fi

if [ -n "${SSH_ORIGINAL_COMMAND:-}" ] && [ "${SSH_ORIGINAL_COMMAND}" != "export" ]; then
  echo "ERROR: disallowed SSH_ORIGINAL_COMMAND" >&2
  exit 2
fi

ENV_FILE="${EXPORT_ENV_FILE:-/etc/infra3/export.env}"

# Reject private age keys anywhere in config file or process environment before parsing.
if [ -f "$ENV_FILE" ] && grep -q 'AGE-SECRET-KEY' "$ENV_FILE"; then
  echo "ERROR: AGE-SECRET-KEY is forbidden in ${ENV_FILE}" >&2
  exit 1
fi
if env | grep -q 'AGE-SECRET-KEY'; then
  echo "ERROR: AGE-SECRET-KEY is forbidden in environment" >&2
  exit 1
fi

load_env_file() {
  local file="$1" line key val
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$line" in
      ''|'#'*) continue ;;
    esac
    if [[ "$line" != *=* ]]; then
      echo "ERROR: invalid line in ${file}" >&2
      exit 1
    fi
    key="${line%%=*}"
    val="${line#*=}"
    key="${key#"${key%%[![:space:]]*}"}"
    key="${key%"${key##*[![:space:]]}"}"
    if [[ "$val" == \"*\" && "$val" == *\" && ${#val} -ge 2 ]]; then
      val="${val:1:${#val}-2}"
    elif [[ "$val" == \'*\' && "$val" == *\' && ${#val} -ge 2 ]]; then
      val="${val:1:${#val}-2}"
    fi
    case "$key" in
      BACKUP_AGE_PUBKEY)
        [ -n "${BACKUP_AGE_PUBKEY:-}" ] || BACKUP_AGE_PUBKEY="$val"
        ;;
      EXPORT_STATE_FILE)
        [ -n "${EXPORT_STATE_FILE:-}" ] || EXPORT_STATE_FILE="$val"
        ;;
      EXPORT_VERIFY_PG_IMAGE)
        [ -n "${EXPORT_VERIFY_PG_IMAGE:-}" ] || EXPORT_VERIFY_PG_IMAGE="$val"
        ;;
    esac
  done < "$file"
}

if [ -f "$ENV_FILE" ]; then
  load_env_file "$ENV_FILE"
fi

BACKUP_AGE_PUBKEY="${BACKUP_AGE_PUBKEY:-}"
STATE_FILE="${EXPORT_STATE_FILE:-/var/lib/infra3/export-last-counts.json}"
VERIFY_PG_IMAGE="${EXPORT_VERIFY_PG_IMAGE:-postgres:16-alpine}"

if [[ ! "$BACKUP_AGE_PUBKEY" =~ ^age1[0-9a-z]+$ ]]; then
  echo "ERROR: valid BACKUP_AGE_PUBKEY matching ^age1[0-9a-z]+\$ is required" >&2
  exit 1
fi

for cmd in docker jq tar zstd age sha256sum; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required binary missing: ${cmd}" >&2
    exit 1
  fi
done

if [ -f "$STATE_FILE" ]; then
  if ! jq -e 'type == "object"' "$STATE_FILE" >/dev/null 2>&1; then
    echo "ERROR: corrupt state file: ${STATE_FILE}" >&2
    exit 1
  fi
fi

umask 077
work="$(mktemp -d)"
chmod 0700 "$work"
eph_name=""
tmp_state=""
cleanup() {
  if [ -n "$eph_name" ]; then
    docker rm -fv "$eph_name" >/dev/null 2>&1 || true
  fi
  if [ -n "$tmp_state" ] && [ -f "$tmp_state" ]; then
    rm -f "$tmp_state"
  fi
  rm -rf "$work"
}
trap cleanup EXIT

payload="$work/payload"
mkdir -p "$payload/postgres" "$payload/redis"

# Discover running Postgres and Redis containers while failing closed if docker ps errors.
all_containers="$(docker ps --format '{{.Names}}')"
mapfile -t pg_containers < <(printf '%s\n' "$all_containers" | grep -E 'postgres' | grep -v 'vault-agent' | sort || true)
mapfile -t redis_containers < <(printf '%s\n' "$all_containers" | grep -E 'redis' | grep -v 'vault-agent' | sort || true)

COUNT_SQL="SELECT table_name || ':' || (xpath('/row/cnt/text()', query_to_xml(format('SELECT count(*) AS cnt FROM %I.%I', table_schema, table_name), false, true, '')))[1]::text FROM information_schema.tables WHERE table_schema='public' ORDER BY table_name;"

databases_json='{}'
state_dbs_json='{}'
pg_count=0

for cname in "${pg_containers[@]}"; do
  [ -n "$cname" ] || continue
  pg_count=$((pg_count + 1))
  pg_dir="$payload/postgres/${cname}"
  mkdir -p "$pg_dir"

  # shellcheck disable=SC2016
  c_user="$(docker exec "$cname" sh -c 'if [ -f /secrets/app.env ]; then . /secrets/app.env; fi; printf "%s" "${POSTGRES_USER:-postgres}"')"
  # shellcheck disable=SC2016
  c_db="$(docker exec "$cname" sh -c 'if [ -f /secrets/app.env ]; then . /secrets/app.env; fi; printf "%s" "${POSTGRES_DB:-${POSTGRES_USER:-postgres}}"')"
  [ -n "$c_user" ] || c_user="postgres"
  [ -n "$c_db" ] || c_db="$c_user"

  docker exec "$cname" pg_dump -U "$c_user" -d "$c_db" --clean --if-exists --no-owner --no-privileges > "$pg_dir/postgres.sql"
  if [ ! -s "$pg_dir/postgres.sql" ]; then
    echo "ERROR: pg_dump produced empty postgres.sql for container ${cname}" >&2
    exit 1
  fi

  docker exec "$cname" psql -U "$c_user" -d "$c_db" -Atc "$COUNT_SQL" > "$pg_dir/postgres_counts.txt"
  if ! awk 'NF > 0 && $0 !~ /^[^:]+:[0-9]+$/ { exit 1 }' "$pg_dir/postgres_counts.txt"; then
    echo "ERROR: invalid row-count output for container ${cname}" >&2
    exit 1
  fi
  total_rows="$(awk -F: 'NF >= 2 { sum += $NF } END { print sum + 0 }' "$pg_dir/postgres_counts.txt")"

  # Ephemeral 512 MiB Postgres restore and row-count match verification.
  eph_name="infra3-export-pg-verify-$$-${pg_count}"
  docker run --rm -d --memory=512m --name "$eph_name" \
    -e POSTGRES_HOST_AUTH_METHOD=trust \
    -e "POSTGRES_USER=${c_user}" \
    -e "POSTGRES_DB=${c_db}" \
    "$VERIFY_PG_IMAGE" >/dev/null

  ready=0
  for _ in $(seq 1 30); do
    if docker exec "$eph_name" pg_isready -h 127.0.0.1 -U "$c_user" -d "$c_db" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 1
  done
  if [ "$ready" -ne 1 ]; then
    echo "ERROR: ephemeral postgres container ${eph_name} failed to become ready" >&2
    exit 1
  fi

  docker exec -i "$eph_name" psql -v ON_ERROR_STOP=1 -U "$c_user" -d "$c_db" < "$pg_dir/postgres.sql" >/dev/null
  docker exec "$eph_name" psql -U "$c_user" -d "$c_db" -Atc "$COUNT_SQL" > "$work/restored_counts.txt"
  if ! diff -u "$pg_dir/postgres_counts.txt" "$work/restored_counts.txt" >&2; then
    echo "ERROR: ephemeral restore row-count mismatch for container ${cname}" >&2
    exit 1
  fi
  docker rm -fv "$eph_name" >/dev/null 2>&1 || true
  eph_name=""

  if [ -f "$STATE_FILE" ]; then
    prev_rows="$(jq -r --arg db "$cname" '.databases[$db].total_rows // 0' "$STATE_FILE")"
    if [ "$prev_rows" -gt 0 ] && [ "$total_rows" -eq 0 ]; then
      echo "ERROR: database ${cname} dropped from ${prev_rows} rows to 0" >&2
      exit 1
    fi
  fi

  pg_sha256="$(sha256sum "$pg_dir/postgres.sql" | awk '{print $1}')"
  pg_bytes="$(wc -c < "$pg_dir/postgres.sql" | tr -d '[:space:]')"
  databases_json="$(jq -c \
    --arg name "$cname" \
    --argjson rows "$total_rows" \
    --arg sha "$pg_sha256" \
    --argjson bytes "$pg_bytes" \
    '. + {($name): {total_rows: $rows, sha256: $sha, bytes: $bytes}}' \
    <<<"$databases_json")"
  state_dbs_json="$(jq -c \
    --arg name "$cname" \
    --argjson rows "$total_rows" \
    '. + {($name): {total_rows: $rows}}' \
    <<<"$state_dbs_json")"
done

redis_json='{}'
redis_count=0

for rname in "${redis_containers[@]}"; do
  [ -n "$rname" ] || continue
  redis_count=$((redis_count + 1))
  redis_dir="$payload/redis/${rname}"
  mkdir -p "$redis_dir"

  # shellcheck disable=SC2016
  docker exec "$rname" sh -c 'if [ -f /secrets/app.env ]; then . /secrets/app.env; fi; redis-cli ${REDIS_PASSWORD:+-a "$REDIS_PASSWORD"} --no-auth-warning --rdb /tmp/infra3-dump.rdb >/dev/null'
  docker cp "${rname}:/tmp/infra3-dump.rdb" "$redis_dir/dump.rdb" >/dev/null
  docker exec "$rname" rm -f /tmp/infra3-dump.rdb >/dev/null 2>&1 || true

  if [ ! -s "$redis_dir/dump.rdb" ]; then
    echo "ERROR: redis dump produced empty dump.rdb for container ${rname}" >&2
    exit 1
  fi

  r_sha256="$(sha256sum "$redis_dir/dump.rdb" | awk '{print $1}')"
  r_bytes="$(wc -c < "$redis_dir/dump.rdb" | tr -d '[:space:]')"
  redis_json="$(jq -c \
    --arg name "$rname" \
    --argjson bytes "$r_bytes" \
    --arg sha "$r_sha256" \
    '. + {($name): {bytes: $bytes, sha256: $sha}}' \
    <<<"$redis_json")"
done

if [ "$pg_count" -eq 0 ] && [ "$redis_count" -eq 0 ]; then
  echo "ERROR: zero Postgres databases and zero Redis stores collected on prod00" >&2
  exit 1
fi

timestamp_utc="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
jq -n \
  --arg host "prod00" \
  --arg ts "$timestamp_utc" \
  --argjson dbs "$databases_json" \
  --argjson redis "$redis_json" \
  '{
    host: $host,
    timestamp_utc: $ts,
    databases: $dbs,
    redis: $redis,
    rebuildable_excluded: []
  }' > "$payload/manifest.json"

state_dir="$(dirname "$STATE_FILE")"
mkdir -p "$state_dir"
tmp_state="$(mktemp "${state_dir}/.export-last-counts.XXXXXX")"
jq -n \
  --arg ts "$timestamp_utc" \
  --argjson dbs "$state_dbs_json" \
  '{
    updated_at_utc: $ts,
    databases: $dbs
  }' > "$tmp_state"
chmod 0600 "$tmp_state"
mv -f "$tmp_state" "$STATE_FILE"
tmp_state=""

tar -cf - -C "$payload" . | zstd -q -c | age -r "$BACKUP_AGE_PUBKEY"
