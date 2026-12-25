#!/usr/bin/env bash
# Encrypted backup and restore verification for Infra3 (R-021, MOD-08).
# Verifies mountpoint before writing so unmounted volumes fail closed.
set -euo pipefail

PROD_BACKUP_INTERVAL_HOURS=24
PROD_BACKUP_MAX_RUN_HOURS=2
NONPROD_BACKUP_INTERVAL_HOURS=168
NONPROD_BACKUP_MAX_RUN_HOURS=6
AUTO_INTEGRITY_VERIFY_HOURS=24

usage() {
  cat <<'EOF'
Usage:
  backup_and_verify.sh backup --dest <dir> [--require-mountpoint] [--pg-container <name>] [--pg-user <user>] [--pg-db <db>] [--redis-container <name>] [--data-dir <dir>] [--r2-dest <remote:bucket/path>] [--drive-dest <remote:path>]
  backup_and_verify.sh restore-verify --archive <file.tar.gz.enc> [--pg-verify-container <name>] [--pg-user <user>] [--pg-db <db>]
  backup_and_verify.sh scheduled-run
  backup_and_verify.sh show-policy

Requires BACKUP_PASSPHRASE in environment for backup and restore-verify.
EOF
}

cmd="${1:-}"
if [ -z "$cmd" ]; then
  usage >&2
  exit 2
fi
shift

case "$cmd" in
  show-policy)
    printf 'PROD_BACKUP_INTERVAL_HOURS=%s\nPROD_BACKUP_MAX_RUN_HOURS=%s\nNONPROD_BACKUP_INTERVAL_HOURS=%s\nNONPROD_BACKUP_MAX_RUN_HOURS=%s\nAUTO_INTEGRITY_VERIFY_HOURS=%s\n' \
      "$PROD_BACKUP_INTERVAL_HOURS" \
      "$PROD_BACKUP_MAX_RUN_HOURS" \
      "$NONPROD_BACKUP_INTERVAL_HOURS" \
      "$NONPROD_BACKUP_MAX_RUN_HOURS" \
      "$AUTO_INTEGRITY_VERIFY_HOURS"
    ;;
  backup)
    dest=""
    require_mp=0
    pg_container=""
    pg_user="todo"
    pg_db="todo"
    redis_container=""
    data_dir=""
    r2_dest=""
    drive_dest=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --dest) dest="$2"; shift 2 ;;
        --require-mountpoint) require_mp=1; shift ;;
        --pg-container) pg_container="$2"; shift 2 ;;
        --pg-user) pg_user="$2"; shift 2 ;;
        --pg-db) pg_db="$2"; shift 2 ;;
        --redis-container) redis_container="$2"; shift 2 ;;
        --data-dir) data_dir="$2"; shift 2 ;;
        --r2-dest) r2_dest="$2"; shift 2 ;;
        --drive-dest) drive_dest="$2"; shift 2 ;;
        *) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
      esac
    done
    [ -n "$dest" ] || { echo "ERROR: --dest is required" >&2; exit 2; }
    [ -n "${BACKUP_PASSPHRASE:-}" ] || { echo "ERROR: BACKUP_PASSPHRASE is required" >&2; exit 1; }
    if [ "$require_mp" = "1" ] && ! mountpoint -q "$dest"; then
      echo "ERROR: refusing backup because destination is not a mountpoint: ${dest}" >&2
      exit 1
    fi
    mkdir -p "$dest"
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    stage="$work/payload"
    mkdir -p "$stage"

    if [ -n "$pg_container" ]; then
      docker exec "$pg_container" pg_dump -U "$pg_user" -d "$pg_db" --clean --if-exists > "$stage/postgres.sql"
      docker exec "$pg_container" psql -U "$pg_user" -d "$pg_db" -Atc \
        "SELECT table_name || ':' || (xpath('/row/cnt/text()', query_to_xml(format('SELECT count(*) AS cnt FROM %I.%I', table_schema, table_name), false, true, '')))[1]::text FROM information_schema.tables WHERE table_schema='public' ORDER BY table_name;" \
        > "$stage/postgres_counts.txt"
    fi
    if [ -n "$redis_container" ]; then
      # shellcheck disable=SC2016 # REDIS_PASSWORD expands inside container after sourcing /secrets/app.env
      docker exec "$redis_container" sh -c 'if [ -f /secrets/app.env ]; then . /secrets/app.env; fi; redis-cli ${REDIS_PASSWORD:+-a "$REDIS_PASSWORD"} --no-auth-warning --rdb /tmp/infra3-dump.rdb >/dev/null'
      docker cp "${redis_container}:/tmp/infra3-dump.rdb" "$stage/redis.rdb"
      docker exec "$redis_container" rm -f /tmp/infra3-dump.rdb >/dev/null || true
    fi
    if [ -n "$data_dir" ]; then
      [ -d "$data_dir" ] || { echo "ERROR: --data-dir does not exist: ${data_dir}" >&2; exit 1; }
      tar -C "$data_dir" -cf "$stage/files.tar" .
    fi
    date -u +"%Y-%m-%dT%H:%M:%SZ" > "$stage/created_at_utc.txt"
    (cd "$stage" && find . -type f ! -name 'SHA256SUMS' -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)

    ts="$(date -u +%Y%m%dT%H%M%SZ)"
    out_file="${dest}/infra3-backup-${ts}.tar.gz.enc"
    tar -C "$stage" -czf - . | openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt -pass env:BACKUP_PASSPHRASE -out "$out_file"
    sha256sum "$out_file" > "${out_file}.sha256"

    if [ -n "$r2_dest" ]; then
      command -v rclone >/dev/null 2>&1 || { echo "ERROR: rclone required for --r2-dest" >&2; exit 1; }
      rclone copy "$out_file" "$r2_dest"
      rclone copy "${out_file}.sha256" "$r2_dest"
    fi
    if [ -n "$drive_dest" ]; then
      command -v rclone >/dev/null 2>&1 || { echo "ERROR: rclone required for --drive-dest" >&2; exit 1; }
      rclone copy "$out_file" "$drive_dest"
      rclone copy "${out_file}.sha256" "$drive_dest"
    fi
    echo "BACKUP_OK file=${out_file}"
    ;;
  restore-verify)
    archive=""
    pg_verify=""
    pg_user="todo"
    pg_db="todo"
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --archive) archive="$2"; shift 2 ;;
        --pg-verify-container) pg_verify="$2"; shift 2 ;;
        --pg-user) pg_user="$2"; shift 2 ;;
        --pg-db) pg_db="$2"; shift 2 ;;
        *) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
      esac
    done
    if [ -z "$archive" ] || [ ! -f "$archive" ]; then
      echo "ERROR: valid --archive is required" >&2
      exit 2
    fi
    [ -n "${BACKUP_PASSPHRASE:-}" ] || { echo "ERROR: BACKUP_PASSPHRASE is required" >&2; exit 1; }
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    stage="$work/restore"
    mkdir -p "$stage"
    openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -pass env:BACKUP_PASSPHRASE -in "$archive" | tar -C "$stage" -xzf -
    (cd "$stage" && sha256sum -c SHA256SUMS)
    if [ -n "$pg_verify" ] && [ -f "$stage/postgres.sql" ]; then
      docker exec -i "$pg_verify" psql -v ON_ERROR_STOP=1 -U "$pg_user" -d "$pg_db" < "$stage/postgres.sql" >/dev/null
      docker exec "$pg_verify" psql -U "$pg_user" -d "$pg_db" -Atc \
        "SELECT table_name || ':' || (xpath('/row/cnt/text()', query_to_xml(format('SELECT count(*) AS cnt FROM %I.%I', table_schema, table_name), false, true, '')))[1]::text FROM information_schema.tables WHERE table_schema='public' ORDER BY table_name;" \
        > "$work/restored_counts.txt"
      if [ -f "$stage/postgres_counts.txt" ]; then
        diff -u "$stage/postgres_counts.txt" "$work/restored_counts.txt"
      fi
    fi
    echo "RESTORE_VERIFY_OK archive=${archive}"
    ;;
  scheduled-run)
    dest="${BACKUP_DEST:-/srv/backups}"
    req_mp="${BACKUP_REQUIRE_MOUNTPOINT:-1}"
    status_file="${BACKUP_STATUS_FILE:-/var/lib/infra3/backup-status.json}"
    [ -n "${BACKUP_PASSPHRASE:-}" ] || { echo "ERROR: BACKUP_PASSPHRASE is required for scheduled-run" >&2; exit 1; }

    b_args=(backup --dest "$dest")
    if [ "$req_mp" = "1" ]; then
      b_args+=(--require-mountpoint)
    fi
    if [ -n "${BACKUP_PG_CONTAINER:-}" ]; then
      b_args+=(--pg-container "$BACKUP_PG_CONTAINER")
    fi
    if [ -n "${BACKUP_PG_USER:-}" ]; then
      b_args+=(--pg-user "$BACKUP_PG_USER")
    fi
    if [ -n "${BACKUP_PG_DB:-}" ]; then
      b_args+=(--pg-db "$BACKUP_PG_DB")
    fi
    if [ -n "${BACKUP_REDIS_CONTAINER:-}" ]; then
      b_args+=(--redis-container "$BACKUP_REDIS_CONTAINER")
    fi
    if [ -n "${BACKUP_DATA_DIR:-}" ]; then
      b_args+=(--data-dir "$BACKUP_DATA_DIR")
    fi
    if [ -n "${BACKUP_R2_DEST:-}" ]; then
      b_args+=(--r2-dest "$BACKUP_R2_DEST")
    fi
    if [ -n "${BACKUP_DRIVE_DEST:-}" ]; then
      b_args+=(--drive-dest "$BACKUP_DRIVE_DEST")
    fi

    run_out="$("$0" "${b_args[@]}")"
    printf '%s\n' "$run_out"
    archive_path="$(printf '%s\n' "$run_out" | sed -n 's/^BACKUP_OK file=//p' | tail -n1)"
    if [ -z "$archive_path" ] || [ ! -f "$archive_path" ]; then
      echo "ERROR: scheduled-run did not produce a valid archive path" >&2
      exit 1
    fi

    v_args=(restore-verify --archive "$archive_path")
    if [ -n "${BACKUP_PG_VERIFY_CONTAINER:-}" ]; then
      v_args+=(--pg-verify-container "$BACKUP_PG_VERIFY_CONTAINER")
    fi
    if [ -n "${BACKUP_PG_USER:-}" ]; then
      v_args+=(--pg-user "$BACKUP_PG_USER")
    fi
    if [ -n "${BACKUP_PG_DB:-}" ]; then
      v_args+=(--pg-db "$BACKUP_PG_DB")
    fi
    "$0" "${v_args[@]}"

    mkdir -p "$(dirname "$status_file")"
    python3 - "$status_file" "$archive_path" <<'PY'
import json
import os
import sys
import time
from pathlib import Path

target = Path(sys.argv[1])
archive = sys.argv[2]
tmp = target.with_suffix(".tmp")
tmp.write_text(
    json.dumps({"last_success_unix": int(time.time()), "archive": archive}, sort_keys=True) + "\n",
    encoding="utf-8",
)
os.replace(tmp, target)
PY
    echo "SCHEDULED_BACKUP_OK archive=${archive_path} status=${status_file}"
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
