#!/usr/bin/env bash
# Deduplicated encrypted backup and restore verification via restic (R-021, MOD-08).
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
  backup_and_verify.sh backup --dest <dir> [--require-mountpoint] [--auto-discover-pg] [--pg-container <name>] [--pg-user <user>] [--pg-db <db>] [--redis-container <name>] [--data-dir <dir>] [--openbao-data-dir <dir>] [--s3-source <remote:bucket>] [--direct-offsite] [--r2-dest <remote:bucket/path>] [--drive-dest <remote:path>]
  backup_and_verify.sh restore-verify --archive <manifest.restic.json> [--pg-verify-container <name>] [--ephemeral-pg-verify] [--pg-user <user>] [--pg-db <db>] [--metadata-only-restore] [--check-subset <pct|size>]
  backup_and_verify.sh scheduled-run
  backup_and_verify.sh show-policy

Requires BACKUP_PASSPHRASE in environment for backup and restore-verify.
EOF
}

dump_pg_container() {
  local cname="$1" puser="$2" pdb="$3" out_dir="$4"
  mkdir -p "$out_dir"
  docker exec "$cname" pg_dump -U "$puser" -d "$pdb" --clean --if-exists --no-owner --no-privileges > "$out_dir/postgres.sql"
  docker exec "$cname" psql -U "$puser" -d "$pdb" -Atc \
    "SELECT table_name || ':' || (xpath('/row/cnt/text()', query_to_xml(format('SELECT count(*) AS cnt FROM %I.%I', table_schema, table_name), false, true, '')))[1]::text FROM information_schema.tables WHERE table_schema='public' ORDER BY table_name;" \
    > "$out_dir/postgres_counts.txt"
}

# A re-created local repository has a new key. Copying it over the old one makes both unreadable,
# so stop unless the remote is empty or holds the same repository.
require_same_repo() {
  local repo="$1" remote="$2" tmp rc=0
  tmp="$(mktemp -d)"
  rclone copyto "${remote}/config" "$tmp/config" || rc=$?
  # rclone: 3 = directory not found, 4 = file not found
  if [ "$rc" != 0 ] && [ "$rc" != 3 ] && [ "$rc" != 4 ]; then
    rm -rf "$tmp"
    echo "ERROR: cannot read the offsite repository ${remote}" >&2
    return 1
  fi
  if [ -f "$tmp/config" ] && ! cmp -s "$repo/config" "$tmp/config"; then
    rm -rf "$tmp"
    echo "ERROR: ${remote} holds a different restic repository, nothing copied. Restore it to ${repo} first" >&2
    return 1
  fi
  rm -rf "$tmp"
}

# Probe whether an offsite restic repository already exists. Returns 0 if present, 1 if absent;
# fails closed (exit 2) on auth, permission, or transport errors.
offsite_repo_exists() {
  local remote="$1" tmp rc=0
  tmp="$(mktemp -d)"
  rclone copyto -- "${remote}/config" "$tmp/config" || rc=$?
  rm -rf "$tmp"
  if [ "$rc" = 0 ]; then
    return 0
  elif [ "$rc" = 3 ] || [ "$rc" = 4 ]; then
    return 1
  fi
  echo "ERROR: cannot probe offsite repository ${remote} (rclone rc=${rc})" >&2
  return 2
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
    auto_pg=0
    pg_container=""
    pg_user="todo"
    pg_db="todo"
    redis_container=""
    data_dir=""
    openbao_data_dir=""
    s3_source=""
    direct_offsite=0
    r2_dest=""
    drive_dest=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --dest) dest="$2"; shift 2 ;;
        --require-mountpoint) require_mp=1; shift ;;
        --auto-discover-pg) auto_pg=1; shift ;;
        --pg-container) pg_container="$2"; shift 2 ;;
        --pg-user) pg_user="$2"; shift 2 ;;
        --pg-db) pg_db="$2"; shift 2 ;;
        --redis-container) redis_container="$2"; shift 2 ;;
        --data-dir) data_dir="$2"; shift 2 ;;
        --openbao-data-dir) openbao_data_dir="$2"; shift 2 ;;
        --s3-source) s3_source="$2"; shift 2 ;;
        --direct-offsite) direct_offsite=1; shift ;;
        --r2-dest) r2_dest="$2"; shift 2 ;;
        --drive-dest) drive_dest="$2"; shift 2 ;;
        *) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
      esac
    done
    [ -n "$dest" ] || { echo "ERROR: --dest is required" >&2; exit 2; }
    [ -n "${BACKUP_PASSPHRASE:-}" ] || { echo "ERROR: BACKUP_PASSPHRASE is required" >&2; exit 1; }
    command -v restic >/dev/null 2>&1 || { echo "ERROR: restic binary is required" >&2; exit 1; }
    if [ "$require_mp" = "1" ] && ! mountpoint -q "$dest"; then
      echo "ERROR: refusing backup because destination is not a mountpoint: ${dest}" >&2
      exit 1
    fi
    if [ "$direct_offsite" = "1" ]; then
      if [ -z "$r2_dest" ] && [ -z "$drive_dest" ]; then
        echo "ERROR: --direct-offsite requires --r2-dest or --drive-dest" >&2
        exit 1
      fi
      command -v rclone >/dev/null 2>&1 || { echo "ERROR: rclone is required for --direct-offsite" >&2; exit 1; }
      if [ -n "$r2_dest" ] && [ -n "$drive_dest" ] && [ "${r2_dest%/}" = "${drive_dest%/}" ]; then
        echo "ERROR: --r2-dest and --drive-dest must be distinct remotes/paths" >&2
        exit 1
      fi
    fi
    mkdir -p "$dest"
    export RESTIC_PASSWORD="$BACKUP_PASSPHRASE"

    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    meta_dir="$work/meta"
    mkdir -p "$meta_dir"
    date -u +"%Y-%m-%dT%H:%M:%SZ" > "$meta_dir/created_at_utc.txt"

    if [ -n "$pg_container" ]; then
      dump_pg_container "$pg_container" "$pg_user" "$pg_db" "$meta_dir/pg/${pg_container}"
    fi
    if [ "$auto_pg" = "1" ] && command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
      while IFS= read -r cname; do
        if [ -z "$cname" ] || [ "$cname" = "$pg_container" ]; then
          continue
        fi
        # shellcheck disable=SC2016 # variables expand inside container after sourcing /secrets/app.env
        c_user="$(docker exec "$cname" sh -c 'if [ -f /secrets/app.env ]; then . /secrets/app.env; fi; printf "%s" "${POSTGRES_USER:-postgres}"')"
        # shellcheck disable=SC2016
        c_db="$(docker exec "$cname" sh -c 'if [ -f /secrets/app.env ]; then . /secrets/app.env; fi; printf "%s" "${POSTGRES_DB:-${POSTGRES_USER:-postgres}}"')"
        dump_pg_container "$cname" "$c_user" "$c_db" "$meta_dir/pg/${cname}"
      done < <(docker ps --format '{{.Names}}' | grep -E 'postgres' | grep -v 'vault-agent' || true)
    fi
    if [ -n "$redis_container" ]; then
      # shellcheck disable=SC2016 # REDIS_PASSWORD expands inside container after sourcing /secrets/app.env
      docker exec "$redis_container" sh -c 'if [ -f /secrets/app.env ]; then . /secrets/app.env; fi; redis-cli ${REDIS_PASSWORD:+-a "$REDIS_PASSWORD"} --no-auth-warning --rdb /tmp/infra3-dump.rdb >/dev/null'
      docker cp "${redis_container}:/tmp/infra3-dump.rdb" "$meta_dir/redis.rdb"
      docker exec "$redis_container" rm -f /tmp/infra3-dump.rdb >/dev/null || true
    fi
    has_openbao="false"
    if [ -n "$openbao_data_dir" ]; then
      [ -d "$openbao_data_dir" ] || { echo "ERROR: --openbao-data-dir does not exist: ${openbao_data_dir}" >&2; exit 1; }
      bao_out="$meta_dir/openbao"
      mkdir -p "$bao_out"
      # Copy PebbleDB files excluding transient LOCK (best-effort; stop OpenBao or snapshot LVM for strict atomicity).
      find -- "$openbao_data_dir" -maxdepth 2 -type f ! -name 'LOCK' \
        \( -name 'CURRENT' -o -name 'MANIFEST-*' -o -name 'OPTIONS-*' -o -name '*.sst' -o -name '*.log' \) \
        -exec cp -p --parents -- {} "$bao_out" \;
      bao_count="$(find -- "$bao_out" -type f | wc -l | tr -d ' ')"
      [ "$bao_count" -gt 0 ] || { echo "ERROR: --openbao-data-dir contains no PebbleDB files: ${openbao_data_dir}" >&2; exit 1; }
      printf 'pebbledb_files=%s\n' "$bao_count" > "$bao_out/openbao_manifest.txt"
      has_openbao="true"
    fi

    backup_paths=("$meta_dir")
    if [ -n "$s3_source" ]; then
      command -v rclone >/dev/null 2>&1 || { echo "ERROR: rclone required for --s3-source" >&2; exit 1; }
      mkdir -p "$work/s3-export"
      rclone copy -- "$s3_source" "$work/s3-export"
      backup_paths+=("$work/s3-export")
    fi
    if [ -n "$data_dir" ]; then
      [ -d "$data_dir" ] || { echo "ERROR: --data-dir does not exist: ${data_dir}" >&2; exit 1; }
      backup_paths+=("$data_dir")
    fi

    ts="$(date -u +%Y%m%dT%H%M%SZ)"
    manifest="${dest}/infra3-backup-${ts}.restic.json"
    if [ "$direct_offsite" = "1" ]; then
      primary_repo=""
      snap_id=""
      drive_repo=""
      drive_snap=""
      r2_repo=""
      r2_snap=""
      # Stream directly to offsite remotes via restic rclone backend (zero local repo copy).
      if [ -n "$drive_dest" ]; then
        drive_repo="rclone:${drive_dest}/restic-repo"
        export RESTIC_REPOSITORY="$drive_repo"
        probe_rc=0
        offsite_repo_exists "${drive_dest}/restic-repo" || probe_rc=$?
        if [ "$probe_rc" -eq 1 ]; then
          restic init --quiet
        elif [ "$probe_rc" -ne 0 ]; then
          exit 1
        fi
        restic backup --quiet --tag "infra3,${ts}" "${backup_paths[@]}"
        drive_snap="$(restic snapshots --no-lock --json --tag "infra3,${ts}" | python3 -c 'import json,sys; s=json.load(sys.stdin); print(s[-1]["id"])')"
        restic forget --quiet --keep-daily 7 --keep-weekly 4 --prune
        primary_repo="$drive_repo"
        snap_id="$drive_snap"
      fi
      if [ -n "$r2_dest" ]; then
        # R2 bucket is append-only WORM: never run forget/prune against it; --no-lock avoids DELETE of lock files.
        r2_repo="rclone:${r2_dest}/restic-repo"
        export RESTIC_REPOSITORY="$r2_repo"
        probe_rc=0
        offsite_repo_exists "${r2_dest}/restic-repo" || probe_rc=$?
        if [ "$probe_rc" -eq 1 ]; then
          restic init --quiet
        elif [ "$probe_rc" -ne 0 ]; then
          exit 1
        fi
        restic backup --no-lock --quiet --tag "infra3,${ts}" "${backup_paths[@]}"
        r2_snap="$(restic snapshots --no-lock --json --tag "infra3,${ts}" | python3 -c 'import json,sys; s=json.load(sys.stdin); print(s[-1]["id"])')"
        if [ -z "$primary_repo" ]; then
          primary_repo="$r2_repo"
          snap_id="$r2_snap"
        fi
      fi
      python3 - "$manifest" "$primary_repo" "$snap_id" "$ts" "${data_dir:-}" "$has_openbao" "$drive_repo" "$drive_snap" "$r2_repo" "$r2_snap" <<'PY'
import json, sys
from pathlib import Path

payload = {
    "direct_offsite": True,
    "engine": "restic",
    "has_openbao": sys.argv[6] == "true",
    "repository": sys.argv[2],
    "snapshot_id": sys.argv[3],
    "timestamp_utc": sys.argv[4],
    "data_dir": sys.argv[5],
}
repos = []
if sys.argv[7]:
    repos.append({"repository": sys.argv[7], "snapshot_id": sys.argv[8]})
if sys.argv[9]:
    repos.append({"repository": sys.argv[9], "snapshot_id": sys.argv[10]})
payload["repositories"] = repos
Path(sys.argv[1]).write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
PY
      [ -n "$r2_dest" ] && rclone copy -- "$manifest" "$r2_dest"
      [ -n "$drive_dest" ] && rclone copy -- "$manifest" "$drive_dest"
    else
      repo="${dest}/restic-repo"
      export RESTIC_REPOSITORY="$repo"
      if [ ! -f "$repo/config" ]; then
        restic init --quiet
      fi
      restic backup --quiet --tag "infra3,${ts}" "${backup_paths[@]}"
      snap_id="$(restic snapshots --no-lock --json --tag "infra3,${ts}" | python3 -c 'import json,sys; s=json.load(sys.stdin); print(s[-1]["id"])')"
      restic forget --quiet --keep-daily 7 --keep-weekly 4 --prune

      python3 - "$manifest" "$repo" "$snap_id" "$ts" "${data_dir:-}" "false" <<'PY'
import json, sys
from pathlib import Path

Path(sys.argv[1]).write_text(
    json.dumps(
        {
            "direct_offsite": sys.argv[6] == "true",
            "engine": "restic",
            "repository": sys.argv[2],
            "snapshot_id": sys.argv[3],
            "timestamp_utc": sys.argv[4],
            "data_dir": sys.argv[5],
        },
        sort_keys=True,
    )
    + "\n",
    encoding="utf-8",
)
PY

      if [ -n "$r2_dest" ]; then
        command -v rclone >/dev/null 2>&1 || { echo "ERROR: rclone required for --r2-dest" >&2; exit 1; }
        # The bucket is object-locked: "sync" fails as soon as a prune drops a locked pack, so only add.
        # --checksum: a restored local repository has new file times but the same content.
        require_same_repo "$repo" "${r2_dest}/restic-repo"
        rclone copy --immutable --checksum --exclude "locks/**" "$repo" "${r2_dest}/restic-repo"
        rclone copy "$manifest" "$r2_dest"
      fi
      if [ -n "$drive_dest" ]; then
        command -v rclone >/dev/null 2>&1 || { echo "ERROR: rclone required for --drive-dest" >&2; exit 1; }
        require_same_repo "$repo" "${drive_dest}/restic-repo"
        rclone sync "$repo" "${drive_dest}/restic-repo"
        rclone copy "$manifest" "$drive_dest"
      fi
    fi
    echo "BACKUP_OK file=${manifest}"
    ;;
  restore-verify)
    archive=""
    pg_verify=""
    ephemeral_pg=0
    pg_user="todo"
    pg_db="todo"
    meta_only=0
    check_subset=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --archive) archive="$2"; shift 2 ;;
        --pg-verify-container) pg_verify="$2"; shift 2 ;;
        --ephemeral-pg-verify) ephemeral_pg=1; shift ;;
        --pg-user) pg_user="$2"; shift 2 ;;
        --pg-db) pg_db="$2"; shift 2 ;;
        --metadata-only-restore) meta_only=1; shift ;;
        --check-subset) check_subset="$2"; shift 2 ;;
        *) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
      esac
    done
    if [ -z "$archive" ] || [ ! -f "$archive" ]; then
      echo "ERROR: valid --archive manifest is required" >&2
      exit 2
    fi
    [ -n "${BACKUP_PASSPHRASE:-}" ] || { echo "ERROR: BACKUP_PASSPHRASE is required" >&2; exit 1; }
    command -v restic >/dev/null 2>&1 || { echo "ERROR: restic binary is required" >&2; exit 1; }

    mapfile -t repo_entries < <(python3 - "$archive" <<'PY'
import json, sys
from pathlib import Path
m = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
is_dir = "1" if m.get("direct_offsite") else "0"
has_bao = "1" if m.get("has_openbao") else "0"
repos = m.get("repositories")
if isinstance(repos, list) and repos:
    for r in repos:
        print(json.dumps([r["repository"], r["snapshot_id"], is_dir, has_bao]))
else:
    print(json.dumps([m["repository"], m["snapshot_id"], is_dir, has_bao]))
PY
    )
    [ "${#repo_entries[@]}" -gt 0 ] || { echo "ERROR: manifest contains zero repositories" >&2; exit 1; }
    export RESTIC_PASSWORD="$BACKUP_PASSPHRASE"

    work="$(mktemp -d)"
    eph_name=""
    cleanup_verify() {
      if [ -n "$eph_name" ]; then
        docker rm -f "$eph_name" >/dev/null 2>&1 || true
      fi
      rm -rf "$work"
    }
    trap cleanup_verify EXIT

    entry_idx=0
    for entry_json in "${repo_entries[@]}"; do
      entry_idx=$((entry_idx + 1))
      repo="$(printf '%s' "$entry_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0])')"
      snap_id="$(printf '%s' "$entry_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)[1])')"
      is_direct="$(printf '%s' "$entry_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)[2])')"
      has_bao="$(printf '%s' "$entry_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)[3])')"
      export RESTIC_REPOSITORY="$repo"
      eff_subset="$check_subset"
      [ -z "$eff_subset" ] && eff_subset="${BACKUP_CHECK_SUBSET:-}"
      if [ -z "$eff_subset" ]; then
        if [ "$is_direct" = "1" ]; then eff_subset="10%"; else eff_subset="100%"; fi
      fi
      if [ "$eff_subset" = "100%" ]; then
        restic check --no-lock --read-data --quiet
      else
        restic check --no-lock --read-data-subset="$eff_subset" --quiet
      fi

      stage="$work/restore-${entry_idx}"
      mkdir -p "$stage"
      restore_args=(restore --no-lock --quiet "$snap_id" --target "$stage")
      if [ "$meta_only" = "1" ]; then
        restore_args+=(
          --include '*/created_at_utc.txt'
          --include '*/postgres.sql'
          --include '*/postgres_counts.txt'
          --include '*/openbao_manifest.txt'
        )
      fi
      restic "${restore_args[@]}"

      created_file="$(find -- "$stage" -name 'created_at_utc.txt' | head -n1)"
      if [ -z "$created_file" ] || [ ! -s "$created_file" ]; then
        echo "ERROR: restored snapshot missing created_at_utc.txt (${repo})" >&2
        exit 1
      fi
      bao_manifest="$(find -- "$stage" -name 'openbao_manifest.txt' | head -n1 || true)"
      if [ "$has_bao" = "1" ] && { [ -z "$bao_manifest" ] || [ ! -s "$bao_manifest" ]; }; then
        echo "ERROR: restored snapshot missing non-empty openbao_manifest.txt (${repo})" >&2
        exit 1
      fi
      if [ -n "$bao_manifest" ] && [ ! -s "$bao_manifest" ]; then
        echo "ERROR: restored openbao_manifest.txt is empty (${repo})" >&2
        exit 1
      fi

      if [ "$entry_idx" -eq 1 ]; then
        while IFS= read -r sql_file; do
          [ -n "$sql_file" ] || continue
          counts_file="$(dirname "$sql_file")/postgres_counts.txt"
          verify_target="$pg_verify"
          if [ -z "$verify_target" ] && [ "$ephemeral_pg" = "1" ] && command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
            eph_name="infra3-pg-verify-$$"
            docker run --rm -d --name "$eph_name" -e POSTGRES_HOST_AUTH_METHOD=trust -e "POSTGRES_USER=${pg_user}" -e "POSTGRES_DB=${pg_db}" postgres:16-alpine >/dev/null
            for _ in $(seq 1 20); do
              docker exec "$eph_name" pg_isready -h 127.0.0.1 -U "$pg_user" -d "$pg_db" >/dev/null 2>&1 && break
              sleep 1
            done
            verify_target="$eph_name"
          fi
          if [ -n "$verify_target" ]; then
            docker exec -i "$verify_target" psql -v ON_ERROR_STOP=1 -U "$pg_user" -d "$pg_db" < "$sql_file" >/dev/null
            docker exec "$verify_target" psql -U "$pg_user" -d "$pg_db" -Atc \
              "SELECT table_name || ':' || (xpath('/row/cnt/text()', query_to_xml(format('SELECT count(*) AS cnt FROM %I.%I', table_schema, table_name), false, true, '')))[1]::text FROM information_schema.tables WHERE table_schema='public' ORDER BY table_name;" \
              > "$work/restored_counts.txt"
            if [ -f "$counts_file" ]; then
              diff -u "$counts_file" "$work/restored_counts.txt"
            fi
          fi
          if [ -n "$eph_name" ]; then
            docker rm -f "$eph_name" >/dev/null 2>&1 || true
            eph_name=""
          fi
        done < <(find -- "$stage" -name 'postgres.sql' | sort)
      fi
    done
    echo "RESTORE_VERIFY_OK archive=${archive}"
    ;;
  scheduled-run)
    dest="${BACKUP_DEST:-/srv/backups}"
    req_mp="${BACKUP_REQUIRE_MOUNTPOINT:-1}"
    auto_pg="${BACKUP_AUTO_DISCOVER_PG:-1}"
    eph_pg="${BACKUP_EPHEMERAL_PG_VERIFY:-1}"
    status_file="${BACKUP_STATUS_FILE:-/var/lib/infra3/backup-status.json}"
    [ -n "${BACKUP_PASSPHRASE:-}" ] || { echo "ERROR: BACKUP_PASSPHRASE is required for scheduled-run" >&2; exit 1; }

    if [ "${BACKUP_REQUIRE_OFFSITE:-0}" = "1" ] && { [ -z "${BACKUP_R2_DEST:-}" ] || [ -z "${BACKUP_DRIVE_DEST:-}" ]; }; then
      echo "ERROR: BACKUP_R2_DEST and BACKUP_DRIVE_DEST are both required on this host" >&2
      exit 1
    fi

    b_args=(backup --dest "$dest")
    [ "$req_mp" = "1" ] && b_args+=(--require-mountpoint)
    [ "$auto_pg" = "1" ] && b_args+=(--auto-discover-pg)
    [ -n "${BACKUP_PG_CONTAINER:-}" ] && b_args+=(--pg-container "$BACKUP_PG_CONTAINER")
    [ -n "${BACKUP_PG_USER:-}" ] && b_args+=(--pg-user "$BACKUP_PG_USER")
    [ -n "${BACKUP_PG_DB:-}" ] && b_args+=(--pg-db "$BACKUP_PG_DB")
    [ -n "${BACKUP_REDIS_CONTAINER:-}" ] && b_args+=(--redis-container "$BACKUP_REDIS_CONTAINER")
    [ -n "${BACKUP_DATA_DIR:-}" ] && b_args+=(--data-dir "$BACKUP_DATA_DIR")
    [ -n "${BACKUP_OPENBAO_DATA_DIR:-}" ] && b_args+=(--openbao-data-dir "$BACKUP_OPENBAO_DATA_DIR")
    [ -n "${BACKUP_S3_SOURCE:-}" ] && b_args+=(--s3-source "$BACKUP_S3_SOURCE")
    [ "${BACKUP_DIRECT_OFFSITE:-0}" = "1" ] && b_args+=(--direct-offsite)
    [ -n "${BACKUP_R2_DEST:-}" ] && b_args+=(--r2-dest "$BACKUP_R2_DEST")
    [ -n "${BACKUP_DRIVE_DEST:-}" ] && b_args+=(--drive-dest "$BACKUP_DRIVE_DEST")

    run_out="$("$0" "${b_args[@]}")"
    printf '%s\n' "$run_out"
    archive_path="$(printf '%s\n' "$run_out" | sed -n 's/^BACKUP_OK file=//p' | tail -n1)"
    if [ -z "$archive_path" ] || [ ! -f "$archive_path" ]; then
      echo "ERROR: scheduled-run did not produce a valid backup manifest" >&2
      exit 1
    fi

    v_args=(restore-verify --archive "$archive_path")
    [ "$eph_pg" = "1" ] && v_args+=(--ephemeral-pg-verify)
    [ "${BACKUP_METADATA_ONLY_RESTORE:-0}" = "1" ] && v_args+=(--metadata-only-restore)
    [ -n "${BACKUP_CHECK_SUBSET:-}" ] && v_args+=(--check-subset "$BACKUP_CHECK_SUBSET")
    [ -n "${BACKUP_PG_VERIFY_CONTAINER:-}" ] && v_args+=(--pg-verify-container "$BACKUP_PG_VERIFY_CONTAINER")
    [ -n "${BACKUP_PG_USER:-}" ] && v_args+=(--pg-user "$BACKUP_PG_USER")
    [ -n "${BACKUP_PG_DB:-}" ] && v_args+=(--pg-db "$BACKUP_PG_DB")
    "$0" "${v_args[@]}"

    mkdir -p "$(dirname "$status_file")"
    python3 - "$status_file" "$archive_path" <<'PY'
import json, os, sys, time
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
