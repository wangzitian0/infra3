#!/usr/bin/env bash
# Deduplicated encrypted backup and restore verification via restic, rclone, and jq (R-021, MOD-08).
# Verifies mountpoint before writing so unmounted volumes fail closed.
set -euo pipefail

PROD_BACKUP_INTERVAL_HOURS=24
PROD_BACKUP_MAX_RUN_HOURS=2
NONPROD_BACKUP_INTERVAL_HOURS=168
NONPROD_BACKUP_MAX_RUN_HOURS=6
AUTO_INTEGRITY_VERIFY_HOURS=24
PG_COUNTS_SQL="SELECT table_name || ':' || (xpath('/row/cnt/text()', query_to_xml(format('SELECT count(*) AS cnt FROM %I.%I', table_schema, table_name), false, true, '')))[1]::text FROM information_schema.tables WHERE table_schema='public' ORDER BY table_name;"

die() { echo "ERROR: $1" >&2; exit "${2:-1}"; }

usage() {
  cat <<'EOF'
Usage:
  backup_and_verify.sh backup --dest <dir> [--require-mountpoint] [--auto-discover-pg] [--pg-container <name>] [--pg-user <user>] [--pg-db <db>] [--redis-container <name>] [--data-dir <dir>] [--s3-source <remote:bucket>] [--expect-store <spec>] [--direct-offsite] [--r2-dest <remote:bucket/path>] [--drive-dest <remote:path>]
  backup_and_verify.sh restore-verify --archive <manifest.restic.json> [--pg-verify-container <name>] [--ephemeral-pg-verify] [--pg-user <user>] [--pg-db <db>] [--metadata-only-restore] [--check-subset <pct|size>] [--expect-store <spec>]
  backup_and_verify.sh scheduled-run
  backup_and_verify.sh show-policy

Requires BACKUP_PASSPHRASE in environment for backup and restore-verify.
EOF
}

normalize_dir() {
  local d="$1"
  while [ "$d" != "/" ] && [[ "$d" == */ ]]; do d="${d%/}"; done
  printf '%s' "$d"
}

expected_stores=()
validate_and_append_expected_stores() {
  local raw="$1" tok val
  while IFS= read -r tok; do
    [ -n "$tok" ] || continue
    case "$tok" in
      s3) expected_stores+=("$tok") ;;
      pg:*|redis:*|s3:*)
        val="${tok#*:}"
        [ -n "$val" ] || die "invalid --expect-store spec (empty target): ${tok}" 2
        expected_stores+=("${tok}")
        ;;
      data:*)
        val="${tok#data:}"
        [ -n "$val" ] || die "invalid --expect-store spec (empty directory): ${tok}" 2
        expected_stores+=("data:$(normalize_dir "$val")")
        ;;
      *) die "unknown --expect-store spec prefix: ${tok}" 2 ;;
    esac
  done < <(printf '%s\n' "$raw" | tr ',\t\r ' '\n')
}

store_is_present() {
  local spec="$1" item norm_spec norm_item
  shift
  if [ "$spec" = "s3" ]; then
    for item in "$@"; do [[ "$item" == s3:* ]] && return 0; done
    return 1
  fi
  norm_spec="$spec"
  [[ "$spec" == data:* ]] && norm_spec="data:$(normalize_dir "${spec#data:}")"
  for item in "$@"; do
    norm_item="$item"
    [[ "$item" == data:* ]] && norm_item="data:$(normalize_dir "${item#data:}")"
    [ "$norm_item" = "$norm_spec" ] && return 0
  done
  return 1
}

check_expected_stores_collected() {
  local spec
  for spec in "${expected_stores[@]}"; do
    store_is_present "$spec" "$@" || { echo "ERROR: expected store missing: ${spec}" >&2; return 1; }
  done
}

dump_pg_container() {
  local cname="$1" puser="$2" pdb="$3" out_dir="$4"
  mkdir -p "$out_dir"
  docker exec "$cname" pg_dump -U "$puser" -d "$pdb" --clean --if-exists --no-owner --no-privileges > "$out_dir/postgres.sql"
  docker exec "$cname" psql -U "$puser" -d "$pdb" -Atc "$PG_COUNTS_SQL" > "$out_dir/postgres_counts.txt"
  [ -s "$out_dir/postgres.sql" ] || { echo "ERROR: pg_dump produced empty postgres.sql for container ${cname}" >&2; return 1; }
}

# A re-created local repository has a new key; stop unless remote is empty or identical.
require_same_repo() {
  local repo="$1" remote="$2" tmp rc=0
  tmp="$(mktemp -d)"
  rclone copyto "${remote}/config" "$tmp/config" || rc=$?
  if [ "$rc" != 0 ] && [ "$rc" != 3 ] && [ "$rc" != 4 ]; then
    rm -rf "$tmp"; echo "ERROR: cannot read the offsite repository ${remote}" >&2; return 1
  fi
  if [ -f "$tmp/config" ] && ! cmp -s "$repo/config" "$tmp/config"; then
    rm -rf "$tmp"; echo "ERROR: ${remote} holds a different restic repository, nothing copied. Restore it to ${repo} first" >&2; return 1
  fi
  rm -rf "$tmp"
}

# Returns 0 if offsite repo exists, 1 if absent (rclone rc 3/4), 2 on auth/transport error.
offsite_repo_exists() {
  local remote="$1" tmp rc=0
  tmp="$(mktemp -d)"
  rclone copyto -- "${remote}/config" "$tmp/config" || rc=$?
  rm -rf "$tmp"
  [ "$rc" = 0 ] && return 0
  { [ "$rc" = 3 ] || [ "$rc" = 4 ]; } && return 1
  echo "ERROR: cannot probe offsite repository ${remote} (rclone rc=${rc})" >&2
  return 2
}

LAST_SNAP_ID=""
run_restic_target() {
  local repo_uri="$1" allow_prune="$2" probe_rc=0
  export RESTIC_REPOSITORY="$repo_uri"
  if [[ "$repo_uri" == rclone:* ]]; then
    offsite_repo_exists "${repo_uri#rclone:}" || probe_rc=$?
    if [ "$probe_rc" -eq 1 ]; then restic init --quiet
    elif [ "$probe_rc" -ne 0 ]; then exit 1; fi
  elif [ ! -f "$repo_uri/config" ]; then
    restic init --quiet
  fi
  local b_flags=(--quiet --tag "infra3,${ts}")
  [ "$allow_prune" = "0" ] && b_flags=(--no-lock "${b_flags[@]}")
  restic backup "${b_flags[@]}" "${backup_paths[@]}"
  LAST_SNAP_ID="$(restic snapshots --no-lock --json --tag "infra3,${ts}" | jq -er '.[-1].id | strings')"
  if [ "$allow_prune" = "1" ]; then restic forget --quiet --keep-daily 7 --keep-weekly 4 --prune; fi
}

cmd="${1:-}"
[ -n "$cmd" ] || { usage >&2; exit 2; }
shift

case "$cmd" in
  show-policy)
    printf 'PROD_BACKUP_INTERVAL_HOURS=%s\nPROD_BACKUP_MAX_RUN_HOURS=%s\nNONPROD_BACKUP_INTERVAL_HOURS=%s\nNONPROD_BACKUP_MAX_RUN_HOURS=%s\nAUTO_INTEGRITY_VERIFY_HOURS=%s\n' \
      "$PROD_BACKUP_INTERVAL_HOURS" "$PROD_BACKUP_MAX_RUN_HOURS" \
      "$NONPROD_BACKUP_INTERVAL_HOURS" "$NONPROD_BACKUP_MAX_RUN_HOURS" "$AUTO_INTEGRITY_VERIFY_HOURS"
    ;;
  backup)
    dest="" require_mp=0 auto_pg=0 pg_container="" pg_user="todo" pg_db="todo"
    redis_container="" data_dir="" s3_source="" direct_offsite=0 r2_dest="" drive_dest=""
    expected_stores=()
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --dest) dest="$2"; shift 2 ;;
        --require-mountpoint) require_mp=1; shift ;; --auto-discover-pg) auto_pg=1; shift ;;
        --pg-container) pg_container="$2"; shift 2 ;; --pg-user) pg_user="$2"; shift 2 ;; --pg-db) pg_db="$2"; shift 2 ;;
        --redis-container) redis_container="$2"; shift 2 ;; --data-dir) data_dir="$2"; shift 2 ;;
        --s3-source) s3_source="$2"; shift 2 ;;
        --expect-store) [ "$#" -ge 2 ] || die "--expect-store requires a value" 2; validate_and_append_expected_stores "$2"; shift 2 ;;
        --direct-offsite) direct_offsite=1; shift ;; --r2-dest) r2_dest="$2"; shift 2 ;; --drive-dest) drive_dest="$2"; shift 2 ;;
        *) die "unknown option: $1" 2 ;;
      esac
    done
    [ -n "$dest" ] || die "--dest is required" 2
    [ -n "${BACKUP_PASSPHRASE:-}" ] || die "BACKUP_PASSPHRASE is required"
    command -v restic >/dev/null 2>&1 || die "restic binary is required"
    command -v jq >/dev/null 2>&1 || die "jq binary is required"
    if [ "$require_mp" = "1" ] && ! mountpoint -q "$dest"; then
      die "refusing backup because destination is not a mountpoint: ${dest}"
    fi
    if [ "$direct_offsite" = "1" ]; then
      { [ -n "$r2_dest" ] || [ -n "$drive_dest" ]; } || die "--direct-offsite requires --r2-dest or --drive-dest"
      command -v rclone >/dev/null 2>&1 || die "rclone is required for --direct-offsite"
      if [ -n "$r2_dest" ] && [ -n "$drive_dest" ] && [ "${r2_dest%/}" = "${drive_dest%/}" ]; then
        die "--r2-dest and --drive-dest must be distinct remotes/paths"
      fi
    fi
    mkdir -p "$dest"
    export RESTIC_PASSWORD="$BACKUP_PASSPHRASE"

    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    meta_dir="$work/meta"
    mkdir -p "$meta_dir"
    date -u +"%Y-%m-%dT%H:%M:%SZ" > "$meta_dir/created_at_utc.txt"

    collected_stores=() pg_count=0 redis_count=0
    if [ -n "$pg_container" ]; then
      dump_pg_container "$pg_container" "$pg_user" "$pg_db" "$meta_dir/pg/${pg_container}"
      collected_stores+=("pg:${pg_container}"); pg_count=$((pg_count + 1))
    fi
    if [ "$auto_pg" = "1" ] && command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
      while IFS= read -r cname; do
        { [ -z "$cname" ] || [ "$cname" = "$pg_container" ]; } && continue
        # shellcheck disable=SC2016
        c_user="$(docker exec "$cname" sh -c 'if [ -f /secrets/app.env ]; then . /secrets/app.env; fi; printf "%s" "${POSTGRES_USER:-postgres}"')"
        # shellcheck disable=SC2016
        c_db="$(docker exec "$cname" sh -c 'if [ -f /secrets/app.env ]; then . /secrets/app.env; fi; printf "%s" "${POSTGRES_DB:-${POSTGRES_USER:-postgres}}"')"
        dump_pg_container "$cname" "$c_user" "$c_db" "$meta_dir/pg/${cname}"
        collected_stores+=("pg:${cname}"); pg_count=$((pg_count + 1))
      done < <(docker ps --format '{{.Names}}' | grep -E 'postgres' | grep -v 'vault-agent' || true)
    fi
    if [ -n "$redis_container" ]; then
      # shellcheck disable=SC2016
      docker exec "$redis_container" sh -c 'if [ -f /secrets/app.env ]; then . /secrets/app.env; fi; redis-cli ${REDIS_PASSWORD:+-a "$REDIS_PASSWORD"} --no-auth-warning --rdb /tmp/infra3-dump.rdb >/dev/null'
      docker cp "${redis_container}:/tmp/infra3-dump.rdb" "$meta_dir/redis.rdb"
      docker exec "$redis_container" rm -f /tmp/infra3-dump.rdb >/dev/null || true
      [ -s "$meta_dir/redis.rdb" ] || die "redis dump produced empty redis.rdb for container ${redis_container}"
      collected_stores+=("redis:${redis_container}"); redis_count=$((redis_count + 1))
    fi

    backup_paths=("$meta_dir")
    if [ -n "$data_dir" ]; then
      [ -d "$data_dir" ] || die "--data-dir does not exist: ${data_dir}"
      data_dir="$(normalize_dir "$data_dir")"
      backup_paths+=("$data_dir")
      collected_stores+=("data:${data_dir}")
    fi

    if [ "$pg_count" -eq 0 ] && [ "$redis_count" -eq 0 ] && [ -z "$data_dir" ] && [ -z "$s3_source" ]; then
      die "backup collected zero data sources"
    fi
    if [ "${#expected_stores[@]}" -gt 0 ]; then
      planned_stores=()
      [ "${#collected_stores[@]}" -gt 0 ] && planned_stores=("${collected_stores[@]}")
      [ -n "$s3_source" ] && planned_stores+=("s3:${s3_source}")
      check_expected_stores_collected "${planned_stores[@]}" || exit 1
    fi

    ts="$(date -u +%Y%m%dT%H%M%SZ)"
    if [ -n "$s3_source" ]; then
      command -v rclone >/dev/null 2>&1 || die "rclone required for --s3-source"
      if [ "$direct_offsite" = "1" ]; then
        [ -n "$drive_dest" ] && rclone sync --backup-dir "${drive_dest}/s3-archive-${ts}" -- "$s3_source" "${drive_dest}/s3-objects"
        [ -n "$r2_dest" ] && rclone copy --immutable -- "$s3_source" "${r2_dest}/s3-objects"
      else
        mkdir -p "${dest}/s3-objects"
        rclone sync -- "$s3_source" "${dest}/s3-objects"
        backup_paths+=("${dest}/s3-objects")
      fi
      collected_stores+=("s3:${s3_source}")
    fi

    [ "${#collected_stores[@]}" -gt 0 ] || die "backup collected zero data sources"
    [ "${#expected_stores[@]}" -gt 0 ] && { check_expected_stores_collected "${collected_stores[@]}" || exit 1; }
    collected_json="$(printf '%s\n' "${collected_stores[@]}" | jq -Rsc 'split("\n") | map(select(length > 0))')"

    manifest="${dest}/infra3-backup-${ts}.restic.json"
    if [ "$direct_offsite" = "1" ]; then
      repos_json="[]" primary_repo="" primary_snap=""
      if [ -n "$drive_dest" ]; then
        run_restic_target "rclone:${drive_dest}/restic-repo" 1
        primary_repo="rclone:${drive_dest}/restic-repo" primary_snap="$LAST_SNAP_ID"
        repos_json="$(jq -c --arg r "$primary_repo" --arg s "$LAST_SNAP_ID" '. + [{repository: $r, snapshot_id: $s}]' <<<"$repos_json")"
      fi
      if [ -n "$r2_dest" ]; then
        # R2 bucket is append-only WORM: allow_prune=0 avoids lock DELETE and forget/prune.
        run_restic_target "rclone:${r2_dest}/restic-repo" 0
        if [ -z "$primary_repo" ]; then primary_repo="rclone:${r2_dest}/restic-repo"; primary_snap="$LAST_SNAP_ID"; fi
        repos_json="$(jq -c --arg r "rclone:${r2_dest}/restic-repo" --arg s "$LAST_SNAP_ID" '. + [{repository: $r, snapshot_id: $s}]' <<<"$repos_json")"
      fi
      jq -nS --arg r "$primary_repo" --arg s "$primary_snap" --arg ts "$ts" --arg d "${data_dir:-}" --argjson rs "$repos_json" --argjson cs "$collected_json" \
        '{direct_offsite:true,engine:"restic",repository:$r,snapshot_id:$s,timestamp_utc:$ts,data_dir:$d,repositories:$rs,collected_stores:$cs}' > "$manifest"
      if [ -n "$r2_dest" ]; then rclone copy -- "$manifest" "$r2_dest"; fi
      if [ -n "$drive_dest" ]; then rclone copy -- "$manifest" "$drive_dest"; fi
    else
      repo="${dest}/restic-repo"
      run_restic_target "$repo" 1
      jq -nS --arg r "$repo" --arg s "$LAST_SNAP_ID" --arg ts "$ts" --arg d "${data_dir:-}" --argjson cs "$collected_json" \
        '{direct_offsite:false,engine:"restic",repository:$r,snapshot_id:$s,timestamp_utc:$ts,data_dir:$d,collected_stores:$cs}' > "$manifest"
      if [ -n "$r2_dest" ]; then
        command -v rclone >/dev/null 2>&1 || die "rclone required for --r2-dest"
        require_same_repo "$repo" "${r2_dest}/restic-repo"
        rclone copy --immutable --checksum --exclude "locks/**" "$repo" "${r2_dest}/restic-repo"
        rclone copy "$manifest" "$r2_dest"
      fi
      if [ -n "$drive_dest" ]; then
        command -v rclone >/dev/null 2>&1 || die "rclone required for --drive-dest"
        require_same_repo "$repo" "${drive_dest}/restic-repo"
        rclone sync "$repo" "${drive_dest}/restic-repo"
        rclone copy "$manifest" "$drive_dest"
      fi
    fi
    echo "BACKUP_OK file=${manifest}"
    ;;
  restore-verify)
    archive="" pg_verify="" ephemeral_pg=0 pg_user="todo" pg_db="todo" meta_only=0 check_subset=""
    expected_stores=()
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --archive) archive="$2"; shift 2 ;; --pg-verify-container) pg_verify="$2"; shift 2 ;;
        --ephemeral-pg-verify) ephemeral_pg=1; shift ;; --metadata-only-restore) meta_only=1; shift ;;
        --pg-user) pg_user="$2"; shift 2 ;; --pg-db) pg_db="$2"; shift 2 ;; --check-subset) check_subset="$2"; shift 2 ;;
        --expect-store) [ "$#" -ge 2 ] || die "--expect-store requires a value" 2; validate_and_append_expected_stores "$2"; shift 2 ;;
        *) die "unknown option: $1" 2 ;;
      esac
    done
    { [ -n "$archive" ] && [ -f "$archive" ]; } || die "valid --archive manifest is required" 2
    [ -n "${BACKUP_PASSPHRASE:-}" ] || die "BACKUP_PASSPHRASE is required"
    command -v restic >/dev/null 2>&1 || die "restic binary is required"
    command -v jq >/dev/null 2>&1 || die "jq binary is required"

    manifest_stores=()
    if [ "$(jq -r 'has("collected_stores")' "$archive")" = "true" ]; then
      jq -e '(.collected_stores | type == "array") and ((.collected_stores | length) > 0) and (.collected_stores | all(type == "string" and length > 0))' "$archive" >/dev/null \
        || die "manifest collected_stores is empty or invalid (${archive})"
      mapfile -t manifest_stores < <(jq -r '.collected_stores[]' "$archive")
    elif [ "${#expected_stores[@]}" -gt 0 ]; then
      die "manifest lacks collected_stores required to verify --expect-store (${archive})"
    fi
    has_expected_data=0
    if [ "${#expected_stores[@]}" -gt 0 ]; then
      check_expected_stores_collected "${manifest_stores[@]}" || exit 1
      for spec in "${expected_stores[@]}"; do if [[ "$spec" == data:* ]]; then has_expected_data=1; fi; done
    fi

    mapfile -t repo_entries < <(jq -c '
      (if .direct_offsite then "1" else "0" end) as $d |
      (if (.repositories // []) | length > 0 then .repositories else [{repository, snapshot_id}] end)[] |
      {repository, snapshot_id, is_direct: $d}' "$archive")
    [ "${#repo_entries[@]}" -gt 0 ] || die "manifest contains zero repositories"
    export RESTIC_PASSWORD="$BACKUP_PASSPHRASE"

    work="$(mktemp -d)" eph_name=""
    cleanup_verify() {
      if [ -n "$eph_name" ]; then docker rm -fv "$eph_name" >/dev/null 2>&1 || true; fi
      rm -rf "$work"
    }
    trap cleanup_verify EXIT

    entry_idx=0
    for row in "${repo_entries[@]}"; do
      entry_idx=$((entry_idx + 1))
      repo="$(jq -er '.repository | strings' <<<"$row")"
      snap_id="$(jq -er '.snapshot_id | strings' <<<"$row")"
      is_direct="$(jq -r '.is_direct' <<<"$row")"
      export RESTIC_REPOSITORY="$repo"
      eff_subset="${check_subset:-${BACKUP_CHECK_SUBSET:-}}"
      [ -z "$eff_subset" ] && { if [ "$is_direct" = "1" ]; then eff_subset="10%"; else eff_subset="100%"; fi; }
      if [ "$eff_subset" = "100%" ]; then restic check --no-lock --read-data --quiet
      else restic check --no-lock --read-data-subset="$eff_subset" --quiet; fi

      ls_file="$work/ls-${entry_idx}.txt"
      [ "$has_expected_data" = "1" ] && restic ls --no-lock --quiet "$snap_id" > "$ls_file"

      stage="$work/restore-${entry_idx}"
      mkdir -p "$stage"
      restore_args=(restore --no-lock --quiet "$snap_id" --target "$stage")
      [ "$meta_only" = "1" ] && restore_args+=(--include '*/created_at_utc.txt' --include '*/postgres.sql' --include '*/postgres_counts.txt' --include '*/redis.rdb')
      restic "${restore_args[@]}"

      created_file="$(find -- "$stage" -name 'created_at_utc.txt' -print -quit)"
      { [ -n "$created_file" ] && [ -s "$created_file" ]; } || die "restored snapshot missing created_at_utc.txt (${repo})"

      for spec in "${expected_stores[@]}"; do
        case "$spec" in
          pg:*)
            cname="${spec#pg:}" pg_sql=""
            while IFS= read -r cand; do
              if [[ "$cand" == */pg/"${cname}"/postgres.sql ]] && [ -s "$cand" ] && [ -f "$(dirname "$cand")/postgres_counts.txt" ]; then
                pg_sql="$cand"; break
              fi
            done < <(find -- "$stage" -type f -name 'postgres.sql')
            [ -n "$pg_sql" ] || die "restored snapshot missing non-empty postgres.sql and postgres_counts.txt for pg:${cname} (${repo})"
            ;;
          redis:*)
            redis_rdb="$(find -- "$stage" -type f -name 'redis.rdb' -size +0c -print -quit)"
            [ -n "$redis_rdb" ] || die "restored snapshot missing non-empty redis.rdb for ${spec} (${repo})"
            ;;
          data:*)
            exp_dir="${spec#data:}"
            awk -v d="$exp_dir" '($0 == d) || (index($0, d "/") == 1) { found=1; exit } END { exit (found ? 0 : 1) }' "$ls_file" \
              || die "snapshot missing expected data directory ${exp_dir} (${repo})"
            if [ "$meta_only" != "1" ] && [ ! -e "${stage}${exp_dir}" ] && [ ! -e "${stage}/${exp_dir#/}" ]; then
              die "restored snapshot missing expected data directory ${exp_dir} (${repo})"
            fi
            ;;
          s3|s3:*) ;;
        esac
      done

      if [ "$entry_idx" -eq 1 ]; then
        while IFS= read -r sql_file; do
          [ -n "$sql_file" ] || continue
          counts_file="$(dirname "$sql_file")/postgres_counts.txt"
          verify_target="$pg_verify"
          if [ -z "$verify_target" ] && [ "$ephemeral_pg" = "1" ] && command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
            new_name="infra3-pg-verify-$$"
            docker run --rm -d --name "$new_name" -e POSTGRES_HOST_AUTH_METHOD=trust -e "POSTGRES_USER=${pg_user}" -e "POSTGRES_DB=${pg_db}" postgres:16-alpine >/dev/null
            eph_name="$new_name" # only now: the exit trap must not remove a container this run did not start
            for _ in $(seq 1 20); do
              docker exec "$eph_name" pg_isready -h 127.0.0.1 -U "$pg_user" -d "$pg_db" >/dev/null 2>&1 && break
              sleep 1
            done
            verify_target="$eph_name"
          fi
          if [ -n "$verify_target" ]; then
            docker exec -i "$verify_target" psql -v ON_ERROR_STOP=1 -U "$pg_user" -d "$pg_db" < "$sql_file" >/dev/null
            docker exec "$verify_target" psql -U "$pg_user" -d "$pg_db" -Atc "$PG_COUNTS_SQL" > "$work/restored_counts.txt"
            [ -f "$counts_file" ] && diff -u "$counts_file" "$work/restored_counts.txt"
          fi
          if [ -n "$eph_name" ]; then docker rm -fv "$eph_name" >/dev/null 2>&1 || true; eph_name=""; fi
        done < <(find -- "$stage" -name 'postgres.sql' | sort)
      fi
    done
    echo "RESTORE_VERIFY_OK archive=${archive}"
    ;;
  scheduled-run)
    dest="${BACKUP_DEST:-/srv/backups}" req_mp="${BACKUP_REQUIRE_MOUNTPOINT:-1}"
    auto_pg="${BACKUP_AUTO_DISCOVER_PG:-1}" eph_pg="${BACKUP_EPHEMERAL_PG_VERIFY:-1}"
    status_file="${BACKUP_STATUS_FILE:-/var/lib/infra3/backup-status.json}"
    [ -n "${BACKUP_PASSPHRASE:-}" ] || die "BACKUP_PASSPHRASE is required for scheduled-run"
    if [ "${BACKUP_REQUIRE_OFFSITE:-0}" = "1" ] && { [ -z "${BACKUP_R2_DEST:-}" ] || [ -z "${BACKUP_DRIVE_DEST:-}" ]; }; then
      die "BACKUP_R2_DEST and BACKUP_DRIVE_DEST are both required on this host"
    fi

    b_args=(backup --dest "$dest")
    [ "$req_mp" = "1" ] && b_args+=(--require-mountpoint); [ "$auto_pg" = "1" ] && b_args+=(--auto-discover-pg)
    [ -n "${BACKUP_PG_CONTAINER:-}" ] && b_args+=(--pg-container "$BACKUP_PG_CONTAINER")
    [ -n "${BACKUP_PG_USER:-}" ] && b_args+=(--pg-user "$BACKUP_PG_USER"); [ -n "${BACKUP_PG_DB:-}" ] && b_args+=(--pg-db "$BACKUP_PG_DB")
    [ -n "${BACKUP_REDIS_CONTAINER:-}" ] && b_args+=(--redis-container "$BACKUP_REDIS_CONTAINER")
    [ -n "${BACKUP_DATA_DIR:-}" ] && b_args+=(--data-dir "$BACKUP_DATA_DIR"); [ -n "${BACKUP_S3_SOURCE:-}" ] && b_args+=(--s3-source "$BACKUP_S3_SOURCE")
    [ -n "${BACKUP_EXPECTED_STORES:-}" ] && b_args+=(--expect-store "$BACKUP_EXPECTED_STORES")
    [ "${BACKUP_DIRECT_OFFSITE:-0}" = "1" ] && b_args+=(--direct-offsite)
    [ -n "${BACKUP_R2_DEST:-}" ] && b_args+=(--r2-dest "$BACKUP_R2_DEST"); [ -n "${BACKUP_DRIVE_DEST:-}" ] && b_args+=(--drive-dest "$BACKUP_DRIVE_DEST")

    run_out="$("$0" "${b_args[@]}")"
    printf '%s\n' "$run_out"
    archive_path="$(printf '%s\n' "$run_out" | sed -n 's/^BACKUP_OK file=//p' | tail -n1)"
    { [ -n "$archive_path" ] && [ -f "$archive_path" ]; } || die "scheduled-run did not produce a valid backup manifest"

    v_args=(restore-verify --archive "$archive_path")
    [ "$eph_pg" = "1" ] && v_args+=(--ephemeral-pg-verify); [ "${BACKUP_METADATA_ONLY_RESTORE:-0}" = "1" ] && v_args+=(--metadata-only-restore)
    [ -n "${BACKUP_CHECK_SUBSET:-}" ] && v_args+=(--check-subset "$BACKUP_CHECK_SUBSET")
    [ -n "${BACKUP_EXPECTED_STORES:-}" ] && v_args+=(--expect-store "$BACKUP_EXPECTED_STORES")
    [ -n "${BACKUP_PG_VERIFY_CONTAINER:-}" ] && v_args+=(--pg-verify-container "$BACKUP_PG_VERIFY_CONTAINER")
    [ -n "${BACKUP_PG_USER:-}" ] && v_args+=(--pg-user "$BACKUP_PG_USER"); [ -n "${BACKUP_PG_DB:-}" ] && v_args+=(--pg-db "$BACKUP_PG_DB")
    "$0" "${v_args[@]}"

    mkdir -p "$(dirname "$status_file")"
    tmp_status="${status_file}.tmp"
    jq -nS --argjson ts "$(date +%s)" --arg a "$archive_path" '{last_success_unix:$ts,archive:$a}' > "$tmp_status"
    mv -f "$tmp_status" "$status_file"
    echo "SCHEDULED_BACKUP_OK archive=${archive_path} status=${status_file}"
    ;;
  *) usage >&2; exit 2 ;;
esac
