#!/usr/bin/env bash
# OpenBao Raft migration guard and encrypted snapshot backup to owner R2 (#296, #299).
set -euo pipefail

MAX_SKIP_AGE_SEC=79200
DEFAULT_MAX_SNAP_BYTES=1048576
WORK_DIR=""

usage() {
  cat <<'EOF'
Usage:
  openbao_raft_snapshot.sh guard-migration --old-dir <path> --raft-dir <path>
  openbao_raft_snapshot.sh run [--force]
EOF
}

check_forbidden_env_and_file() {
  local env_file="$1" key val
  while IFS= read -r key; do
    case "$key" in
      AGE_IDENTITY|AGE_SECRET_KEY|*DRIVE_TOKEN*|*GDRIVE*)
        echo "ERROR: forbidden credential variable in environment: ${key}" >&2
        exit 1
        ;;
    esac
    val="${!key:-}"
    if [[ "$val" == *"AGE-SECRET-KEY-"* ]]; then
      echo "ERROR: forbidden age private key value in environment variable: ${key}" >&2
      exit 1
    fi
  done < <(compgen -e)

  if [ -n "$env_file" ] && [ -f "$env_file" ]; then
    if grep -Eq 'AGE-SECRET-KEY-|(^[[:space:]]*(export[[:space:]]+)?(AGE_IDENTITY|AGE_SECRET_KEY|[A-Za-z0-9_]*(DRIVE_TOKEN|GDRIVE)[A-Za-z0-9_]*)=)' "$env_file"; then
      echo "ERROR: forbidden age private key or Drive credential in ${env_file}" >&2
      exit 1
    fi
  fi
}

has_entries() {
  local dir="$1"
  [ -d "$dir" ] && [ -n "$(find -- "$dir" -mindepth 1 -print -quit)" ]
}

cmd_guard_migration() {
  local old_dir="" raft_dir=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --old-dir)
        [ "$#" -ge 2 ] || { echo "ERROR: --old-dir requires a value" >&2; exit 2; }
        old_dir="$2"; shift 2
        ;;
      --raft-dir)
        [ "$#" -ge 2 ] || { echo "ERROR: --raft-dir requires a value" >&2; exit 2; }
        raft_dir="$2"; shift 2
        ;;
      *)
        echo "ERROR: unknown option: $1" >&2; exit 2
        ;;
    esac
  done
  { [ -n "$old_dir" ] && [ -n "$raft_dir" ]; } || { echo "ERROR: --old-dir and --raft-dir are required" >&2; exit 2; }

  if ! has_entries "$old_dir"; then
    exit 0
  fi
  if [ -f "${raft_dir}/vault.db" ] || [ -f "${raft_dir}/raft/raft.db" ] || has_entries "$raft_dir"; then
    exit 0
  fi
  echo "ERROR: refusing migration because old data dir ${old_dir} is non-empty while raft dir ${raft_dir} is missing or empty" >&2
  exit 1
}

bao_list_keys() {
  local path="$1" out="" err_file rc=0
  err_file="$(mktemp)"
  out="$(bao list -format=json "$path" 2>"$err_file")" || rc=$?
  if [ "$rc" -ne 0 ]; then
    if [ "$rc" -eq 2 ] && grep -qi 'no value found' "$err_file"; then
      rm -f "$err_file"
      printf '[]'
      return 0
    fi
    cat "$err_file" >&2
    rm -f "$err_file"
    return "$rc"
  fi
  rm -f "$err_file"
  [ -n "$out" ] && printf '%s' "$out" || printf '[]'
}

collect_kv_metadata_lines() {
  local prefix="$1" list_json key full meta_json ver updated
  if [ -z "$prefix" ]; then
    list_json="$(bao_list_keys "kv/metadata")"
  else
    list_json="$(bao_list_keys "kv/metadata/${prefix}")"
  fi
  while IFS= read -r key; do
    [ -n "$key" ] || continue
    full="${prefix}${key}"
    if [[ "$key" == */ ]]; then
      collect_kv_metadata_lines "$full"
    else
      meta_json="$(bao read -format=json "kv/metadata/${full}")"
      ver="$(jq -r '.data.current_version // ""' <<<"$meta_json")"
      updated="$(jq -r '.data.updated_time // ""' <<<"$meta_json")"
      printf 'kv %s current_version=%s updated_time=%s\n' "$full" "$ver" "$updated"
    fi
  done < <(jq -r 'if type == "array" then .[] else (.data.keys // [])[] end' <<<"$list_json")
}

compute_metadata_digest() {
  local addr="$1" token="$2" lines_file pol_json pol_name pol_rules pol_hash
  lines_file="$(mktemp)"
  if ! (
    export VAULT_ADDR="$addr"
    export VAULT_TOKEN="$token"
    collect_kv_metadata_lines ""
    pol_json="$(bao_list_keys "sys/policies/acl")"
    while IFS= read -r pol_name; do
      [ -n "$pol_name" ] || continue
      pol_rules="$(bao read -format=json "sys/policies/acl/${pol_name}" | jq -r '.data.policy // .data.rules // ""')"
      pol_hash="$(printf '%s' "$pol_rules" | sha256sum | awk '{print $1}')"
      printf 'acl %s sha256=%s\n' "$pol_name" "$pol_hash"
    done < <(jq -r 'if type == "array" then .[] else (.data.keys // [])[] end' <<<"$pol_json")
  ) > "$lines_file"; then
    rm -f "$lines_file"
    return 1
  fi
  LC_ALL=C sort "$lines_file" | sha256sum | awk '{print $1}'
  rm -f "$lines_file"
}

cmd_run() {
  local force=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --force) force=1; shift ;;
      *) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
    esac
  done

  local openbao_addr="${OPENBAO_ADDR:-http://127.0.0.1:8200}"
  local trigger_token_file="${TRIGGER_TOKEN_FILE:-/run/infra3/openbao-trigger.token}"
  local snapshot_token_file="${SNAPSHOT_TOKEN_FILE:-/run/infra3/openbao-snapshot.token}"
  local snapshot_env_file="${SNAPSHOT_ENV_FILE:-/run/infra3/openbao-snapshot.env}"
  local state_dir="${STATE_DIR:-/var/lib/infra3}"
  local run_dir="${RUN_DIR:-/run/infra3}"
  local max_snap_bytes="${OPENBAO_MAX_SNAP_BYTES:-$DEFAULT_MAX_SNAP_BYTES}"

  check_forbidden_env_and_file "$snapshot_env_file"
  if [ -f "$snapshot_env_file" ]; then
    set -a
    # shellcheck source=/dev/null
    . "$snapshot_env_file"
    set +a
    check_forbidden_env_and_file ""
  fi

  local bin
  for bin in bao jq tar sha256sum age rclone; do
    command -v "$bin" >/dev/null 2>&1 || { echo "ERROR: required binary missing: ${bin}" >&2; exit 1; }
  done

  local var
  for var in BACKUP_AGE_PUBKEY OWNER_R2_BUCKET OWNER_R2_S3_ENDPOINT OWNER_R2_ACCESS_KEY OWNER_R2_SECRET_KEY; do
    if [ -z "${!var:-}" ]; then
      echo "ERROR: required variable missing: ${var}" >&2
      exit 1
    fi
  done
  if ! [[ "$BACKUP_AGE_PUBKEY" =~ ^age1[0-9a-z]+$ ]]; then
    echo "ERROR: BACKUP_AGE_PUBKEY must match ^age1[0-9a-z]+$" >&2
    exit 1
  fi

  [ -s "$trigger_token_file" ] || { echo "ERROR: trigger token file missing or empty: ${trigger_token_file}" >&2; exit 1; }
  [ -s "$snapshot_token_file" ] || { echo "ERROR: snapshot token file missing or empty: ${snapshot_token_file}" >&2; exit 1; }
  local trigger_token snapshot_token
  trigger_token="$(tr -d '\r\n' < "$trigger_token_file")"
  snapshot_token="$(tr -d '\r\n' < "$snapshot_token_file")"
  { [ -n "$trigger_token" ] && [ -n "$snapshot_token" ]; } || { echo "ERROR: token file contains only whitespace" >&2; exit 1; }

  local digest digest_file status_file now_unix prev_digest last_ts age_sec
  digest="$(compute_metadata_digest "$openbao_addr" "$trigger_token")"
  digest_file="${state_dir}/openbao-kv-digest.sha256"
  status_file="${state_dir}/backup-status.json"
  now_unix="$(date +%s)"

  if [ "$force" -eq 0 ] && [ -s "$digest_file" ] && [ -s "$status_file" ]; then
    prev_digest="$(tr -d '[:space:]' < "$digest_file")"
    last_ts="$(jq -r 'if (.last_success_unix | type) == "number" then .last_success_unix else empty end' "$status_file" 2>/dev/null || true)"
    if [ -n "$last_ts" ] && [ "$prev_digest" = "$digest" ]; then
      age_sec=$((now_unix - last_ts))
      if [ "$age_sec" -ge 0 ] && [ "$age_sec" -lt "$MAX_SKIP_AGE_SEC" ]; then
        echo "SKIP_UNCHANGED digest=${digest} age_sec=${age_sec}"
        exit 0
      fi
    fi
  fi

  mkdir -p "$run_dir"
  WORK_DIR="$(mktemp -d "${run_dir}/snap-XXXXXX")"
  chmod 0700 "$WORK_DIR"
  trap 'if [ -n "${WORK_DIR:-}" ]; then rm -rf "$WORK_DIR"; fi' EXIT

  local raw_snap="${WORK_DIR}/raw.snap"
  VAULT_ADDR="$openbao_addr" VAULT_TOKEN="$snapshot_token" bao operator raft snapshot save "$raw_snap"
  [ -f "$raw_snap" ] || { echo "ERROR: snapshot file was not created" >&2; exit 1; }

  local raw_size
  raw_size="$(stat -c '%s' "$raw_snap")"
  if [ "$raw_size" -le 0 ] || [ "$raw_size" -ge "$max_snap_bytes" ]; then
    echo "ERROR: snapshot size ${raw_size} out of bounds (0 < size < ${max_snap_bytes})" >&2
    exit 1
  fi

  local unpack="${WORK_DIR}/unpack"
  mkdir -p "$unpack"
  tar -xzf "$raw_snap" -C "$unpack"
  local req_file
  for req_file in SHA256SUMS SHA256SUMS.sealed meta.json; do
    if [ ! -s "${unpack}/${req_file}" ]; then
      echo "ERROR: snapshot missing or empty ${req_file}" >&2
      exit 1
    fi
  done
  (cd "$unpack" && sha256sum -c SHA256SUMS >/dev/null)

  local raft_index
  raft_index="$(jq -er '(.Index // .index) | select((type == "number") and (. > 0))' "${unpack}/meta.json")"

  local ts enc_name enc_path local_size remote_key remote_target remote_size
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  enc_name="openbao-${ts}.snap.age"
  enc_path="${WORK_DIR}/${enc_name}"
  age -r "$BACKUP_AGE_PUBKEY" -o "$enc_path" "$raw_snap"
  [ -s "$enc_path" ] || { echo "ERROR: age encryption produced empty archive" >&2; exit 1; }
  local_size="$(stat -c '%s' "$enc_path")"

  remote_key="openbao/${enc_name}"
  remote_target=":s3:${OWNER_R2_BUCKET}/${remote_key}"
  export RCLONE_CONFIG_S3_TYPE=s3
  export RCLONE_CONFIG_S3_PROVIDER=Cloudflare
  export RCLONE_CONFIG_S3_ENDPOINT="$OWNER_R2_S3_ENDPOINT"
  export RCLONE_CONFIG_S3_ACCESS_KEY_ID="$OWNER_R2_ACCESS_KEY"
  export RCLONE_CONFIG_S3_SECRET_ACCESS_KEY="$OWNER_R2_SECRET_KEY"
  export RCLONE_CONFIG_S3_NO_CHECK_BUCKET=true
  export RCLONE_S3_PROVIDER=Cloudflare
  export RCLONE_S3_ENDPOINT="$OWNER_R2_S3_ENDPOINT"
  export RCLONE_S3_ACCESS_KEY_ID="$OWNER_R2_ACCESS_KEY"
  export RCLONE_S3_SECRET_ACCESS_KEY="$OWNER_R2_SECRET_KEY"
  export RCLONE_S3_NO_CHECK_BUCKET=true

  rclone copyto --immutable "$enc_path" "$remote_target"
  remote_size="$(rclone lsjson "$remote_target" | jq -er 'select(type == "array" and length == 1) | .[0].Size | numbers')"
  if [ "$remote_size" -le 0 ] || [ "$remote_size" -ne "$local_size" ]; then
    echo "ERROR: remote size verification failed for ${remote_key}: remote=${remote_size} local=${local_size}" >&2
    exit 1
  fi

  mkdir -p "$state_dir"
  local tmp_digest="${digest_file}.tmp.$$" tmp_status="${status_file}.tmp.$$"
  printf '%s\n' "$digest" > "$tmp_digest"
  mv -f "$tmp_digest" "$digest_file"
  jq -nS --argjson ts "$now_unix" --arg a "$remote_key" --argjson idx "$raft_index" \
    '{last_success_unix:$ts,archive:$a,raft_index:$idx}' > "$tmp_status"
  mv -f "$tmp_status" "$status_file"
  echo "SNAPSHOT_OK archive=${remote_key} size=${local_size} raft_index=${raft_index}"
}

cmd="${1:-}"
[ -n "$cmd" ] || { usage >&2; exit 2; }
shift

case "$cmd" in
  guard-migration) cmd_guard_migration "$@" ;;
  run) cmd_run "$@" ;;
  *) usage >&2; exit 2 ;;
esac
