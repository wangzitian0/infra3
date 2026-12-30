#!/usr/bin/env bash
# Hardened pull-based ciphertext export for data00 (#361 Slice 3, #363).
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
      EXPORT_RUSTFS_MOUNT)
        [ -n "${EXPORT_RUSTFS_MOUNT:-}" ] || EXPORT_RUSTFS_MOUNT="$val"
        ;;
      EXPORT_S3_ENDPOINT)
        [ -n "${EXPORT_S3_ENDPOINT:-}" ] || EXPORT_S3_ENDPOINT="$val"
        ;;
      EXPORT_S3_REGION)
        [ -n "${EXPORT_S3_REGION:-}" ] || EXPORT_S3_REGION="$val"
        ;;
      RUSTFS_EXPORT_READONLY_AK)
        [ -n "${RUSTFS_EXPORT_READONLY_AK:-}" ] || RUSTFS_EXPORT_READONLY_AK="$val"
        ;;
      RUSTFS_EXPORT_READONLY_SK)
        [ -n "${RUSTFS_EXPORT_READONLY_SK:-}" ] || RUSTFS_EXPORT_READONLY_SK="$val"
        ;;
      EXPORT_STATE_FILE)
        [ -n "${EXPORT_STATE_FILE:-}" ] || EXPORT_STATE_FILE="$val"
        ;;
    esac
  done < "$file"
}

if [ -f "$ENV_FILE" ]; then
  load_env_file "$ENV_FILE"
fi

BACKUP_AGE_PUBKEY="${BACKUP_AGE_PUBKEY:-}"
RUSTFS_MOUNT="${EXPORT_RUSTFS_MOUNT:-/srv/rustfs}"
S3_ENDPOINT="${EXPORT_S3_ENDPOINT:-http://127.0.0.1:9000}"
S3_REGION="${EXPORT_S3_REGION:-us-east-1}"
STATE_FILE="${EXPORT_STATE_FILE:-/var/lib/infra3/export-last-counts.json}"

if [[ ! "$BACKUP_AGE_PUBKEY" =~ ^age1[0-9a-z]+$ ]]; then
  echo "ERROR: valid BACKUP_AGE_PUBKEY matching ^age1[0-9a-z]+\$ is required" >&2
  exit 1
fi

if [ -z "${RUSTFS_EXPORT_READONLY_AK:-}" ] || [ -z "${RUSTFS_EXPORT_READONLY_SK:-}" ]; then
  echo "ERROR: RUSTFS_EXPORT_READONLY_AK and RUSTFS_EXPORT_READONLY_SK are required" >&2
  exit 1
fi

for cmd in mountpoint rclone docker jq tar zstd age sha256sum; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required binary missing: ${cmd}" >&2
    exit 1
  fi
done

if ! mountpoint -q "$RUSTFS_MOUNT"; then
  echo "ERROR: RustFS path is not an active mountpoint: ${RUSTFS_MOUNT}" >&2
  exit 1
fi

if [ -f "$STATE_FILE" ]; then
  if ! jq -e 'type == "object"' "$STATE_FILE" >/dev/null 2>&1; then
    echo "ERROR: corrupt state file: ${STATE_FILE}" >&2
    exit 1
  fi
fi

rebuildable_reason() {
  case "$1" in
    op-postgres|analytics-postgres)
      printf '%s' "OpenPanel 15d analytics metadata cache (#363)"
      ;;
    op-ch|analytics-ch)
      printf '%s' "OpenPanel 15d rebuildable analytics events"
      ;;
    op-redis|analytics-redis)
      printf '%s' "OpenPanel ephemeral analytics queue/cache"
      ;;
    signoz-clickhouse|otlp-clickhouse|clickhouse)
      printf '%s' "SigNoz rebuildable telemetry store"
      ;;
    *)
      return 1
      ;;
  esac
}

umask 077
work="$(mktemp -d)"
chmod 0700 "$work"
tmp_state=""
cleanup() {
  if [ -n "$tmp_state" ] && [ -f "$tmp_state" ]; then
    rm -f "$tmp_state"
  fi
  rm -rf "$work"
}
trap cleanup EXIT

payload="$work/payload"
mkdir -p "$payload/buckets" "$payload/listings"

# Enforce explicit rebuildable allowlist for every running DB/store container on data00 (#282).
all_containers="$(docker ps --format '{{.Names}}')"
mapfile -t store_containers < <(printf '%s\n' "$all_containers" | grep -E 'postgres|clickhouse|op-ch|analytics-ch|redis' | grep -v 'vault-agent' | sort || true)

rebuildable_json='[]'
for cname in "${store_containers[@]}"; do
  [ -n "$cname" ] || continue
  if ! reason="$(rebuildable_reason "$cname")"; then
    echo "ERROR: unlisted DB/store container running on data00: ${cname}" >&2
    exit 1
  fi
  rebuildable_json="$(jq -c \
    --arg container "$cname" \
    --arg reason "$reason" \
    '. + [{container: $container, reason: $reason}]' \
    <<<"$rebuildable_json")"
done

export RCLONE_CONFIG_S3_TYPE="s3"
export RCLONE_CONFIG_S3_PROVIDER="Other"
export RCLONE_CONFIG_S3_ENV_AUTH="false"
export RCLONE_CONFIG_S3_ENDPOINT="$S3_ENDPOINT"
export RCLONE_CONFIG_S3_REGION="$S3_REGION"
export RCLONE_CONFIG_S3_ACCESS_KEY_ID="$RUSTFS_EXPORT_READONLY_AK"
export RCLONE_CONFIG_S3_SECRET_ACCESS_KEY="$RUSTFS_EXPORT_READONLY_SK"
export RCLONE_CONFIG_S3_NO_CHECK_BUCKET="true"
export RCLONE_CONFIG_S3_FORCE_PATH_STYLE="true"

buckets_raw="$(rclone lsd :s3:)"
mapfile -t buckets < <(printf '%s\n' "$buckets_raw" | awk 'NF > 0 { print $NF }' | sort -u)

buckets_json='{}'
object_counts_json='{}'
state_buckets_json='{}'

for bucket in "${buckets[@]}"; do
  [ -n "$bucket" ] || continue
  if [[ ! "$bucket" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]]; then
    echo "ERROR: invalid bucket name: ${bucket}" >&2
    exit 1
  fi

  listing_file="$payload/listings/${bucket}.json"
  rclone lsjson -R --hash --files-only ":s3:${bucket}" > "$listing_file"
  if ! jq -e 'type == "array"' "$listing_file" >/dev/null 2>&1; then
    echo "ERROR: invalid lsjson output for bucket ${bucket}" >&2
    exit 1
  fi

  obj_count="$(jq 'length' "$listing_file")"
  total_bytes="$(jq '[.[].Size // 0] | add // 0' "$listing_file")"
  listing_sha256="$(sha256sum "$listing_file" | awk '{print $1}')"

  if [ -f "$STATE_FILE" ]; then
    prev_count="$(jq -r --arg b "$bucket" '.buckets[$b].object_count // 0' "$STATE_FILE")"
    if [ "$prev_count" -gt 0 ] && [ "$obj_count" -eq 0 ]; then
      echo "ERROR: bucket ${bucket} dropped from ${prev_count} objects to 0" >&2
      exit 1
    fi
  fi

  mkdir -p "$payload/buckets/${bucket}"
  rclone copy --immutable ":s3:${bucket}" "$payload/buckets/${bucket}" >/dev/null

  buckets_json="$(jq -c \
    --arg b "$bucket" \
    --argjson count "$obj_count" \
    --argjson bytes "$total_bytes" \
    --arg sha "$listing_sha256" \
    '. + {($b): {object_count: $count, bytes: $bytes, listing_sha256: $sha}}' \
    <<<"$buckets_json")"
  object_counts_json="$(jq -c \
    --arg b "$bucket" \
    --argjson count "$obj_count" \
    '. + {($b): $count}' \
    <<<"$object_counts_json")"
  state_buckets_json="$(jq -c \
    --arg b "$bucket" \
    --argjson count "$obj_count" \
    '. + {($b): {object_count: $count}}' \
    <<<"$state_buckets_json")"
done

# Fail closed if any previously non-empty bucket vanished from bucket listing.
if [ -f "$STATE_FILE" ]; then
  while IFS=$'\t' read -r prev_bucket prev_count; do
    [ -n "$prev_bucket" ] || continue
    if [ "$prev_count" -gt 0 ] && ! jq -e --arg b "$prev_bucket" 'has($b)' <<<"$object_counts_json" >/dev/null; then
      echo "ERROR: previously non-empty bucket ${prev_bucket} (${prev_count} objects) is missing" >&2
      exit 1
    fi
  done < <(jq -r '(.buckets // {}) | to_entries[] | "\(.key)\t\(.value.object_count // 0)"' "$STATE_FILE")
fi

timestamp_utc="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
jq -n \
  --arg host "data00" \
  --arg ts "$timestamp_utc" \
  --argjson buckets "$buckets_json" \
  --argjson counts "$object_counts_json" \
  --argjson excluded "$rebuildable_json" \
  '{
    host: $host,
    timestamp_utc: $ts,
    buckets: $buckets,
    object_counts: $counts,
    rebuildable_excluded: $excluded
  }' > "$payload/manifest.json"

state_dir="$(dirname "$STATE_FILE")"
mkdir -p "$state_dir"
tmp_state="$(mktemp "${state_dir}/.export-last-counts.XXXXXX")"
jq -n \
  --arg ts "$timestamp_utc" \
  --argjson buckets "$state_buckets_json" \
  '{
    updated_at_utc: $ts,
    buckets: $buckets
  }' > "$tmp_state"
chmod 0600 "$tmp_state"
mv -f "$tmp_state" "$STATE_FILE"
tmp_state=""

tar -cf - -C "$payload" . | zstd -q -c | age -r "$BACKUP_AGE_PUBKEY"
