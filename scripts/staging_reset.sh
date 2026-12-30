#!/usr/bin/env bash
# Dynamically reset all Dokploy-deployed staging Compose stacks on ubuntu100 within <= 180s (R-002).
# Scales automatically across any number of onboarded M3 applications without hardcoded container lists.
# Usage: bash scripts/staging_reset.sh [--remote]
set -euo pipefail

RESET_SLA_SECONDS=180

if [ "${1:-}" = "--remote" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
  REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
  domain="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["shared"]["bao"]["internal_host"].split(".in.", 1)[1])' "$REPO_ROOT/names.json")"
  target="ubuntu100.in.${domain}"
  exec ssh -o BatchMode=yes -o ConnectTimeout=10 -o ForwardAgent=no -l zitian "$target" "bash -s" < "$0"
fi

if [ "$(hostname -s)" != "ubuntu100" ]; then
  echo "ERROR: staging_reset.sh refuses to run on host '$(hostname -s)' (must be ubuntu100)" >&2
  exit 1
fi

start_ts="$(date +%s)"
deadline=$((start_ts + RESET_SLA_SECONDS))

check_deadline() {
  local min_rem="$1"
  local phase="$2"
  local rem=$((deadline - $(date +%s)))
  if [ "$rem" -le "$min_rem" ]; then
    echo "ERROR: staging reset exceeded ${RESET_SLA_SECONDS}s budget before ${phase} (remaining=${rem}s)" >&2
    exit 1
  fi
}

rustfs_dirs=()
app_dirs=()
while IFS= read -r code_dir; do
  [ -n "$code_dir" ] || continue
  if ! sudo test -f "$code_dir/docker-compose.yml" && ! sudo test -f "$code_dir/compose.yaml"; then
    continue
  fi
  if sudo grep -q 'rustfs/rustfs' "$code_dir"/docker-compose.yml "$code_dir"/compose.yaml 2>/dev/null; then
    rustfs_dirs+=("$code_dir")
  else
    app_dirs+=("$code_dir")
  fi
done < <(sudo find /etc/dokploy/compose -mindepth 2 -maxdepth 2 -type d -name code 2>/dev/null | sort)

if [ "$(( ${#rustfs_dirs[@]} + ${#app_dirs[@]} ))" -eq 0 ]; then
  echo "ERROR: zero Dokploy staging Compose projects discovered under /etc/dokploy/compose" >&2
  exit 1
fi

check_deadline 15 "tearing down stacks"
echo "==> Tearing down staging app and object-store Compose projects"
for code_dir in "${app_dirs[@]}" "${rustfs_dirs[@]}"; do
  [ -n "$code_dir" ] || continue
  check_deadline 15 "tearing down ${code_dir}"
  rem_down=$((deadline - $(date +%s) - 10))
  (cd "$code_dir" && timeout "$rem_down" sudo docker compose down -v --remove-orphans >/dev/null)
done

check_deadline 30 "clearing staging bind-mounted state"
echo "==> Clearing /srv/infra3-staging and /srv/rustfs-staging bind-mounted state"
if [ -d /srv/infra3-staging ]; then
  shopt -s nullglob dotglob
  for app_root in /srv/infra3-staging/*; do
    [ -d "$app_root" ] || continue
    sudo find -H "$app_root" -mindepth 1 -maxdepth 1 ! -type d -exec rm -f {} +
    for sub in "$app_root"/*; do
      [ -d "$sub" ] || continue
      sudo find -H "$sub" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
    done
  done
  shopt -u nullglob dotglob
fi
if [ -d /srv/rustfs-staging ]; then
  sudo find /srv/rustfs-staging -mindepth 1 -maxdepth 1 -exec rm -rf {} +
  sudo chown 10001:10001 /srv/rustfs-staging
fi

bring_up_stack() {
  local code_dir="$1"
  local rem=$((deadline - $(date +%s)))
  if [ "$rem" -le 5 ]; then
    echo "ERROR: staging reset exceeded ${RESET_SLA_SECONDS}s budget before starting ${code_dir}" >&2
    exit 1
  fi
  (cd "$code_dir" && sudo docker compose up -d --wait --wait-timeout "$rem" >/dev/null)
}

echo "==> Starting staging RustFS object store first so s3-init jobs succeed"
for code_dir in "${rustfs_dirs[@]}"; do
  [ -n "$code_dir" ] || continue
  bring_up_stack "$code_dir"
done

echo "==> Starting all staging application stacks and waiting for healthchecks"
for code_dir in "${app_dirs[@]}"; do
  [ -n "$code_dir" ] || continue
  bring_up_stack "$code_dir"
done

elapsed=$(($(date +%s) - start_ts))
if [ "$elapsed" -gt "$RESET_SLA_SECONDS" ]; then
  echo "ERROR: staging reset exceeded ${RESET_SLA_SECONDS}s SLA (elapsed=${elapsed}s)" >&2
  exit 1
fi
echo "OK: staging reset complete on ubuntu100 in ${elapsed}s (<= ${RESET_SLA_SECONDS}s)"
