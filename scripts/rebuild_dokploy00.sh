#!/usr/bin/env bash
# 3-phase idempotent cold-rebuild CLI for dokploy00 (#298 Slice 1).
# Run from ops00. Uses named OWNER: remote for R2 reads.
set -euo pipefail

DRY_RUN=0
SNAPSHOT_ID="latest"
COMPROMISED_AI=0
RECREATE_VM=""
OWNER_BUCKET="${OWNER_R2_BUCKET:-infra3-owner-backups}"
DOKPLOY_HOST="${DOKPLOY_HOST:-dokploy00}"
AGE_IDENTITY="${AGE_IDENTITY:-/root/.config/age/offline.key}"
WORKER_HOSTS="${WORKER_HOSTS:-data00 prod00 ubuntu100}"
GH_REPO="${GH_REPO:-wangzitian0/infra3}"

usage() {
  echo "Usage: $0 [--dry-run] [--snapshot-id <id|latest>] [--compromised-ai] [--recreate-vm <vmid>]" >&2
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --snapshot-id) [ "$#" -ge 2 ] || usage; SNAPSHOT_ID="$2"; shift 2 ;;
    --compromised-ai) COMPROMISED_AI=1; shift ;;
    --recreate-vm) [ "$#" -ge 2 ] || usage; RECREATE_VM="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "ERROR: unknown option: $1" >&2; usage ;;
  esac
done

run_cmd() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf 'DRY-RUN: %s\n' "$*"
  else
    "$@"
  fi
}

step() {
  printf '%s\n' "$1"
}

step "=== Phase 1: Foundation & .tfstate recovery ==="
run_cmd rclone copy "OWNER:${OWNER_BUCKET}/tfstate/" "/tmp/dokploy00-tfstate/"
step "fallback: if OWNER: lacks tfstate, extract tfstate/ from latest gdrive:keep/ package"
if [ -n "$RECREATE_VM" ]; then
  run_cmd ssh root@pve "qm set ${RECREATE_VM} --protection 0 && qm destroy ${RECREATE_VM}"
fi
run_cmd tofu -chdir=stacks/00-foundation apply -input=false
if [ -n "$RECREATE_VM" ]; then
  run_cmd ssh root@pve "qm set ${RECREATE_VM} --startup order=2,up=30"
fi
run_cmd scp -p "${OP_TOKEN_SRC:-/etc/openbao/op-service-account.token}" "root@${DOKPLOY_HOST}:/etc/openbao/op-service-account.token"
run_cmd ssh "root@${DOKPLOY_HOST}" "chmod 0600 /etc/openbao/op-service-account.token"

step "=== Phase 2: 4-step OpenBao Raft snapshot restore (snapshot=${SNAPSHOT_ID}) ==="
run_cmd rclone copyto "OWNER:${OWNER_BUCKET}/openbao/${SNAPSHOT_ID}" "/tmp/openbao-snap.age"
step "fallback: if OWNER: lacks openbao/${SNAPSHOT_ID}, extract openbao/ from latest gdrive:keep/ package"
run_cmd age -d -i "$AGE_IDENTITY" -o "/tmp/openbao-snap.raft" "/tmp/openbao-snap.age"
run_cmd scp "/tmp/openbao-snap.raft" "root@${DOKPLOY_HOST}:/tmp/openbao-snap.raft"
# Step 2a: stop/mask auto-unseal; Step 2b: throwaway 1-share init & unseal;
# Step 2c: raft snapshot restore -force & restart; Step 2d: discard throwaway creds, unmask, verify sealed=false.
run_cmd ssh "root@${DOKPLOY_HOST}" "systemctl stop infra3-openbao-unseal.service && systemctl mask infra3-openbao-unseal.service"
run_cmd ssh "root@${DOKPLOY_HOST}" "bao operator init -key-shares=1 -key-threshold=1 -format=json > /run/throwaway-init.json && chmod 0600 /run/throwaway-init.json"
run_cmd ssh "root@${DOKPLOY_HOST}" "bao operator unseal \"\$(jq -r .unseal_keys_b64[0] /run/throwaway-init.json)\""
run_cmd ssh "root@${DOKPLOY_HOST}" "VAULT_TOKEN=\"\$(jq -r .root_token /run/throwaway-init.json)\" bao operator raft snapshot restore -force /tmp/openbao-snap.raft"
run_cmd ssh "root@${DOKPLOY_HOST}" "systemctl restart openbao && shred -u /run/throwaway-init.json /tmp/openbao-snap.raft"
run_cmd ssh "root@${DOKPLOY_HOST}" "systemctl unmask infra3-openbao-unseal.service && systemctl start infra3-openbao-unseal.service"
run_cmd ssh "root@${DOKPLOY_HOST}" "bao status -format=json | jq -e '.sealed == false'"
if [ "$COMPROMISED_AI" -eq 1 ]; then
  step "compromised-ai rotation: run bao operator generate-root and bao operator rekey with offline quorum"
  run_cmd ssh "root@${DOKPLOY_HOST}" "bao operator generate-root -init && bao operator rekey -init"
fi

step "=== Phase 3: Control-plane reconciliation ==="
for env_name in production production-plan staging; do
  run_cmd gh secret set DOKPLOY_API_KEY --env "$env_name" --repo "$GH_REPO"
done
run_cmd tofu -chdir=stacks/15-secrets/prod apply -input=false
for host in $WORKER_HOSTS; do
  run_cmd scp "${DOKPLOY_DEPLOY_PUB:-/etc/infra3/dokploy_deploy.pub}" "root@${host}:/etc/infra3/dokploy_deploy.pub"
  # Clear stale static container_name shells only; never touch /srv data volumes.
  run_cmd ssh "root@${host}" "rm -rf /etc/dokploy/compose/* && systemctl reload ssh || true"
done
step "reconcile step 1: apply stacks/10-base/nodes with confirm_destroy_targets=false"
run_cmd tofu -chdir=stacks/10-base/nodes apply -input=false -var="confirm_destroy_targets=false"
step "reconcile step 2: review plan, then apply stacks/10-base/nodes with confirm_destroy_targets=true"
run_cmd tofu -chdir=stacks/10-base/nodes apply -input=false -var="confirm_destroy_targets=true"
