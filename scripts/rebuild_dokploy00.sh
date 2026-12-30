#!/usr/bin/env bash
# 3-phase idempotent cold-rebuild CLI for dokploy00 (#298 Slice 1).
# Run from ops00. Uses named OWNER: remote for R2 reads.
set -euo pipefail
umask 077

DRY_RUN=0 SNAPSHOT_ID="latest" COMPROMISED_AI=0 RECREATE_VM=""
OWNER_BUCKET="${OWNER_R2_BUCKET:-infra3-owner-backups}"
DOKPLOY_HOST="${DOKPLOY_HOST:-dokploy00}"
AGE_IDENTITY="${AGE_IDENTITY:-/root/.config/age/offline.key}"
WORKER_HOSTS="${WORKER_HOSTS:-data00 prod00 ubuntu100}"
GH_REPO="${GH_REPO:-wangzitian0/infra3}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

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

if [ -n "$RECREATE_VM" ] && ! [[ "$RECREATE_VM" =~ ^[0-9]+$ ]]; then
  echo "ERROR: --recreate-vm must be a numeric VMID" >&2; exit 2
fi
if [ -n "$RECREATE_VM" ] && [ "$DRY_RUN" -eq 0 ] && [ "${CONFIRM_DESTROY:-0}" != "1" ]; then
  echo "ERROR: set CONFIRM_DESTROY=1 to allow destructive qm destroy of VMID ${RECREATE_VM}" >&2; exit 2
fi

run_cmd() {
  if [ "$DRY_RUN" -eq 1 ]; then printf 'DRY-RUN: %s\n' "$*"; else "$@"; fi
}
step() { printf '%s\n' "$1"; }

step "=== Phase 1: Foundation & .tfstate recovery ==="
run_cmd rclone copy "OWNER:${OWNER_BUCKET}/tfstate/" "${WORK}/tfstate/"
step "fallback: if OWNER: lacks tfstate, extract tfstate/ from latest gdrive:keep/ package"
if [ -n "$RECREATE_VM" ]; then
  run_cmd ssh root@pve "qm set ${RECREATE_VM} --protection 0 && qm destroy ${RECREATE_VM}"
fi
run_cmd tofu -chdir=stacks/00-foundation apply -input=false
if [ -n "$RECREATE_VM" ]; then
  run_cmd ssh root@pve "qm set ${RECREATE_VM} --startup order=2,up=30"
fi
run_cmd ssh "root@${DOKPLOY_HOST}" "mkdir -p -m 0700 /etc/openbao"
run_cmd scp "${OP_TOKEN_SRC:-/etc/openbao/op-service-account.token}" "root@${DOKPLOY_HOST}:/etc/openbao/op-service-account.token"
run_cmd ssh "root@${DOKPLOY_HOST}" "chmod 0600 /etc/openbao/op-service-account.token"

step "=== Phase 2: 4-step OpenBao Raft snapshot restore (snapshot=${SNAPSHOT_ID}) ==="
if [ "$SNAPSHOT_ID" = "latest" ] && [ "$DRY_RUN" -eq 0 ]; then
  SNAPSHOT_ID="$(rclone lsf --files-only "OWNER:${OWNER_BUCKET}/openbao/" | sort | tail -n1)"
  [ -n "$SNAPSHOT_ID" ] || { echo "ERROR: no snapshot found in OWNER:${OWNER_BUCKET}/openbao/" >&2; exit 1; }
fi
run_cmd rclone copyto "OWNER:${OWNER_BUCKET}/openbao/${SNAPSHOT_ID}" "${WORK}/openbao-snap.age"
step "fallback: if OWNER: lacks openbao/${SNAPSHOT_ID}, extract openbao/ from latest gdrive:keep/ package"
run_cmd age -d -i "$AGE_IDENTITY" -o "${WORK}/openbao-snap.raft" "${WORK}/openbao-snap.age"
run_cmd scp "${WORK}/openbao-snap.raft" "root@${DOKPLOY_HOST}:/tmp/openbao-snap.raft"
# Step 2a: stop/mask auto-unseal; Step 2b: throwaway 1-share init & unseal;
# Step 2c: raft snapshot restore -force & restart; Step 2d: discard throwaway creds, unmask, verify sealed=false.
run_cmd ssh "root@${DOKPLOY_HOST}" "set -euo pipefail; umask 077; trap 'shred -u /run/throwaway-init.json /tmp/openbao-snap.raft 2>/dev/null || rm -f /run/throwaway-init.json /tmp/openbao-snap.raft; systemctl unmask infra3-openbao-unseal.service 2>/dev/null || true' EXIT; systemctl stop infra3-openbao-unseal.service && systemctl mask infra3-openbao-unseal.service; bao operator init -key-shares=1 -key-threshold=1 -format=json > /run/throwaway-init.json; jq -r .unseal_keys_b64[0] /run/throwaway-init.json | bao operator unseal -; VAULT_TOKEN=\"\$(jq -r .root_token /run/throwaway-init.json)\" bao operator raft snapshot restore -force /tmp/openbao-snap.raft; systemctl restart openbao"
run_cmd ssh "root@${DOKPLOY_HOST}" "systemctl unmask infra3-openbao-unseal.service && systemctl start infra3-openbao-unseal.service && for _ in \$(seq 1 15); do bao status -format=json | jq -e '.sealed == false' >/dev/null && exit 0; sleep 2; done; exit 1"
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
  run_cmd ssh "root@${host}" "rm -rf /etc/dokploy/compose/* && systemctl reload ssh"
done
step "reconcile step 1: apply stacks/10-base/nodes with confirm_destroy_targets=false"
run_cmd tofu -chdir=stacks/10-base/nodes apply -input=false -var="confirm_destroy_targets=false"
step "reconcile step 2: review plan, then apply stacks/10-base/nodes with confirm_destroy_targets=true"
run_cmd tofu -chdir=stacks/10-base/nodes apply -input=false -var="confirm_destroy_targets=true"
