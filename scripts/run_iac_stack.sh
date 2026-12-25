#!/bin/bash
# Safe OpenTofu wrapper for Infra3 CI and operator runs across stacks/10-base and stacks/15-secrets.
# Supports optional local cloudflared access tcp forwarding for the Dokploy provider (which lacks native CF headers).
# Usage: bash scripts/run_iac_stack.sh <fmt-check|validate-all|plan-summary|apply> [stack_dir]
set -euo pipefail
set +x

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

CMD="${1:-}"
STACK_REL="${2:-}"

cf_pid=""
tmp_dir=""
cleanup() {
  if [ -n "$cf_pid" ] && kill -0 "$cf_pid" 2>/dev/null; then
    kill "$cf_pid" 2>/dev/null || true
    wait "$cf_pid" 2>/dev/null || true
  fi
  if [ -n "$tmp_dir" ] && [ -d "$tmp_dir" ]; then
    rm -rf "$tmp_dir"
  fi
}
trap cleanup EXIT

start_dokploy_tcp_tunnel() {
  if [ -z "${DOKPLOY_TCP_HOSTNAME:-}" ]; then
    return 0
  fi
  command -v cloudflared >/dev/null 2>&1 || { echo "ERROR: cloudflared CLI missing" >&2; exit 1; }
  local local_port="${DOKPLOY_LOCAL_PORT:-13000}"
  cloudflared access tcp \
    --hostname "$DOKPLOY_TCP_HOSTNAME" \
    --url "127.0.0.1:${local_port}" \
    --id "${CF_ACCESS_CLIENT_ID:-}" \
    --secret "${CF_ACCESS_CLIENT_SECRET:-}" >/dev/null 2>&1 &
  cf_pid=$!
  for _ in $(seq 1 30); do
    if python3 -c "import socket,sys; s=socket.create_connection(('127.0.0.1', int(sys.argv[1])), 1); s.close()" "$local_port" 2>/dev/null; then
      export DOKPLOY_URL="http://127.0.0.1:${local_port}"
      return 0
    fi
    sleep 0.5
  done
  echo "ERROR: cloudflared access tcp failed to open 127.0.0.1:${local_port}" >&2
  exit 1
}

case "$CMD" in
  fmt-check)
    exec tofu fmt -check -recursive "$REPO_ROOT/modules" "$REPO_ROOT/stacks"
    ;;
  validate-all)
    tmp_dir="$(mktemp -d)"
    chmod 700 "$tmp_dir"
    mapfile -t stack_dirs < <(
      find "$REPO_ROOT/stacks" -not -path '*/.terraform/*' -name '*.tf' -printf '%h\n' | sort -u
    )
    if [ "${#stack_dirs[@]}" -eq 0 ]; then
      echo "ERROR: no OpenTofu stack directories found under stacks/" >&2
      exit 1
    fi
    for dir in "${stack_dirs[@]}"; do
      rel="${dir#"$REPO_ROOT/"}"
      data_dir="$tmp_dir/${rel//\//_}"
      mkdir -p "$data_dir"
      echo "==> validating $rel"
      TF_DATA_DIR="$data_dir" tofu -chdir="$dir" init -backend=false -input=false -no-color >/dev/null
      TF_DATA_DIR="$data_dir" tofu -chdir="$dir" validate -no-color
    done
    ;;
  plan-summary)
    [ -n "$STACK_REL" ] || { echo "ERROR: plan-summary requires <stack_dir>" >&2; exit 2; }
    start_dokploy_tcp_tunnel
    tmp_dir="$(mktemp -d)"
    chmod 700 "$tmp_dir"
    tofu -chdir="$REPO_ROOT/$STACK_REL" init -input=false -no-color >/dev/null
    tofu -chdir="$REPO_ROOT/$STACK_REL" plan -input=false -no-color -out="$tmp_dir/tfplan" >/dev/null
    tofu -chdir="$REPO_ROOT/$STACK_REL" show -json "$tmp_dir/tfplan" | jq -r '
      (.resource_changes // []) as $rc
      | "SUMMARY: create=\([$rc[] | select(.change.actions == ["create"])] | length)"
        + " update=\([$rc[] | select(.change.actions == ["update"])] | length)"
        + " replace=\([$rc[] | select(.change.actions == ["delete","create"] or .change.actions == ["create","delete"])] | length)"
        + " delete=\([$rc[] | select(.change.actions == ["delete"])] | length)"
        + " noop=\([$rc[] | select(.change.actions == ["no-op"])] | length)",
        ($rc[]
          | select(.change.actions != ["no-op"])
          | "  \(.change.actions | join(",")) \(.address)")
    '
    ;;
  apply)
    [ -n "$STACK_REL" ] || { echo "ERROR: apply requires <stack_dir>" >&2; exit 2; }
    start_dokploy_tcp_tunnel
    tofu -chdir="$REPO_ROOT/$STACK_REL" init -input=false -no-color >/dev/null
    tofu -chdir="$REPO_ROOT/$STACK_REL" apply -input=false -no-color -auto-approve
    ;;
  *)
    echo "Usage: bash scripts/run_iac_stack.sh <fmt-check|validate-all|plan-summary|apply> [stack_dir]" >&2
    exit 2
    ;;
esac
