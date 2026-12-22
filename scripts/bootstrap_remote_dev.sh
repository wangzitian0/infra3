#!/bin/bash
# Idempotent user-level bootstrap for the ubuntu102 remote development host.
# Usage: bash scripts/bootstrap_remote_dev.sh [--dry-run] [--with-apps]
set -euo pipefail

DRY_RUN=0
WITH_APPS=0
DEV_ENV_URL="${INFRA3_DEV_ENV_URL:-https://github.com/wangzitian0/dev_env.git}"
INFRA3_URL="${INFRA3_REPO_URL:-https://github.com/wangzitian0/infra3.git}"
WS_ROOT="${INFRA3_WS_ROOT:-$HOME/zitian}"
DEV_ENV_DIR="$HOME/dev_env"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --with-apps) WITH_APPS=1 ;;
    *) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

run_cmd() {
  if [ "$DRY_RUN" = "1" ]; then
    printf '[dry-run]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

if [ ! -d "$DEV_ENV_DIR/.git" ]; then
  run_cmd git clone "$DEV_ENV_URL" "$DEV_ENV_DIR"
fi

if [ "$DRY_RUN" = "1" ]; then
  printf '[dry-run] DEV_ENV_RELEASE="$(git -C %q rev-parse HEAD)" %q\n' "$DEV_ENV_DIR" "$DEV_ENV_DIR/init.sh"
else
  head_sha="$(git -C "$DEV_ENV_DIR" rev-parse HEAD)"
  DEV_ENV_RELEASE="$head_sha" "$DEV_ENV_DIR/init.sh"
fi

run_cmd mkdir -p "$WS_ROOT/.ws/secrets"
run_cmd chmod 700 "$WS_ROOT/.ws/secrets"
run_cmd ln -sfn "$DEV_ENV_DIR/workspace-iac/workspaces/zitian/config.yml" "$WS_ROOT/.ws/config.yml"

if [ ! -d "$WS_ROOT/infra3/.git" ]; then
  run_cmd git clone "$INFRA3_URL" "$WS_ROOT/infra3"
fi

if [ "$WITH_APPS" = "1" ]; then
  for repo in infra2-sdk finance_report truealpha; do
    if [ ! -d "$WS_ROOT/${repo}/.git" ]; then
      run_cmd git clone "https://github.com/wangzitian0/${repo}.git" "$WS_ROOT/${repo}"
    fi
  done
  if [ ! -d "$WS_ROOT/dev_env_dev/.git" ]; then
    run_cmd git clone "$DEV_ENV_URL" "$WS_ROOT/dev_env_dev"
  fi
fi

export PATH="$HOME/.local/bin:$PATH"
token_file="$WS_ROOT/.ws/secrets/op-service-account.token"
if [ -f "$token_file" ]; then
  run_cmd chmod 600 "$token_file"
  run_cmd ws-apply "$WS_ROOT"
  run_cmd direnv allow "$WS_ROOT"
  run_cmd direnv allow "$WS_ROOT/infra3"
  run_cmd ws-doctor --workspace "$WS_ROOT"
else
  cat <<'EOF'
NEXT: Pipe the zitian agent-vault 1Password service account token from your laptop (do not paste into chat or shell history):
  ssh ubuntu102 'umask 077 && cat > ~/zitian/.ws/secrets/op-service-account.token' < ~/zitian/.ws/secrets/op-service-account.token
Then re-run:
  bash ~/zitian/infra3/scripts/bootstrap_remote_dev.sh
EOF
fi
