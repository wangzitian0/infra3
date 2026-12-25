#!/bin/bash
# Lightweight user-level bootstrap for the disposable ubuntu102 bot_os sandbox.
# Zero privileged vault or operator-workspace references; verifies token sees ONLY OP_VAULT_BOT_NAME.
# Usage: bash scripts/bootstrap_bot_os.sh [--dry-run] [--expected-vault <name>] [--workspace <dir>] [--skip-clone]
set -euo pipefail

DRY_RUN=0
SKIP_CLONE=0
EXPECTED_VAULT="${OP_VAULT_BOT_NAME:-}"
BOT_WS_ROOT="${INFRA3_BOT_WS_ROOT:-$HOME/bot_workspace}"
INFRA3_URL="${INFRA3_REPO_URL:-https://github.com/wangzitian0/infra3.git}"
BOT_CFG_DIR="$HOME/.config/bot_os"
BOT_ENV_FILE="$BOT_CFG_DIR/bot.env"
TOKEN_FILE="$BOT_CFG_DIR/op-service-account.token"
OP_HOME="$BOT_CFG_DIR/op-home"
PODMAN_CONF_DIR="$HOME/.config/containers"
PODMAN_CONF="$PODMAN_CONF_DIR/containers.conf"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --skip-clone) SKIP_CLONE=1 ;;
    --expected-vault)
      [ "$#" -ge 2 ] || { echo "ERROR: --expected-vault requires a value" >&2; exit 2; }
      EXPECTED_VAULT="$2"
      shift
      ;;
    --workspace)
      [ "$#" -ge 2 ] || { echo "ERROR: --workspace requires a value" >&2; exit 2; }
      BOT_WS_ROOT="$2"
      shift
      ;;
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

run_cmd mkdir -p "$BOT_CFG_DIR" "$OP_HOME" "$PODMAN_CONF_DIR" "$BOT_WS_ROOT"
run_cmd chmod 700 "$BOT_CFG_DIR" "$OP_HOME"

if [ "$DRY_RUN" = "1" ]; then
  printf '[dry-run] write %q (rootless Podman systemd cgroup v2)\n' "$PODMAN_CONF"
elif [ ! -f "$PODMAN_CONF" ]; then
  cat > "$PODMAN_CONF" <<'EOF'
[engine]
cgroup_manager = "systemd"
EOF
  chmod 644 "$PODMAN_CONF"
fi

if [ -z "$EXPECTED_VAULT" ] && [ -f "$BOT_ENV_FILE" ]; then
  # Read only OP_VAULT_BOT_NAME without executing arbitrary shell code from bot.env.
  EXPECTED_VAULT="$(
    grep -E '^OP_VAULT_BOT_NAME=' "$BOT_ENV_FILE" | tail -n 1 | cut -d '=' -f 2- \
      | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//" || true
  )"
fi

if [ ! -s "$TOKEN_FILE" ]; then
  if [ "$DRY_RUN" = "0" ]; then
    cat <<'EOF'
NEXT: this bot_os sandbox has no 1Password service account token yet, so bootstrap stops here.
Never copy the agent-vault token to ubuntu102; inject only the restricted bot-vault token and OP_VAULT_BOT_NAME.
EOF
    exit 0
  fi
  echo "[dry-run] NOTE: op-service-account.token not present; real run stops cleanly until injected."
  echo "[dry-run] verify single visible 1Password vault equals expected OP_VAULT_BOT_NAME (delete token on mismatch)"
else
  run_cmd chmod 600 "$TOKEN_FILE"
  if [ "$DRY_RUN" = "1" ]; then
    echo "[dry-run] verify single visible 1Password vault equals ${EXPECTED_VAULT:-<unset>} (delete token on mismatch)"
  else
    if [ -z "$EXPECTED_VAULT" ]; then
      echo "ERROR: OP_VAULT_BOT_NAME (or --expected-vault) is required when token is present" >&2
      exit 1
    fi
    command -v op >/dev/null 2>&1 || { echo "ERROR: op CLI missing" >&2; exit 1; }
    command -v jq >/dev/null 2>&1 || { echo "ERROR: jq missing" >&2; exit 1; }

    op_token="$(tr -d '\r\n' < "$TOKEN_FILE")"
    if ! vault_json="$(
      unset OP_CONNECT_HOST OP_CONNECT_TOKEN
      OP_SERVICE_ACCOUNT_TOKEN="$op_token" HOME="$OP_HOME" op vault list --format json
    )"; then
      unset op_token
      echo "ERROR: failed to verify 1Password token scope (op CLI failed); keeping token file" >&2
      exit 1
    fi
    unset op_token

    if ! vault_count="$(
      printf '%s' "$vault_json" | jq -er 'if type == "array" then length else error("not_array") end' 2>/dev/null
    )"; then
      echo "ERROR: unparseable 1Password vault list output; keeping token file" >&2
      exit 1
    fi
    sole_vault="$(printf '%s' "$vault_json" | jq -r 'if length == 1 then (.[0].name // "") else "" end')"
    if [ "$vault_count" != "1" ] || [ "$sole_vault" != "$EXPECTED_VAULT" ]; then
      echo "SECURITY_ERROR: token scope violation (expected exactly 1 vault matching OP_VAULT_BOT_NAME); deleting token file" >&2
      rm -f "$TOKEN_FILE"
      exit 1
    fi
    echo "vault_scope=ok"
  fi
fi

if [ "$SKIP_CLONE" = "0" ]; then
  if [ ! -d "$BOT_WS_ROOT/infra3/.git" ]; then
    run_cmd git clone "$INFRA3_URL" "$BOT_WS_ROOT/infra3"
  fi
fi

if [ "$DRY_RUN" = "0" ]; then
  if command -v podman >/dev/null 2>&1; then
    uid="$(id -u)"
    if [ -z "${XDG_RUNTIME_DIR:-}" ] && [ -d "/run/user/$uid" ]; then
      export XDG_RUNTIME_DIR="/run/user/$uid"
    fi
    if [ -z "${DBUS_SESSION_BUS_ADDRESS:-}" ] && [ -S "/run/user/$uid/bus" ]; then
      export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus"
    fi
    podman info --format '{{.Host.OS}}' >/dev/null
    echo "podman=ok"
  else
    echo "WARN: podman not installed yet" >&2
  fi
  if command -v google-chrome-stable >/dev/null 2>&1 || command -v google-chrome >/dev/null 2>&1 || command -v chromium >/dev/null 2>&1; then
    echo "browser=ok"
  else
    echo "WARN: headless browser binary not installed yet" >&2
  fi
fi

echo "bootstrap_bot_os=complete"
