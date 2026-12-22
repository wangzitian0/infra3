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
# Agent vault GitHub PAT reference (opaque IDs only, no secret value or email).
GITHUB_TOKEN_REF="${INFRA3_GITHUB_TOKEN_REF:-op://b6jjxbogutjxnlbepbdkrpxdbu/gftgsdk6iycpjojox5lqz6qqo4/PAT token}"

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

run_cmd mkdir -p "$WS_ROOT/.ws/secrets"
run_cmd chmod 700 "$WS_ROOT/.ws/secrets"

token_file="$WS_ROOT/.ws/secrets/op-service-account.token"
op_home="$WS_ROOT/.ws/secrets/op-home"
if [ ! -s "$token_file" ]; then
  if [ "$DRY_RUN" = "0" ]; then
    cat <<'EOF'
NEXT: Pipe the zitian agent-vault 1Password service account token from your laptop (do not paste into chat or shell history):
  ssh ubuntu102 'install -m 700 -d ~/zitian/.ws/secrets && umask 077 && cat > ~/zitian/.ws/secrets/op-service-account.token' < ~/zitian/.ws/secrets/op-service-account.token
Then re-run:
  bash ~/zitian/infra3/scripts/bootstrap_remote_dev.sh --with-apps
EOF
    exit 0
  fi
  echo "[dry-run] NOTE: op-service-account.token not present; real run stops here until token is piped."
else
  run_cmd chmod 600 "$token_file"
fi

askpass_dir=""
askpass=""
cleanup() {
  if [ -n "$askpass_dir" ] && [ -d "$askpass_dir" ]; then
    rm -rf "$askpass_dir"
  fi
}
trap cleanup EXIT

ensure_askpass() {
  [ -n "$askpass" ] && return 0
  mkdir -p "$op_home"
  chmod 700 "$op_home"
  askpass_dir="$(mktemp -d)"
  chmod 700 "$askpass_dir"
  askpass="$askpass_dir/git-askpass.sh"
  (
    umask 077
    cat > "$askpass" <<EOF
#!/bin/bash
case "\$1" in
  Username*) printf '%s\n' 'x-access-token' ;;
  Password*)
    unset OP_CONNECT_HOST OP_CONNECT_TOKEN
    OP_SERVICE_ACCOUNT_TOKEN="\$(tr -d '\r\n' < $(printf '%q' "$token_file"))" \
    HOME=$(printf '%q' "$op_home") \
    op read $(printf '%q' "$GITHUB_TOKEN_REF")
    ;;
  *) exit 1 ;;
esac
EOF
  )
  chmod 700 "$askpass"
}

clone_private_repo() {
  local url="$1" dest="$2"
  if [ "$DRY_RUN" = "1" ]; then
    printf '[dry-run] GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=<ephemeral-op-askpass> git clone %q %q\n' "$url" "$dest"
  else
    ensure_askpass
    GIT_TERMINAL_PROMPT=0 GIT_ASKPASS="$askpass" git clone "$url" "$dest"
  fi
}

if [ ! -d "$DEV_ENV_DIR/.git" ]; then
  clone_private_repo "$DEV_ENV_URL" "$DEV_ENV_DIR"
fi

if [ "$DRY_RUN" = "1" ]; then
  # shellcheck disable=SC2016
  printf '[dry-run] DEV_ENV_RELEASE="$(git -C %q rev-parse HEAD)" %q\n' "$DEV_ENV_DIR" "$DEV_ENV_DIR/init.sh"
else
  head_sha="$(git -C "$DEV_ENV_DIR" rev-parse HEAD)"
  DEV_ENV_RELEASE="$head_sha" "$DEV_ENV_DIR/init.sh"
fi

run_cmd ln -sfn "$DEV_ENV_DIR/workspace-iac/workspaces/zitian/config.yml" "$WS_ROOT/.ws/config.yml"

if [ ! -d "$WS_ROOT/infra3/.git" ]; then
  run_cmd git clone "$INFRA3_URL" "$WS_ROOT/infra3"
fi

export PATH="$HOME/.local/bin:$PATH"
run_cmd ws-apply "$WS_ROOT"
run_cmd direnv allow "$WS_ROOT"
run_cmd direnv allow "$WS_ROOT/infra3"

if [ "$WITH_APPS" = "1" ]; then
  for repo in infra2-sdk finance_report truealpha; do
    if [ ! -d "$WS_ROOT/${repo}/.git" ]; then
      run_cmd git clone "https://github.com/wangzitian0/${repo}.git" "$WS_ROOT/${repo}"
    fi
  done
  if [ ! -d "$WS_ROOT/dev_env_dev/.git" ]; then
    clone_private_repo "$DEV_ENV_URL" "$WS_ROOT/dev_env_dev"
  fi
fi

run_cmd ws-doctor --workspace "$WS_ROOT"
