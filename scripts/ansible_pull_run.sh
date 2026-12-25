#!/bin/bash
# Version-pinned ansible-pull wrapper for Infra3 hosts.
# Live mode reads only production.json from main, validates its 40-char .iac SHA,
# and resolves facts.yaml + lib.ssot.FOLLOW_MAIN_TIERS strictly from that pinned commit.
# Fails closed (no host mutation) on any missing, invalid, or non-pinned reference.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_URL="${INFRA3_REPO_URL:-https://github.com/wangzitian0/infra3.git}"
HOST="${INFRA3_HOSTNAME:-$(hostname -s)}"
RESOLVE_ONLY=0
FORCE_RUN=0
SOURCE_DIR=""
LOCK_FILE="${INFRA3_ANSIBLE_LOCK_FILE:-/run/lock/infra3-ansible-pull.lock}"
STATE_FILE="${INFRA3_ANSIBLE_STATE_FILE:-/var/lib/infra3/applied-iac.sha}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --resolve-only) RESOLVE_ONLY=1 ;;
    --force) FORCE_RUN=1 ;;
    --source-dir) [ "$#" -ge 2 ] || { echo "ERROR: missing value for $1" >&2; exit 2; }; SOURCE_DIR="$2"; shift ;;
    --host) [ "$#" -ge 2 ] || { echo "ERROR: missing value for $1" >&2; exit 2; }; HOST="$2"; shift ;;
    --repo-url) [ "$#" -ge 2 ] || { echo "ERROR: missing value for $1" >&2; exit 2; }; REPO_URL="$2"; shift ;;
    *) echo "ERROR: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ "$RESOLVE_ONLY" = "0" ] && [ "${INFRA3_ANSIBLE_LOCKED:-0}" != "1" ] && command -v flock >/dev/null 2>&1; then
  lock_dir="$(dirname "$LOCK_FILE")"
  if [ -w "$lock_dir" ] || mkdir -p "$lock_dir" 2>/dev/null; then
    orig_args=()
    [ "$FORCE_RUN" = "1" ] && orig_args+=(--force)
    [ -n "$SOURCE_DIR" ] && orig_args+=(--source-dir "$SOURCE_DIR")
    orig_args+=(--host "$HOST" --repo-url "$REPO_URL")
    export INFRA3_ANSIBLE_LOCKED=1
    exec flock -n "$LOCK_FILE" "$0" "${orig_args[@]}"
  fi
fi

tmp_dir=""
cleanup() {
  if [ -n "$tmp_dir" ] && [ -d "$tmp_dir" ]; then
    rm -rf "$tmp_dir"
  fi
}
trap cleanup EXIT

extract_iac_sha() {
  python3 - "$1" <<'PY'
import json, re, sys
from pathlib import Path

prod = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
ref = prod.get("iac") if isinstance(prod, dict) else None
if not isinstance(ref, str) or not re.fullmatch(r"[0-9a-f]{40}", ref.strip()):
    print(
        f"ERROR: production.json iac ref {ref!r} must be a 40-char hex commit SHA",
        file=sys.stderr,
    )
    sys.exit(1)
print(ref.strip())
PY
}

if [ -n "$SOURCE_DIR" ]; then
  facts_file="$SOURCE_DIR/facts.yaml"
  prod_file="$SOURCE_DIR/production.json"
  if [ -f "$SOURCE_DIR/lib/ssot.py" ]; then
    ssot_root="$SOURCE_DIR"
  else
    ssot_root="$SCRIPT_DIR/.."
  fi
  if [ ! -f "$facts_file" ] || [ ! -f "$prod_file" ]; then
    echo "ERROR: facts.yaml or production.json missing; refusing to run ansible-pull" >&2
    exit 1
  fi
  iac_ref="$(extract_iac_sha "$prod_file")"
else
  tmp_dir="$(mktemp -d)"
  git init --quiet "$tmp_dir/repo"
  git -C "$tmp_dir/repo" remote add origin "$REPO_URL"
  git -C "$tmp_dir/repo" fetch --quiet --depth 1 origin main
  git -C "$tmp_dir/repo" checkout --quiet FETCH_HEAD -- production.json
  prod_file="$tmp_dir/repo/production.json"
  if [ ! -f "$prod_file" ]; then
    echo "ERROR: production.json missing on main; refusing to run ansible-pull" >&2
    exit 1
  fi
  iac_ref="$(extract_iac_sha "$prod_file")"
  if ! git -C "$tmp_dir/repo" fetch --quiet --depth 1 origin "$iac_ref"; then
    git -C "$tmp_dir/repo" fetch --quiet origin
  fi
  git -C "$tmp_dir/repo" checkout --quiet "$iac_ref" -- facts.yaml lib/__init__.py lib/ssot.py
  facts_file="$tmp_dir/repo/facts.yaml"
  ssot_root="$tmp_dir/repo"
fi

if [ ! -f "$facts_file" ] || [ ! -f "$ssot_root/lib/ssot.py" ]; then
  echo "ERROR: facts.yaml or lib/ssot.py missing at pinned iac ref; refusing to run ansible-pull" >&2
  exit 1
fi

target_ref="$(
  python3 - "$HOST" "$facts_file" "$iac_ref" "$ssot_root" <<'PY'
import sys
from pathlib import Path
import yaml

host, facts_path, iac_ref, ssot_root = (
    sys.argv[1],
    Path(sys.argv[2]),
    sys.argv[3],
    sys.argv[4],
)
sys.path.insert(0, ssot_root)
from lib.ssot import FOLLOW_MAIN_TIERS  # noqa: E402

facts = yaml.safe_load(facts_path.read_text(encoding="utf-8"))
machines = facts.get("machines") if isinstance(facts, dict) else None
if not isinstance(machines, dict) or host not in machines:
    print(f"ERROR: host {host!r} not declared in facts.yaml at {iac_ref}", file=sys.stderr)
    sys.exit(1)

if machines[host].get("follow") == "main":
    if machines[host].get("tier") not in FOLLOW_MAIN_TIERS:
        print(
            f"ERROR: host {host!r} is not allowed to follow main; must pin in production.json",
            file=sys.stderr,
        )
        sys.exit(1)
    print("main")
    sys.exit(0)

print(iac_ref)
PY
)"

if [ -z "$target_ref" ]; then
  echo "ERROR: resolved target ref is empty; refusing to mutate host" >&2
  exit 1
fi

playbook="hosts/${HOST}/playbook.yml"
if [ "$RESOLVE_ONLY" = "1" ]; then
  printf 'host=%s ref=%s playbook=%s\n' "$HOST" "$target_ref" "$playbook"
  exit 0
fi

# Short-circuit pinned hosts when the exact 40-char .iac SHA already converged cleanly.
if [ "$FORCE_RUN" = "0" ] && [ "$target_ref" != "main" ] && [ -f "$STATE_FILE" ]; then
  applied_sha="$(tr -d '[:space:]' < "$STATE_FILE" || true)"
  if [ "$applied_sha" = "$target_ref" ]; then
    echo "SKIP: host=${HOST} already converged at iac=${target_ref}"
    exit 0
  fi
fi

# --full --clean avoids shallow-clone failures after main advances.
# Do not pass -o (failed runs must retry) or --verify-commit (GitHub merge commits differ from owner key).
ansible-pull --full --clean -U "$REPO_URL" -C "$target_ref" -i localhost, "$playbook"
if [ "$target_ref" != "main" ]; then
  state_dir="$(dirname "$STATE_FILE")"
  if mkdir -p "$state_dir" 2>/dev/null && [ -w "$state_dir" ]; then
    printf '%s\n' "$target_ref" > "$STATE_FILE"
  fi
fi
