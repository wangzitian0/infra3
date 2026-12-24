#!/bin/bash
# Version-pinned ansible-pull wrapper for Infra3 hosts.
# Hosts with machines.<host>.follow == "main" track main; all others track production.json .iac.
# Fails closed (no host mutation) if facts.yaml, production.json, or the target ref cannot be read.
set -euo pipefail

REPO_URL="${INFRA3_REPO_URL:-https://github.com/wangzitian0/infra3.git}"
HOST="${INFRA3_HOSTNAME:-$(hostname -s)}"
RESOLVE_ONLY=0
SOURCE_DIR=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --resolve-only) RESOLVE_ONLY=1 ;;
    --source-dir) [ "$#" -ge 2 ] || { echo "ERROR: missing value for $1" >&2; exit 2; }; SOURCE_DIR="$2"; shift ;;
    --host) [ "$#" -ge 2 ] || { echo "ERROR: missing value for $1" >&2; exit 2; }; HOST="$2"; shift ;;
    --repo-url) [ "$#" -ge 2 ] || { echo "ERROR: missing value for $1" >&2; exit 2; }; REPO_URL="$2"; shift ;;
    *) echo "ERROR: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

tmp_dir=""
cleanup() {
  if [ -n "$tmp_dir" ] && [ -d "$tmp_dir" ]; then
    rm -rf "$tmp_dir"
  fi
}
trap cleanup EXIT

if [ -n "$SOURCE_DIR" ]; then
  facts_file="$SOURCE_DIR/facts.yaml"
  prod_file="$SOURCE_DIR/production.json"
else
  tmp_dir="$(mktemp -d)"
  git clone --quiet --depth 1 --branch main --no-checkout "$REPO_URL" "$tmp_dir/repo"
  git -C "$tmp_dir/repo" checkout --quiet main -- facts.yaml production.json
  facts_file="$tmp_dir/repo/facts.yaml"
  prod_file="$tmp_dir/repo/production.json"
fi

if [ ! -f "$facts_file" ] || [ ! -f "$prod_file" ]; then
  echo "ERROR: facts.yaml or production.json missing; refusing to run ansible-pull" >&2
  exit 1
fi

target_ref="$(
  python3 - "$HOST" "$facts_file" "$prod_file" <<'PY'
import json, sys
from pathlib import Path
import yaml

host, facts_path, prod_path = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
facts = yaml.safe_load(facts_path.read_text(encoding="utf-8"))
prod = json.loads(prod_path.read_text(encoding="utf-8"))

FOLLOW_MAIN_TIERS = frozenset({"nonprod_app", "bot_sandbox"})

machines = facts.get("machines") if isinstance(facts, dict) else None
if not isinstance(machines, dict) or host not in machines:
    print(f"ERROR: host {host!r} not declared in facts.yaml", file=sys.stderr)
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

ref = prod.get("iac")
if not isinstance(ref, str) or not ref.strip():
    print("ERROR: production.json iac ref is empty or invalid", file=sys.stderr)
    sys.exit(1)

print(ref.strip())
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

# --full --clean avoids shallow-clone failures after main advances.
# Do not pass -o (failed runs must retry) or --verify-commit (GitHub merge commits differ from owner key).
exec ansible-pull --full --clean -U "$REPO_URL" -C "$target_ref" -i localhost, "$playbook"
