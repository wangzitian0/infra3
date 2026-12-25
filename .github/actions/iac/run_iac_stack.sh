#!/bin/bash
# Safe OpenTofu wrapper for Infra3 CI and operator runs across stacks/10-base and stacks/15-secrets.
# Supports optional local cloudflared access tcp forwarding for the Dokploy provider (which lacks native CF headers).
# Usage: bash scripts/run_iac_stack.sh <fmt-check|validate-all|plan-summary|apply> [stack_dir]
set -euo pipefail
set +x

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -z "${REPO_ROOT:-}" ]; then
  for candidate in "$SCRIPT_DIR/.." "$SCRIPT_DIR/../../.."; do
    if cand_abs="$(cd "$candidate" 2>/dev/null && pwd)" && [ -d "$cand_abs/stacks" ]; then
      REPO_ROOT="$cand_abs"
      break
    fi
  done
  if [ -z "${REPO_ROOT:-}" ]; then
    REPO_ROOT="${GITHUB_WORKSPACE:-$(cd "$SCRIPT_DIR/.." && pwd)}"
  fi
fi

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

analyze_plan_json() {
  local plan_json="$1"
  local mode="$2"
  [ -n "${PLAN_DIGEST_KEY:-}" ] || { echo "ERROR: PLAN_DIGEST_KEY must be set for ${mode}" >&2; exit 2; }
  python3 - "$plan_json" "$STACK_REL" "$mode" <<'PY'
import hashlib
import hmac
import json
import os
import re
import sys

plan_path, stack_rel, mode = sys.argv[1:4]
key = os.environ["PLAN_DIGEST_KEY"].encode("utf-8")

with open(plan_path, "r", encoding="utf-8") as fh:
    plan = json.load(fh)

raw_rc = plan.get("resource_changes") or []
counts = {
    "create": 0,
    "update": 0,
    "replace": 0,
    "delete": 0,
    "forget": 0,
    "import": 0,
    "noop": 0,
}
known_actions = {
    ("no-op",),
    ("read",),
    ("create",),
    ("update",),
    ("delete",),
    ("delete", "create"),
    ("create", "delete"),
    ("forget",),
}
canon_rc = []
lines = []
destroy_or_replace = set()

for entry in raw_rc:
    change = entry.get("change") or {}
    actions = change.get("actions") or []
    act_tuple = tuple(str(a) for a in actions)
    addr = str(entry.get("address") or "")
    if act_tuple not in known_actions:
        print(
            f"ERROR: unsupported OpenTofu action sequence {actions!r} on {addr}",
            file=sys.stderr,
        )
        sys.exit(1)
    importing = change.get("importing")
    has_import = importing is not None
    prev_addr = entry.get("previous_address")
    has_move = bool(prev_addr and str(prev_addr) != addr)

    if has_import:
        counts["import"] += 1

    if act_tuple == ("create",):
        counts["create"] += 1
    elif act_tuple == ("update",):
        counts["update"] += 1
    elif act_tuple in (("delete", "create"), ("create", "delete")):
        counts["replace"] += 1
        destroy_or_replace.add(addr)
    elif act_tuple == ("delete",):
        counts["delete"] += 1
        destroy_or_replace.add(addr)
    elif act_tuple == ("forget",):
        counts["forget"] += 1
        destroy_or_replace.add(addr)
    elif act_tuple == ("no-op",):
        if not has_import and not has_move:
            counts["noop"] += 1
            continue
    elif act_tuple == ("read",):
        if not has_import and not has_move:
            continue

    canon_rc.append(
        {
            "address": addr,
            "previous_address": prev_addr,
            "index": entry.get("index"),
            "mode": entry.get("mode"),
            "type": entry.get("type"),
            "name": entry.get("name"),
            "provider_name": entry.get("provider_name"),
            "actions": actions,
            "importing": importing,
            "before": change.get("before"),
            "after": change.get("after"),
            "after_unknown": change.get("after_unknown"),
            "before_sensitive": change.get("before_sensitive"),
            "after_sensitive": change.get("after_sensitive"),
            "replace_paths": change.get("replace_paths"),
        }
    )
    if has_import and act_tuple == ("no-op",):
        action_label = "import"
    elif has_import:
        action_label = ",".join(["import", *actions])
    elif has_move and act_tuple == ("no-op",):
        action_label = "move"
    else:
        action_label = ",".join(actions)
    move_suffix = f" (from {prev_addr})" if has_move else ""
    lines.append(f"  {action_label} {addr}{move_suffix}")

canon_rc.sort(key=lambda item: (item["address"], json.dumps(item["index"], sort_keys=True)))

raw_oc = plan.get("output_changes") or {}
canon_oc = {}
for name in sorted(raw_oc):
    oc = raw_oc[name] or {}
    actions = oc.get("actions") or []
    if actions in (["no-op"], ["read"], []):
        continue
    canon_oc[name] = {
        "actions": actions,
        "before": oc.get("before"),
        "after": oc.get("after"),
        "after_unknown": oc.get("after_unknown"),
        "before_sensitive": oc.get("before_sensitive"),
        "after_sensitive": oc.get("after_sensitive"),
    }

payload = json.dumps(
    {"resource_changes": canon_rc, "output_changes": canon_oc},
    sort_keys=True,
    separators=(",", ":"),
)
digest = hmac.new(key, f"{stack_rel}\0{payload}".encode("utf-8"), hashlib.sha256).hexdigest()
targets_sorted = sorted(destroy_or_replace)
targets_csv = ",".join(targets_sorted) if targets_sorted else "none"

print(
    f"SUMMARY: create={counts['create']} update={counts['update']}"
    f" replace={counts['replace']} delete={counts['delete']}"
    f" forget={counts['forget']} import={counts['import']} noop={counts['noop']}"
)
for ln in sorted(lines):
    print(ln)
print(f"DESTROY_OR_REPLACE_TARGETS: {targets_csv}")
print(f"PLAN_DIGEST: {digest}")

if mode == "apply":
    expected = os.environ.get("EXPECTED_PLAN_DIGEST", "").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        print(
            "ERROR: EXPECTED_PLAN_DIGEST must be a 64-char lowercase hex HMAC-SHA256 digest",
            file=sys.stderr,
        )
        sys.exit(2)
    if not hmac.compare_digest(digest, expected):
        print(
            f"ERROR: plan digest mismatch for {stack_rel} "
            f"(expected {expected}, got {digest}); "
            "live state or inputs changed since plan-summary",
            file=sys.stderr,
        )
        sys.exit(1)

    raw_confirm = os.environ.get("CONFIRM_DESTROY_TARGETS", "")
    confirm_set = {
        tok
        for tok in re.split(r"[,\s]+", raw_confirm.strip())
        if tok and tok.lower() != "none"
    }
    if targets_sorted:
        if confirm_set != destroy_or_replace:
            print(
                f"ERROR: plan deletes/replaces [{targets_csv}]; "
                "pass exact confirm_destroy_targets to proceed",
                file=sys.stderr,
            )
            sys.exit(1)
    elif confirm_set:
        print(
            f"ERROR: confirm_destroy_targets [{','.join(sorted(confirm_set))}] "
            "does not match zero destroy/replace targets",
            file=sys.stderr,
        )
        sys.exit(1)
PY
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
    [ -n "${PLAN_DIGEST_KEY:-}" ] || { echo "ERROR: PLAN_DIGEST_KEY must be set for plan-summary" >&2; exit 2; }
    start_dokploy_tcp_tunnel
    tmp_dir="$(mktemp -d)"
    chmod 700 "$tmp_dir"
    tofu -chdir="$REPO_ROOT/$STACK_REL" init -input=false -no-color >/dev/null
    tofu -chdir="$REPO_ROOT/$STACK_REL" plan -input=false -no-color -out="$tmp_dir/tfplan" >/dev/null
    tofu -chdir="$REPO_ROOT/$STACK_REL" show -json "$tmp_dir/tfplan" > "$tmp_dir/plan.json"
    analyze_plan_json "$tmp_dir/plan.json" "plan-summary"
    ;;
  apply)
    [ -n "$STACK_REL" ] || { echo "ERROR: apply requires <stack_dir>" >&2; exit 2; }
    [ -n "${PLAN_DIGEST_KEY:-}" ] || { echo "ERROR: PLAN_DIGEST_KEY must be set for apply" >&2; exit 2; }
    if [[ ! "${EXPECTED_PLAN_DIGEST:-}" =~ ^[0-9a-f]{64}$ ]]; then
      echo "ERROR: EXPECTED_PLAN_DIGEST must be a 64-char lowercase hex HMAC-SHA256 digest" >&2
      exit 2
    fi
    start_dokploy_tcp_tunnel
    tmp_dir="$(mktemp -d)"
    chmod 700 "$tmp_dir"
    tofu -chdir="$REPO_ROOT/$STACK_REL" init -input=false -no-color >/dev/null
    tofu -chdir="$REPO_ROOT/$STACK_REL" plan -input=false -no-color -out="$tmp_dir/tfplan" >/dev/null
    tofu -chdir="$REPO_ROOT/$STACK_REL" show -json "$tmp_dir/tfplan" > "$tmp_dir/plan.json"
    analyze_plan_json "$tmp_dir/plan.json" "apply"
    if ! tofu -chdir="$REPO_ROOT/$STACK_REL" apply -input=false -no-color "$tmp_dir/tfplan"; then
      echo "ERROR: INCOMPLETE APPLY on ${STACK_REL}; inspect state and run a fresh plan-summary before retrying" >&2
      exit 1
    fi
    post_rc=0
    tofu -chdir="$REPO_ROOT/$STACK_REL" plan -input=false -no-color -detailed-exitcode -out="$tmp_dir/post.tfplan" >/dev/null || post_rc=$?
    if [ "$post_rc" -eq 2 ]; then
      echo "ERROR: post-apply drift detected on ${STACK_REL}" >&2
      exit 1
    elif [ "$post_rc" -ne 0 ]; then
      echo "ERROR: post-apply verification plan failed on ${STACK_REL} (exit ${post_rc})" >&2
      exit "$post_rc"
    fi
    echo "PASS: post-apply zero-change plan verified on ${STACK_REL}"
    ;;
  *)
    echo "Usage: bash scripts/run_iac_stack.sh <fmt-check|validate-all|plan-summary|apply> [stack_dir]" >&2
    exit 2
    ;;
esac
