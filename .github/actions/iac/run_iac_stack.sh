#!/bin/bash
# OpenTofu execution wrapper for Infra3 CI stacks using built-in OpenTofu 1.13 AES-GCM plan encryption (TF_ENCRYPTION).
# Usage:
#   bash .github/actions/iac/run_iac_stack.sh <fmt-check|validate-all>
#   bash .github/actions/iac/run_iac_stack.sh plan-summary <stack_dir> [plan_out]
#   bash .github/actions/iac/run_iac_stack.sh pr-plan <stack_dir> [plan_out]
#   bash .github/actions/iac/run_iac_stack.sh apply <stack_dir> <plan_file>
#   bash .github/actions/iac/run_iac_stack.sh <summarize-plan-json|verify-destroy-targets> <plan_json>
#   bash .github/actions/iac/run_iac_stack.sh verify-formal-plan <stack_dir> <plan_json>
set -euo pipefail
set +x

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -z "${REPO_ROOT:-}" ]; then
  for candidate in "$SCRIPT_DIR/../../.." "$SCRIPT_DIR/.."; do
    if cand_abs="$(cd "$candidate" 2>/dev/null && pwd)" && [ -d "$cand_abs/stacks" ]; then
      REPO_ROOT="$cand_abs"
      break
    fi
  done
  if [ -z "${REPO_ROOT:-}" ]; then
    REPO_ROOT="${GITHUB_WORKSPACE:-$(cd "$SCRIPT_DIR/../../.." && pwd)}"
  fi
fi

CMD="${1:-}"
ARG2="${2:-}"
ARG3="${3:-}"

cf_pid=""
tmp_dir=""
LAST_FORMAL_STATUS="PASS"
FORMAL_NO_EXIT=0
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

configure_plan_encryption() {
  local stack_rel="$1"
  local key="${STATE_ENCRYPTION_KEY:-${PLAN_ENCRYPTION_KEY:-${AWS_SECRET_ACCESS_KEY:-}}}"
  if [ "${#key}" -lt 16 ]; then
    echo "ERROR: STATE_ENCRYPTION_KEY/PLAN_ENCRYPTION_KEY (or AWS_SECRET_ACCESS_KEY) must be at least 16 characters for OpenTofu plan/state encryption" >&2
    exit 2
  fi
  local bind_sha="${PLAN_BIND_SHA:-$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo local)}"
  local plan_key_json state_key_json
  plan_key_json="$(jq -Rn --arg k "${key}:${bind_sha}:${stack_rel}" '$k')"
  state_key_json="$(jq -Rn --arg k "${key}:state:${stack_rel}" '$k')"
  TF_ENCRYPTION="$(printf 'key_provider "pbkdf2" "plan_key" {\n  passphrase = %s\n}\nkey_provider "pbkdf2" "state_key" {\n  passphrase = %s\n}\nmethod "aes_gcm" "plan_method" {\n  keys = key_provider.pbkdf2.plan_key\n}\nmethod "aes_gcm" "state_method" {\n  keys = key_provider.pbkdf2.state_key\n}\nmethod "unencrypted" "migrate" {}\nplan {\n  method   = method.aes_gcm.plan_method\n  enforced = true\n}\nstate {\n  method = method.aes_gcm.state_method\n  fallback {\n    method = method.unencrypted.migrate\n  }\n}\n' "$plan_key_json" "$state_key_json")"
  export TF_ENCRYPTION
}

start_dokploy_tcp_tunnel() {
  [ -n "${DOKPLOY_TCP_HOSTNAME:-}" ] || return 0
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

summarize_plan_json() {
  jq -r '
    def classify:
      (.change.actions // []) as $a |
      ((.change.importing // null) != null) as $imp |
      ((.previous_address // "") != "" and .previous_address != .address) as $mv |
      if   $a == ["create"] then {k:"create", d:false, show:true, lbl:"create"}
      elif $a == ["update"] then {k:"update", d:false, show:true, lbl:"update"}
      elif ($a == ["delete","create"] or $a == ["create","delete"]) then {k:"replace", d:true, show:true, lbl:($a|join(","))}
      elif $a == ["delete"] then {k:"delete", d:true, show:true, lbl:"delete"}
      elif $a == ["forget"] then {k:"forget", d:true, show:true, lbl:"forget"}
      elif $a == ["no-op"] then
        if $imp then {k:"import", d:false, show:true, lbl:"import"}
        elif $mv then {k:"move", d:false, show:true, lbl:"move"}
        else {k:"noop", d:false, show:false, lbl:"no-op"} end
      elif $a == ["read"] then {k:"read", d:false, show:($imp or $mv), lbl:"read"}
      else error("ERROR: unsupported OpenTofu action sequence \($a|tojson) on \(.address)") end;
    [ (.resource_changes // [])[] | . + {c: classify, imp: ((.change.importing // null) != null), mv: ((.previous_address // "") != "" and .previous_address != .address)} ] as $items |
    "SUMMARY: create=\([ $items[] | select(.c.k=="create") ]|length) update=\([ $items[] | select(.c.k=="update") ]|length) replace=\([ $items[] | select(.c.k=="replace") ]|length) delete=\([ $items[] | select(.c.k=="delete") ]|length) forget=\([ $items[] | select(.c.k=="forget") ]|length) import=\([ $items[] | select(.imp) ]|length) move=\([ $items[] | select(.mv) ]|length) noop=\([ $items[] | select(.c.k=="noop") ]|length)",
    ( [ $items[] | select(.c.show) | "  \(if .imp and .c.lbl != "import" then "import," + .c.lbl else .c.lbl end) \(.address)\(if .mv then " (from \(.previous_address))" else "" end)" ] | sort[] ),
    "DESTROY_OR_REPLACE_TARGETS: \(([ $items[] | select(.c.d) | .address ] | unique | sort) | if length == 0 then "none" else join(",") end)"
  ' "$1"
}

verify_destroy_targets() {
  local plan_json="$1" targets_csv confirm_csv
  targets_csv="$(jq -r '[ (.resource_changes // [])[] | select((.change.actions // []) | (. == ["delete"] or . == ["forget"] or . == ["delete","create"] or . == ["create","delete"])) | .address ] | unique | sort | join(",")' "$plan_json")"
  confirm_csv="$(jq -rn --arg s "${CONFIRM_DESTROY_TARGETS:-}" '$s | gsub("\\s+"; ",") | split(",") | map(select(length > 0 and (ascii_downcase != "none"))) | unique | sort | join(",")')"
  if [ -n "$targets_csv" ] && [ "$confirm_csv" != "$targets_csv" ]; then
    echo "ERROR: plan deletes/replaces [${targets_csv}]; pass exact confirm_destroy_targets to proceed" >&2
    exit 1
  fi
  if [ -z "$targets_csv" ] && [ -n "$confirm_csv" ]; then
    echo "ERROR: confirm_destroy_targets [${confirm_csv}] does not match zero destroy/replace targets" >&2
    exit 1
  fi
}

verify_formal_plan() {
  local stack_rel="$1" plan_json="$2" formal_root py_bin cand_formal common_git rc=0
  formal_root="${INFRA3_FORMAL_ROOT:-}"
  if [ -z "$formal_root" ]; then
    if [ -d "$REPO_ROOT/lib/engine" ]; then
      formal_root="$REPO_ROOT"
    elif cand_formal="$(cd "$SCRIPT_DIR/../../.." 2>/dev/null && pwd)" && [ -d "$cand_formal/lib/engine" ]; then
      formal_root="$cand_formal"
    else
      formal_root="$REPO_ROOT"
    fi
  fi
  py_bin="${INFRA3_FORMAL_PYTHON:-}"
  if [ -z "$py_bin" ]; then
    if [ -x "$formal_root/.venv/bin/python" ]; then
      py_bin="$formal_root/.venv/bin/python"
    elif [ -x "$REPO_ROOT/.venv/bin/python" ]; then
      py_bin="$REPO_ROOT/.venv/bin/python"
    elif common_git="$(git -C "$formal_root" rev-parse --git-common-dir 2>/dev/null)" \
      && [ -x "$common_git/../.venv/bin/python" ]; then
      py_bin="$common_git/../.venv/bin/python"
    else
      py_bin="python3"
    fi
  fi
  env -i \
    PATH="${PATH:-/usr/bin:/bin}" \
    HOME="${HOME:-/tmp}" \
    TMPDIR="${TMPDIR:-/tmp}" \
    LANG="${LANG:-C.UTF-8}" \
    PYTHONSAFEPATH=1 \
    PYTHONPATH="${formal_root}" \
    "$py_bin" -P -m lib.engine verify-plan --stack "$stack_rel" --plan-json "$plan_json" || rc=$?
  if [ "$rc" -eq 0 ]; then
    LAST_FORMAL_STATUS="PASS"
    return 0
  fi
  if [ "$rc" -eq 2 ]; then
    LAST_FORMAL_STATUS="NOT_COVERED"
    echo "FORMAL_PLAN_CHECK: NOT_COVERED (${stack_rel})"
    return 0
  fi
  LAST_FORMAL_STATUS="FAIL"
  echo "ERROR: formal plan check failed for ${stack_rel} (exit ${rc})" >&2
  if [ "${FORMAL_NO_EXIT:-0}" -eq 1 ]; then
    return "$rc"
  fi
  exit "$rc"
}

post_tfcmt_failure_comment() {
  local stack_rel="$1" formal_status="$2" destroy_targets="${3:-unknown}"
  if ! command -v tfcmt >/dev/null 2>&1 || [ -z "${GITHUB_TOKEN:-}" ] || [ -z "${TFCMT_PR_NUMBER:-}" ]; then
    return 0
  fi
  if [ -z "${TFCMT_REPO_OWNER:-}" ] || [ -z "${TFCMT_REPO_NAME:-}" ]; then
    return 0
  fi
  tfcmt \
    -owner "$TFCMT_REPO_OWNER" \
    -repo "$TFCMT_REPO_NAME" \
    -pr "$TFCMT_PR_NUMBER" \
    -config "${TFCMT_CONFIG:-$REPO_ROOT/.github/actions/iac/tfcmt.yaml}" \
    -var "target:${stack_rel}" \
    -var "formal_status:${formal_status}" \
    -var "destroy_targets:${destroy_targets}" \
    plan --patch --disable-label -- bash -c 'echo "Plan: failed."; exit 1' >/dev/null || true
}

destroy_targets_csv() {
  jq -r '[ (.resource_changes // [])[] | select((.change.actions // []) | (. == ["delete"] or . == ["forget"] or . == ["delete","create"] or . == ["create","delete"])) | .address ] | unique | sort | if length == 0 then "none" else join(",") end' "$1"
}

case "$CMD" in
  print-tf-encryption)
    configure_plan_encryption "${ARG2:?stack_dir required}"
    printf '%s' "$TF_ENCRYPTION"
    ;;
  fmt-check)
    exec tofu fmt -check -recursive "$REPO_ROOT/modules" "$REPO_ROOT/stacks"
    ;;
  validate-all)
    tmp_dir="$(mktemp -d)"
    chmod 700 "$tmp_dir"
    mapfile -t stack_dirs < <(find "$REPO_ROOT/stacks" -not -path '*/.terraform/*' -name '*.tf' -printf '%h\n' | sort -u)
    [ "${#stack_dirs[@]}" -gt 0 ] || { echo "ERROR: no OpenTofu stack directories found under stacks/" >&2; exit 1; }
    for dir in "${stack_dirs[@]}"; do
      rel="${dir#"$REPO_ROOT/"}"
      data_dir="$tmp_dir/${rel//\//_}"
      mkdir -p "$data_dir"
      echo "==> validating $rel"
      TF_DATA_DIR="$data_dir" tofu -chdir="$dir" init -backend=false -input=false -no-color >/dev/null
      TF_DATA_DIR="$data_dir" tofu -chdir="$dir" validate -no-color
    done
    ;;
  summarize-plan-json)
    [ -s "$ARG2" ] || { echo "ERROR: summarize-plan-json requires <plan_json>" >&2; exit 2; }
    summarize_plan_json "$ARG2"
    ;;
  verify-destroy-targets)
    [ -s "$ARG2" ] || { echo "ERROR: verify-destroy-targets requires <plan_json>" >&2; exit 2; }
    verify_destroy_targets "$ARG2"
    ;;
  verify-formal-plan)
    if [ -z "$ARG2" ] || [ ! -s "$ARG3" ]; then
      echo "ERROR: verify-formal-plan requires <stack_dir> <plan_json>" >&2
      exit 2
    fi
    verify_formal_plan "$ARG2" "$ARG3"
    ;;
  plan-summary)
    [ -n "$ARG2" ] || { echo "ERROR: plan-summary requires <stack_dir> [plan_out]" >&2; exit 2; }
    configure_plan_encryption "$ARG2"
    start_dokploy_tcp_tunnel
    tmp_dir="$(mktemp -d)"
    chmod 700 "$tmp_dir"
    plan_out="${ARG3:-$tmp_dir/plan.tfplan}"
    mkdir -p "$(dirname "$plan_out")"
    tofu -chdir="$REPO_ROOT/$ARG2" init -input=false -no-color >/dev/null
    tofu -chdir="$REPO_ROOT/$ARG2" plan -input=false -no-color -out="$plan_out" >/dev/null
    chmod 600 "$plan_out" 2>/dev/null || true
    tofu -chdir="$REPO_ROOT/$ARG2" show -json "$plan_out" > "$tmp_dir/plan.json"
    summarize_plan_json "$tmp_dir/plan.json"
    verify_formal_plan "$ARG2" "$tmp_dir/plan.json"
    printf 'PLAN_SHA256: %s\n' "$(sha256sum "$plan_out" | awk '{print $1}')"
    ;;
  pr-plan)
    [ -n "$ARG2" ] || { echo "ERROR: pr-plan requires <stack_dir> [plan_out]" >&2; exit 2; }
    configure_plan_encryption "$ARG2"
    start_dokploy_tcp_tunnel
    tmp_dir="$(mktemp -d)"
    chmod 700 "$tmp_dir"
    plan_out="${ARG3:-$tmp_dir/plan.tfplan}"
    mkdir -p "$(dirname "$plan_out")"
    tofu -chdir="$REPO_ROOT/$ARG2" init -input=false -no-color >/dev/null
    plan_rc=0
    tofu -chdir="$REPO_ROOT/$ARG2" plan -lock=false -input=false -no-color -out="$plan_out" >/dev/null 2>"$tmp_dir/plan.err" || plan_rc=$?
    if [ "$plan_rc" -ne 0 ]; then
      grep -E '^(Error:|  on )' "$tmp_dir/plan.err" >&2 || true
      post_tfcmt_failure_comment "$ARG2" "SKIPPED" "unknown"
      exit "$plan_rc"
    fi
    chmod 600 "$plan_out" 2>/dev/null || true
    tofu -chdir="$REPO_ROOT/$ARG2" show -json "$plan_out" > "$tmp_dir/plan.json"
    summarize_plan_json "$tmp_dir/plan.json"
    d_targets="$(destroy_targets_csv "$tmp_dir/plan.json")"
    formal_rc=0
    FORMAL_NO_EXIT=1 verify_formal_plan "$ARG2" "$tmp_dir/plan.json" || formal_rc=$?
    if [ "$formal_rc" -ne 0 ]; then
      post_tfcmt_failure_comment "$ARG2" "FAIL" "$d_targets"
      exit "$formal_rc"
    fi
    if command -v tfcmt >/dev/null 2>&1 && [ -n "${GITHUB_TOKEN:-}" ] && [ -n "${TFCMT_PR_NUMBER:-}" ]; then
      tfcmt \
        -owner "${TFCMT_REPO_OWNER:?TFCMT_REPO_OWNER required}" \
        -repo "${TFCMT_REPO_NAME:?TFCMT_REPO_NAME required}" \
        -pr "${TFCMT_PR_NUMBER}" \
        -config "${TFCMT_CONFIG:-$REPO_ROOT/.github/actions/iac/tfcmt.yaml}" \
        -var "target:${ARG2}" \
        -var "formal_status:${LAST_FORMAL_STATUS}" \
        -var "destroy_targets:${d_targets:-none}" \
        plan --patch --disable-label -- tofu -chdir="$REPO_ROOT/$ARG2" show -no-color "$plan_out" >/dev/null
    fi
    ;;
  apply)
    if [ -z "$ARG2" ] || [ ! -s "$ARG3" ]; then
      echo "ERROR: apply requires <stack_dir> <existing_plan_file>" >&2
      exit 2
    fi
    if [[ ! "${EXPECTED_PLAN_SHA256:-}" =~ ^[0-9a-f]{64}$ ]]; then
      echo "ERROR: EXPECTED_PLAN_SHA256 must be a 64-char lowercase hex SHA-256" >&2
      exit 2
    fi
    actual_sha="$(sha256sum "$ARG3" | awk '{print $1}')"
    if [ "$actual_sha" != "$EXPECTED_PLAN_SHA256" ]; then
      echo "ERROR: plan sha256 mismatch for ${ARG2} (expected ${EXPECTED_PLAN_SHA256}, got ${actual_sha})" >&2
      exit 1
    fi
    configure_plan_encryption "$ARG2"
    start_dokploy_tcp_tunnel
    tmp_dir="$(mktemp -d)"
    chmod 700 "$tmp_dir"
    tofu -chdir="$REPO_ROOT/$ARG2" init -input=false -no-color >/dev/null
    tofu -chdir="$REPO_ROOT/$ARG2" show -json "$ARG3" > "$tmp_dir/plan.json"
    verify_formal_plan "$ARG2" "$tmp_dir/plan.json"
    verify_destroy_targets "$tmp_dir/plan.json"
    apply_ok=1
    if command -v tfcmt >/dev/null 2>&1 && [ -n "${GITHUB_TOKEN:-}" ] && [ -n "${TFCMT_SHA:-}" ]; then
      tfcmt \
        -owner "${TFCMT_REPO_OWNER:?TFCMT_REPO_OWNER required}" \
        -repo "${TFCMT_REPO_NAME:?TFCMT_REPO_NAME required}" \
        -sha "${TFCMT_SHA}" \
        -config "${TFCMT_CONFIG:-$REPO_ROOT/.github/actions/iac/tfcmt.yaml}" \
        -var "target:${ARG2}" \
        -var "formal_status:${LAST_FORMAL_STATUS}" \
        apply -- tofu -chdir="$REPO_ROOT/$ARG2" apply -input=false -no-color "$ARG3" >/dev/null || apply_ok=0
    else
      tofu -chdir="$REPO_ROOT/$ARG2" apply -input=false -no-color "$ARG3" || apply_ok=0
    fi
    if [ "$apply_ok" -ne 1 ]; then
      echo "ERROR: INCOMPLETE APPLY on ${ARG2}; inspect state and run a fresh plan-summary before retrying" >&2
      exit 1
    fi
    post_rc=0
    tofu -chdir="$REPO_ROOT/$ARG2" plan -input=false -no-color -detailed-exitcode -out="$tmp_dir/post.tfplan" >/dev/null || post_rc=$?
    if [ "$post_rc" -eq 2 ]; then
      echo "ERROR: post-apply drift detected on ${ARG2}" >&2
      exit 1
    elif [ "$post_rc" -ne 0 ]; then
      echo "ERROR: post-apply verification plan failed on ${ARG2} (exit ${post_rc})" >&2
      exit "$post_rc"
    fi
    echo "PASS: post-apply zero-change plan verified on ${ARG2}"
    ;;
  *)
    echo "Usage: bash .github/actions/iac/run_iac_stack.sh <fmt-check|validate-all|plan-summary|pr-plan|apply> [stack_dir] [plan_file]" >&2
    exit 2
    ;;
esac
