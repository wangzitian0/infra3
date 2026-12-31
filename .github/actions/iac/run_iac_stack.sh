#!/bin/bash
# OpenTofu execution wrapper for Infra3 CI stacks using built-in OpenTofu 1.13 AES-GCM plan encryption (TF_ENCRYPTION).
# Usage:
#   bash .github/actions/iac/run_iac_stack.sh <fmt-check|validate-all>
#   bash .github/actions/iac/run_iac_stack.sh plan-summary <stack_dir> [plan_out]
#   bash .github/actions/iac/run_iac_stack.sh pr-plan <stack_dir> [plan_out]
#   bash .github/actions/iac/run_iac_stack.sh drift-plan <stack_dir>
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
  local key="${STATE_ENCRYPTION_KEY:-}"
  if [ "${#key}" -lt 16 ]; then
    echo "ERROR: STATE_ENCRYPTION_KEY must be at least 16 characters for OpenTofu plan/state encryption" >&2
    exit 2
  fi
  local bind_sha="${PLAN_BIND_SHA:-$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo local)}"
  local plan_key_json state_key_json r2_key="${AWS_SECRET_ACCESS_KEY:-}"
  plan_key_json="$(jq -Rn --arg k "${key}:${bind_sha}:${stack_rel}" '$k')"
  state_key_json="$(jq -Rn --arg k "${key}:state:${stack_rel}" '$k')"
  if [ "${#r2_key}" -ge 16 ] && [ "$r2_key" != "$key" ]; then
    local legacy_key_json
    legacy_key_json="$(jq -Rn --arg k "${r2_key}:state:${stack_rel}" '$k')"
    TF_ENCRYPTION="$(printf 'key_provider "pbkdf2" "plan_key" {\n  passphrase = %s\n}\nkey_provider "pbkdf2" "dedicated_state_key" {\n  passphrase = %s\n}\nkey_provider "pbkdf2" "state_key" {\n  passphrase = %s\n}\nmethod "aes_gcm" "plan_method" {\n  keys = key_provider.pbkdf2.plan_key\n}\nmethod "aes_gcm" "dedicated_state_method" {\n  keys = key_provider.pbkdf2.dedicated_state_key\n}\nmethod "aes_gcm" "state_method" {\n  keys = key_provider.pbkdf2.state_key\n}\nmethod "unencrypted" "migrate" {}\nplan {\n  method   = method.aes_gcm.plan_method\n  enforced = true\n}\nstate {\n  method = method.aes_gcm.dedicated_state_method\n  fallback {\n    method = method.aes_gcm.state_method\n    fallback {\n      method = method.unencrypted.migrate\n    }\n  }\n}\n' "$plan_key_json" "$state_key_json" "$legacy_key_json")"
  else
    TF_ENCRYPTION="$(printf 'key_provider "pbkdf2" "plan_key" {\n  passphrase = %s\n}\nkey_provider "pbkdf2" "dedicated_state_key" {\n  passphrase = %s\n}\nmethod "aes_gcm" "plan_method" {\n  keys = key_provider.pbkdf2.plan_key\n}\nmethod "aes_gcm" "dedicated_state_method" {\n  keys = key_provider.pbkdf2.dedicated_state_key\n}\nmethod "unencrypted" "migrate" {}\nplan {\n  method   = method.aes_gcm.plan_method\n  enforced = true\n}\nstate {\n  method = method.aes_gcm.dedicated_state_method\n  fallback {\n    method = method.unencrypted.migrate\n  }\n}\n' "$plan_key_json" "$state_key_json")"
  fi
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
    if [ -d "$REPO_ROOT/formal/engine" ]; then
      formal_root="$REPO_ROOT"
    elif cand_formal="$(cd "$SCRIPT_DIR/../../.." 2>/dev/null && pwd)" && [ -d "$cand_formal/formal/engine" ]; then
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
    "$py_bin" -P -m formal.engine verify-plan --stack "$stack_rel" --plan-json "$plan_json" || rc=$?
  # The policies (issue 496) run beside the older check, whatever it says: both must pass.
  if ! verify_policy_plan "$stack_rel" "$plan_json" "$rc" && { [ "$rc" -eq 0 ] || [ "$rc" -eq 2 ]; }; then
    rc=1
  fi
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

verify_policy_plan() {
  local policy_root="${INFRA3_POLICY_ROOT:-$SCRIPT_DIR/policy}" stack="$1" plan facts dir blob blobs
  # Only the policies beside this wrapper: the planned checkout may hold older ones.
  [ -d "$policy_root/lib" ] || { echo "ERROR: plan policies missing: ${policy_root}" >&2; return 1; }
  stack="${stack%/}"
  stack="${stack#./}"
  stack="${stack#stacks/}"
  dir="$(cd "$policy_root" && pwd)/stack/${stack//\//_}"
  if [ ! -d "$dir" ]; then
    # $3 is the older check's exit code: 2 means it does not cover this stack either.
    [ "$3" -eq 2 ] || { echo "ERROR: no plan policy directory for ${1}" >&2; return 1; }
    echo "POLICY_PLAN_CHECK: NOT_COVERED (${1})"
    return 0
  fi
  if [ -f "$dir/NOT_PORTED" ]; then
    ! compgen -G "$dir/*.rego" >/dev/null || { echo "ERROR: ${1} has policies and NOT_PORTED" >&2; return 1; }
    echo "POLICY_PLAN_CHECK: NOT_PORTED (${1}); the older check alone covers it"
    return 0
  fi
  plan="$(realpath -e "$2")" && facts="$(realpath -e "${INFRA3_FORMAL_ROOT:-$REPO_ROOT}/facts.yaml")" || return 1
  jq -e 'type == "object"' "$plan" >/dev/null || { echo "ERROR: plan JSON root must be an object" >&2; return 1; }
  # Run from the policy directory with a clean environment: the planned checkout sets no option.
  local conftest=(env -i PATH="$PATH" HOME="${HOME:-/tmp}" conftest test --no-color --parser json
    --policy "${dir%/stack/*}/lib" --policy "$dir" --data "$facts")
  if (cd "$dir" && printf '{}' | "${conftest[@]}" - >/dev/null 2>&1); then
    echo "ERROR: plan policies of ${1} accept an empty plan" >&2
    return 1
  fi
  (cd "$dir" && "${conftest[@]}" "$plan") || { echo "ERROR: plan policy check failed for ${1}" >&2; return 1; }
  blobs="$(jq -r '[.planned_values, .resource_changes[]?.change.after] | .. | objects | .compose_file? | strings | @base64' "$plan")" || return 1
  for blob in $blobs; do
    printf '%s' "$blob" | base64 -d | env -i PATH="$PATH" HOME="${HOME:-/tmp}" LANG=C.UTF-8 \
      yamllint -d '{rules: {key-duplicates: enable}}' - >/dev/null ||
      { echo "ERROR: plan policy check failed for ${1}: a compose file has a duplicate key or is not YAML" >&2; return 1; }
  done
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

plan_changeset_sha256() {
  # Every mutating resource change, no-op imports and moves included, with the value each one had
  # and would have: two plans that would write different values are not the same plan. The digest
  # is keyed, so the public PR comment gives no value away, not even to someone who guesses values.
  # The key is stretched from STATE_ENCRYPTION_KEY as for the state files (OpenTofu's pbkdf2
  # defaults: SHA-512, 600000 rounds), so a guess at it costs no less here. The four status and
  # size fields below are what a service reports: no release writes them, they change on their own.
  local key="${STATE_ENCRYPTION_KEY:-}"
  if [ "${#key}" -lt 16 ]; then
    echo "ERROR: STATE_ENCRYPTION_KEY must be at least 16 characters to compare plans" >&2
    return 2
  fi
  jq -cS 'def written: if type == "object" then del(.compose_status, .last_deployment_status, .file_size, .num_tables) else . end;
    [ (.resource_changes // [])[] | ((.change.importing // null) != null) as $imp | ((.previous_address // "") != "" and .previous_address != .address) as $mv | select(((.change.actions // []) != ["no-op"] and (.change.actions // []) != ["read"]) or $imp or $mv) | {address, previous_address: (.previous_address // ""), actions: (.change.actions // []), importing: $imp, before: (.change.before | written), after: (.change.after | written), after_unknown: (.change.after_unknown | written)} ] | sort_by([.address, .previous_address, (.actions | join(","))])' "$1" |
    python3 -I -c 'import hashlib, hmac, os, sys
key = hashlib.pbkdf2_hmac("sha512", os.environ["STATE_ENCRYPTION_KEY"].encode(), b"infra3-plan-changeset", 600_000)
print(hmac.new(key, sys.stdin.buffer.read(), hashlib.sha256).hexdigest())'
}

verify_pr_changeset() {
  local stack_rel="$1" plan_json="$2" actual_cs expected_cs bind_sha
  actual_cs="$(plan_changeset_sha256 "$plan_json")"
  bind_sha="${PLAN_BIND_SHA:-$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)}"
  if [ -n "${EXPECTED_CHANGESET_SHA256:-}" ]; then
    expected_cs="$EXPECTED_CHANGESET_SHA256"
  else
    [[ "$bind_sha" =~ ^[0-9a-f]{40}$ ]] || {
      echo "ERROR: verify-pr-changeset requires 40-char lowercase hex PLAN_BIND_SHA (got ${bind_sha})" >&2
      exit 1
    }
    if [ -z "${GITHUB_TOKEN:-}" ] || [ -z "${REPO:-${TFCMT_REPO_OWNER:-}}" ]; then
      echo "ERROR: verify-pr-changeset requires EXPECTED_CHANGESET_SHA256 or GITHUB_TOKEN+REPO" >&2
      exit 1
    fi
    command -v gh >/dev/null 2>&1 || { echo "ERROR: gh CLI is required for verify-pr-changeset" >&2; exit 1; }
    command -v jq >/dev/null 2>&1 || { echo "ERROR: jq is required for verify-pr-changeset" >&2; exit 1; }
    local repo_slug="${REPO:-${TFCMT_REPO_OWNER}/${TFCMT_REPO_NAME}}"
    local commit_sha="${GITHUB_COMMIT_SHA:-${TFCMT_SHA:-${SHA:-}}}"
    [ -n "$commit_sha" ] || { echo "ERROR: verify-pr-changeset requires commit SHA" >&2; exit 1; }
    local pr_meta pr_num pr_head merged_at
    pr_meta="$(GH_TOKEN="$GITHUB_TOKEN" gh api "repos/${repo_slug}/commits/${commit_sha}/pulls")"
    pr_num="$(printf '%s' "$pr_meta" | jq -r --arg sha "$commit_sha" '
      [.[] | select(.merged_at != null and .base.ref == "main" and .merge_commit_sha == $sha)] |
      if length == 1 then (.[0].number | tostring) else "" end')"
    if [ -z "$pr_num" ]; then
      echo "ERROR: expected exactly 1 merged PR to main for commit ${commit_sha}" >&2
      exit 1
    fi
    pr_head="${EXPECTED_PR_HEAD_SHA:-$(printf '%s' "$pr_meta" | jq -r --arg sha "$commit_sha" '
      [.[] | select(.merged_at != null and .base.ref == "main" and .merge_commit_sha == $sha)] |
      if length == 1 then (.[0].head.sha // "") else "" end')}"
    [[ "$pr_head" =~ ^[0-9a-f]{40}$ ]] || {
      echo "ERROR: verify-pr-changeset requires 40-char lowercase hex PR head SHA for PR #${pr_num} (got ${pr_head})" >&2
      exit 1
    }
    # R-018: the owner approves a release PR, so it must change the pin, and only what was on it
    # at the merge counts.
    local pr_files
    pr_files="$(GH_TOKEN="$GITHUB_TOKEN" gh api --paginate "repos/${repo_slug}/pulls/${pr_num}/files?per_page=100")" || {
      echo "ERROR: cannot list the files of PR #${pr_num}" >&2
      exit 1
    }
    printf '%s' "$pr_files" | jq -es 'add | any(.[]; .filename == "production.json")' >/dev/null || {
      echo "ERROR: PR #${pr_num} does not change production.json, so it is not a release PR" >&2
      exit 1
    }
    merged_at="$(printf '%s' "$pr_meta" | jq -r --argjson n "$pr_num" '.[] | select(.number == $n) | .merged_at')"
    expected_cs="$(GH_TOKEN="$GITHUB_TOKEN" gh api --paginate "repos/${repo_slug}/issues/${pr_num}/comments?per_page=100" | jq -rs \
      --arg stack "$stack_rel" --arg head "$pr_head" --arg iac "$bind_sha" --arg merged "$merged_at" '
      ("- Plan changeset (`" + $stack + "` head=`" + $head + "` iac=`" + $iac + "`): `") as $p |
      add |
      map(select((.user.login // "") == "github-actions[bot]" or (.performed_via_github_app.slug // "") == "github-actions")) |
      map(select((.updated_at | type) == "string" and .updated_at <= $merged) | (.body // "")) |
      map(
        split("\n")[] | gsub("^\\s+|\\s+$"; "") |
        select(startswith($p) and endswith("`")) |
        .[($p | length):-1] | select(test("^[0-9a-f]{64}$"))
      ) | if length > 0 then .[-1] else "" end')"
    if [ -z "$expected_cs" ]; then
      echo "ERROR: PR #${pr_num} has no verified github-actions[bot] plan changeset marker for target=${stack_rel} head=${pr_head} iac=${bind_sha}" >&2
      exit 1
    fi
  fi
  if [ "$expected_cs" != "$actual_cs" ]; then
    echo "ERROR: plan changeset drift detected on ${stack_rel} (approved ${expected_cs}, actual ${actual_cs}); re-run PR plan before merging" >&2
    exit 1
  fi
  echo "PASS: PR plan changeset verified on ${stack_rel} (${actual_cs})"
}

preview_teardown() {
  local run_id="$1" pdir="$2" cid net
  if command -v docker >/dev/null 2>&1; then
    while IFS= read -r cid; do
      if [ -n "$cid" ]; then
        docker rm -fv "$cid" >/dev/null 2>&1 || true
      fi
    done < <(docker ps -a --format '{{.ID}} {{.Names}}' 2>/dev/null | awk -v p="infra3-preview-${run_id}-" 'index($2, p) == 1 {print $1}')
    while IFS= read -r net; do
      if [ -n "$net" ]; then
        docker network rm "$net" >/dev/null 2>&1 || true
      fi
    done < <(docker network ls --format '{{.Name}}' 2>/dev/null | awk -v p="infra3-preview-${run_id}-" 'index($0, p) == 1 {print $0}')
    while IFS= read -r vol; do
      if [ -n "$vol" ]; then
        docker volume rm "$vol" >/dev/null 2>&1 || true
      fi
    done < <(docker volume ls --format '{{.Name}}' 2>/dev/null | awk -v p="infra3-preview-${run_id}-" 'index($0, p) == 1 {print $0}')
  fi
  case "$pdir" in
    ""|"/") ;;
    *)
      if [ -e "$pdir" ]; then
        if [ -f "$pdir/.created-dokploy-network" ] || [ "${CI:-}" = "true" ]; then
          if command -v docker >/dev/null 2>&1; then
            docker network rm dokploy-network >/dev/null 2>&1 || true
          fi
        fi
        case "$(basename -- "$pdir")" in
          infra3-preview-*)
            rm -rf -- "$pdir" 2>/dev/null || sudo rm -rf -- "$pdir" 2>/dev/null || true
            ;;
          *)
            rm -rf -- "$pdir"
            ;;
        esac
      fi
      ;;
  esac
}

preview_run_train() {
  python3 - "$REPO_ROOT" "$1" "$2" "$SCRIPT_DIR" <<'PY'
import json, os, re, secrets, subprocess, sys
from pathlib import Path
import yaml

repo_root, pdir, run_id = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
sys.path.insert(0, sys.argv[4])
import train
sys.path.insert(0, str(repo_root))
from lib.names import encode as names_encode
prod_pin = json.loads((repo_root / "production.json").read_text(encoding="utf-8"))
prev_apps = prod_pin.get("apps") or {}
dry_run = os.environ.get("PREVIEW_DRY_RUN") == "1"
# The App, as it is seen from inside its own container.
app_url = "http://127.0.0.1:8000"
# Names only: the App image defines each stand-in and its variables (`infra2_sdk.testkit`).
standin_names = ("otlp", "openpanel", "llm", "mail", "oauth")
# The services those stand-ins are made of; "otlp" also brings the collector's reader.
standin_services = {*standin_names, "otlp-signals"}
# What a stand-in of the SDK may ask of compose. No port, mount of the host or privilege.
standin_keys = {
    "command", "depends_on", "environment", "healthcheck", "image", "init", "networks", "restart", "user", "volumes",
}

def parse_compose_img(app: str) -> tuple[str, str, str, dict]:
    cpath = repo_root / "services" / app / "compose.yaml"
    if not cpath.is_file():
        sys.exit(f"ERROR: missing services/{app}/compose.yaml for preview train")
    data = yaml.safe_load(cpath.read_text(encoding="utf-8"))
    svcs = data.get("services") if isinstance(data, dict) else None
    if not isinstance(svcs, dict) or not isinstance(svcs.get("app"), dict):
        sys.exit(f"ERROR: services/{app}/compose.yaml missing services.app")
    try:
        return (*train.app_image(data, app), svcs)
    except ValueError as error:
        sys.exit(f"ERROR: {error}")

def semver_tuple(ver: str) -> tuple[int, int, int]:
    m = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", ver.strip())
    if not m:
        raise ValueError(f"invalid strict semver (expected vX.Y.Z): {ver!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))

def mk_writable_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o777)

def write_private_yaml(path: Path, doc: dict) -> None:
    path.write_text(yaml.safe_dump(doc, sort_keys=False, width=4096), encoding="utf-8")
    os.chmod(path, 0o600)

def compose_run(project: str, files: list[Path], env: dict[str, str], args: list[str]) -> subprocess.CompletedProcess:
    cmd = ["docker", "compose", "-p", project]
    for f in files:
        cmd.extend(["-f", str(f)])
    cmd.extend(args)
    return subprocess.run(cmd, env=env, text=True, check=False)

def dump_and_down(project: str, files: list[Path], env: dict[str, str]) -> None:
    compose_run(project, files, env, ["ps", "-a"])
    compose_run(project, files, env, ["logs", "--no-color", "--tail", "60"])
    compose_run(project, files, env, ["down", "-v", "--remove-orphans"])

failed_apps = {x.strip() for x in (os.environ.get("PREVIEW_SIMULATED_FAIL_APPS") or "").split(",") if x.strip()}
lg_raw = (os.environ.get("PREVIEW_LAST_GREEN_JSON") or "").strip()
last_green = json.loads(lg_raw) if lg_raw else prev_apps

head_sha = (os.environ.get("PREVIEW_HEAD_SHA") or "").strip() or subprocess.check_output(
    ["git", "-C", str(repo_root), "rev-parse", "HEAD"], text=True
).strip()
iac_diff = head_sha != str(prod_pin.get("iac") or "")

def repo_file(path: str) -> str | None:
    file = repo_root / path
    return file.read_text(encoding="utf-8") if file.is_file() else None

# The repository says which apps a train holds; production.json only gives an app that production
# already runs its rollback version.
try:
    train_names = sorted(train.train_apps(repo_file))
except ValueError as error:
    sys.exit(f"ERROR: {error}")
meta_by_app: dict[str, tuple[str, dict]] = {}
resolved_apps: dict[str, dict] = {}
pinned_back: list[str] = []

def rollback_of(app: str) -> dict | None:
    """The last green version at or above the production pin; None when the app has no pin."""
    pin, fb = prev_apps.get(app), last_green.get(app)
    if not pin or not fb or semver_tuple(fb["version"]) < semver_tuple(pin["version"]):
        return None
    return fb

def floor_of(app: str) -> str:
    pin = prev_apps.get(app)
    return pin["version"] if pin else "no production pin"

for app in train_names:
    repo_prefix, ver, digest, svcs = parse_compose_img(app)
    meta_by_app[app] = (repo_prefix, svcs)
    if dry_run and app in failed_apps:
        fb = rollback_of(app)
        if not fb:
            sys.exit(f"ERROR: red app {app} has no last_green >= prod_pin ({floor_of(app)})")
        resolved_apps[app] = fb
        pinned_back.append(app)
    else:
        resolved_apps[app] = {"version": ver, "images": {"app": digest}}

if dry_run and failed_apps and len(pinned_back) == len(train_names) and not iac_diff:
    print("PREVIEW_ALL_APPS_RED_NO_TAG", file=sys.stderr)
    sys.exit(1)

pdir.mkdir(parents=True, exist_ok=True)
os.chmod(pdir, 0o700)
pg_pw = secrets.token_hex(12)
redis_pw = secrets.token_hex(12)
s3_ak = secrets.token_hex(12)
s3_sk = secrets.token_hex(12)

rustfs_override = pdir / "rustfs.override.yaml"
rustfs_env_script = (
    f"printf 'export RUSTFS_ACCESS_KEY={s3_ak}\\nexport RUSTFS_SECRET_KEY={s3_sk}\\n' "
    "> /secrets/app.env && chmod 0444 /secrets/app.env && echo ok > /tmp/.token && exec tail -f /dev/null"
)
write_private_yaml(
    rustfs_override,
    {
        "services": {
            "vault-agent": {
                "entrypoint": ["sh", "-c", rustfs_env_script],
                "healthcheck": {
                    "test": ["CMD-SHELL", "test -s /secrets/app.env && test -s /tmp/.token || exit 1"],
                    "interval": "2s",
                    "timeout": "2s",
                    "retries": 10,
                    "start_period": "1s",
                },
            },
            "s3": {
                "healthcheck": {
                    "interval": "3s",
                    "timeout": "3s",
                    "retries": 25,
                    "start_period": "2s",
                },
            },
        }
    },
)

def build_app_override(
    app: str, ver: str, digest: str, standins: dict | None = None, standin_env: str = ""
) -> Path:
    repo_prefix, svcs = meta_by_app[app]
    app_env_lines = [
        "export POSTGRES_USER='todo'",
        f"export POSTGRES_PASSWORD='{pg_pw}'",
        "export POSTGRES_DB='todo'",
        f"export DATABASE_URL='postgresql://todo:{pg_pw}@postgres:5432/todo'",
        f"export REDIS_PASSWORD='{redis_pw}'",
        f"export REDIS_URL='redis://:{redis_pw}@redis:6379/0'",
        f"export S3_ACCESS_KEY='{s3_ak}'",
        f"export S3_SECRET_KEY='{s3_sk}'",
    ]
    if standins:
        app_env_lines.append(f"export APP_PUBLIC_URL='{app_url}'")
        app_env_lines.append(f"export AUTH_TOKEN_SECRET='{secrets.token_hex(32)}'")
    app_env = "".join(f"{line}\n" for line in app_env_lines) + standin_env
    # A quoted here-document keeps each value as it is: one may hold quotes or span lines.
    app_env_script = (
        "cat > /secrets/app.env <<'PREVIEW_APP_ENV' && chmod 0444 /secrets/app.env"
        " && echo ok > /tmp/.token && exec tail -f /dev/null\n"
        f"{app_env}PREVIEW_APP_ENV\n"
    ).replace("$", "$$")  # compose reads `$$` as `$`
    ov_svcs: dict[str, dict] = {
        "vault-agent": {
            "entrypoint": ["sh", "-c", app_env_script],
            "healthcheck": {
                "test": ["CMD-SHELL", "test -s /secrets/app.env && test -s /tmp/.token || exit 1"],
                "interval": "2s",
                "timeout": "2s",
                "retries": 10,
                "start_period": "1s",
            },
        }
    }
    of_app = [
        name
        for name, body in svcs.items()
        if isinstance(body, dict) and str(body.get("image") or "").startswith(f"{repo_prefix}:")
    ]
    for sname in of_app:
        ov_svcs.setdefault(sname, {})["image"] = f"{repo_prefix}:{ver}@{digest}"
    if "s3-init" in svcs:
        ov_svcs.setdefault("s3-init", {})["networks"] = ["egress", "dokploy-network"]
    if "postgres" in svcs:
        ov_svcs.setdefault("postgres", {})["healthcheck"] = {
            "interval": "2s", "timeout": "3s", "retries": 25, "start_period": "2s"
        }
    if "redis" in svcs:
        ov_svcs.setdefault("redis", {})["healthcheck"] = {
            "interval": "2s", "timeout": "3s", "retries": 25, "start_period": "1s"
        }
    if "app" in svcs:
        ov_svcs.setdefault("app", {})["healthcheck"] = {
            "interval": "3s", "timeout": "5s", "retries": 30, "start_period": "5s"
        }
    if standins:
        for sname in of_app:
            joined = ov_svcs[sname].get("networks", [])
            ov_svcs[sname]["networks"] = [*joined, "standins"]
        # `otlp` has no healthcheck of its own: its reader `otlp-signals` answers for it.
        ov_svcs.setdefault("app", {})["depends_on"] = {
            name: {"condition": "service_healthy" if "healthcheck" in body else "service_started"}
            for name, body in standins.items()
        }
    ov_path = pdir / f"{app}.override.yaml"
    write_private_yaml(ov_path, {"services": ov_svcs})
    return ov_path

for app, spec in sorted(resolved_apps.items()):
    build_app_override(app, spec["version"], spec["images"]["app"])

if dry_run:
    summary = {
        "iac_sha": head_sha,
        "pinned_back": pinned_back,
        "apps": resolved_apps,
        "environment": "preview",
        "work_dir": str(pdir),
    }
    print(f"PREVIEW_DRY_RUN {json.dumps(summary, sort_keys=True)}")
    sys.exit(0)

base_env = {k: v for k, v in os.environ.items() if k in {"PATH", "HOME", "TMPDIR", "LANG", "DOCKER_HOST", "DOCKER_CONFIG"}}
net_chk = subprocess.run(["docker", "network", "inspect", "dokploy-network"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
if net_chk.returncode != 0:
    subprocess.run(["docker", "network", "create", "dokploy-network"], stdout=subprocess.DEVNULL, check=True)
    (pdir / ".created-dokploy-network").write_text("1\n", encoding="utf-8")

rustfs_data = pdir / "data" / "rustfs"
mk_writable_dir(rustfs_data)
rustfs_proj = f"infra3-preview-{run_id}-rustfs"
rustfs_files = [repo_root / "services" / "rustfs" / "compose.yaml", rustfs_override]
def parse_service_version(app: str, service_name: str) -> str:
    cpath = repo_root / "services" / app / "compose.yaml"
    data = yaml.safe_load(cpath.read_text(encoding="utf-8"))
    img = str(data["services"][service_name]["image"]).strip()
    m = re.fullmatch(r".+:v?(\d+\.\d+\.\d+)@sha256:[0-9a-f]{64}", img)
    if not m:
        sys.exit(f"ERROR: services/{app}/compose.yaml {service_name} image lacks semver@sha256 (got {img!r})")
    return f"v{m.group(1)}"

rustfs_ver = parse_service_version("rustfs", "s3")
rustfs_env = {
    **base_env,
    "ENVIRONMENT": "preview",
    "PUBLIC_DOMAIN": f"preview-{run_id}-rustfs.invalid",
    "APP_CONTAINER": rustfs_proj,
    "VAULT_AGENT_CONTAINER": f"{rustfs_proj}-vault",
    "VAULT_ADDR": "http://127.0.0.1:8200",
    "SECRET_PATH": names_encode("rustfs", "preview", rustfs_ver, "secret_path:app"),
    "DATA_PATH": str(rustfs_data),
}
print(f"==> preview booting blank-store {rustfs_proj}", flush=True)
up_s3 = compose_run(rustfs_proj, rustfs_files, rustfs_env, ["up", "-d", "--wait", "--wait-timeout", "120"])
if up_s3.returncode != 0:
    dump_and_down(rustfs_proj, rustfs_files, rustfs_env)
    sys.exit(1)

def image_output(image: str, *command: str) -> str | None:
    """What a command of the image prints, run with no network; None when it cannot run."""
    res = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", image, *command],
        env=base_env, capture_output=True, text=True, check=False,
    )
    if res.returncode == 0:
        return res.stdout
    print(f"FAIL: cannot run {command} in {image}: {res.stderr.strip()}", file=sys.stderr, flush=True)
    return None

def has_check(image: str) -> bool | None:
    """Whether the image has /app/check.py; None when it cannot be told."""
    probe = "import os; print(os.path.isfile('/app/check.py'))"
    answer = (image_output(image, "python", "-c", probe) or "").strip()
    if answer in ("True", "False"):
        return answer == "True"
    print(f"FAIL: cannot tell whether {image} has /app/check.py", file=sys.stderr, flush=True)
    return None

def refusal(doc: object, network: str, base: dict) -> str:
    """What the image's stand-in compose file asks beyond a stand-in's needs; "" when nothing."""
    if not isinstance(doc, dict):
        return "it is not a mapping"
    for key in doc:
        if key not in ("services", "volumes", "networks"):
            return f"top-level key {key!r}"
    if doc.get("networks") != {"standins": {"name": network, "external": True}}:
        return "top-level key 'networks': only the network that was passed"
    services, volumes = doc.get("services"), doc.get("volumes", {})
    if not isinstance(services, dict) or not isinstance(volumes, dict):
        return "services and volumes must be mappings"
    for name, value in volumes.items():
        # A named volume of its own: no driver option, and not one that the App's stack declares.
        if value or name in (base.get("volumes") or {}) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", str(name)):
            return f"volume {name!r}"
    for name, body in services.items():
        if name not in standin_services or name in base["services"] or not isinstance(body, dict):
            return f"service {name!r}"
        for key in body:
            if key not in standin_keys:
                return f"service {name!r} key {key!r}"
        if body.get("networks") != ["standins"]:
            return f"service {name!r} key 'networks'"
        mounts = body.get("volumes", [])
        if not isinstance(mounts, list):
            return f"service {name!r} key 'volumes'"
        for mount in mounts:
            source, _, target = str(mount).partition(":")
            if source not in volumes or not re.fullmatch(r"/[A-Za-z0-9_./-]*(:ro)?", target):
                return f"service {name!r} volume {mount!r}"
    return ""

def app_passes(app: str, ver: str, container: str, has_journey: bool) -> bool:
    gate_cmd = (
        f"if [ -f /app/gate.py ]; then "
        f"exec python /app/gate.py {app_url} --service '{app}/preview' --expected-version '{ver}'; "
        f"else python -c \"import urllib.request; assert urllib.request.urlopen('{app_url}/health', timeout=5).status == 200\"; fi"
    )
    gate = subprocess.run(["docker", "exec", container, "sh", "-c", gate_cmd], text=True, check=False)
    if gate.returncode != 0:
        return False
    print(f"PASS: gate: {app_url} passed ({app}/preview {ver})", flush=True)
    if not has_journey:
        print("NOT CHECKED journey: the image has no check.py", flush=True)
        return True
    # The App's own journey, then what it left in the stand-ins.
    check_cmd = f". /secrets/app.env && exec python /app/check.py {app_url} --summary"
    check = subprocess.run(
        ["docker", "exec", container, "sh", "-c", check_cmd], capture_output=True, text=True, check=False
    )
    print(check.stdout, end="", flush=True)
    print(check.stderr, end="", file=sys.stderr, flush=True)
    lines = check.stdout.splitlines()
    # Each thing can be read from a stand-in, so NOT CHECKED fails here too, and so does silence.
    unchecked = any(line.startswith("NOT CHECKED") for line in lines)
    if check.returncode != 0 or unchecked or not any(line.startswith("PASS ") for line in lines):
        print(f"FAIL: journey: {app}/preview {ver} (check.py exit {check.returncode})", flush=True)
        return False
    print(f"PASS: journey: {app}/preview {ver}", flush=True)
    return True

def run_app_smoke(app: str, ver: str, digest: str, data_subdir: str) -> bool:
    data_root = pdir / "data" / data_subdir
    mk_writable_dir(data_root / "postgres")
    mk_writable_dir(data_root / "redis")
    proj = f"infra3-preview-{run_id}-{app}"
    app_container = proj
    repo_prefix = meta_by_app[app][0]
    image = f"{repo_prefix}:{ver}@{digest}"
    has_journey = has_check(image)
    if has_journey is None:
        return False
    prod = prev_apps.get(app)
    # Only the production pin, which already runs, may boot without a journey.
    if not has_journey and (not prod or image != f"{repo_prefix}:{prod['version']}@{prod['images']['app']}"):
        print(f"FAIL: journey: {app}/preview {ver} has no check.py: only the production pin may run without it", flush=True)
        return False
    standins, standin_env, standin_files, network = None, "", [], ""
    if has_journey:
        network = f"{proj}-standins"
        testkit = ("python", "-m", "infra2_sdk.testkit")
        fragment = image_output(image, *testkit, "fragment", "--network", network, *standin_names)
        standin_env = image_output(image, *testkit, "fragment-env", *standin_names)
        if fragment is None or standin_env is None:
            return False
        doc = yaml.safe_load(fragment)
        base = yaml.safe_load((repo_root / "services" / app / "compose.yaml").read_text(encoding="utf-8"))
        if why := refusal(doc, network, base):
            print(f"FAIL: refused the stand-ins of {image}: {why}", file=sys.stderr, flush=True)
            return False
        standins = doc["services"]
        standin_files = [pdir / f"{app}.standins.yaml"]
        write_private_yaml(standin_files[0], doc)  # compose reads what was checked, not the text
        subprocess.run(["docker", "network", "create", "--internal", network], stdout=subprocess.DEVNULL, check=True)
    ov_path = build_app_override(app, ver, digest, standins, standin_env)
    files = [repo_root / "services" / app / "compose.yaml", ov_path, *standin_files]
    env = {
        **base_env,
        "ENVIRONMENT": "preview",
        "SERVICE_VERSION": ver,
        "IMAGE_DIGEST": digest,
        "INFRA_SERVICE_ID": f"{app}/preview",
        "PUBLIC_DOMAIN": f"preview-{run_id}-{app}.invalid",
        "APP_CONTAINER": app_container,
        "VAULT_AGENT_CONTAINER": f"{proj}-vault",
        "POSTGRES_CONTAINER": f"{proj}-postgres",
        "REDIS_CONTAINER": f"{proj}-redis",
        "VAULT_ADDR": "http://127.0.0.1:8200",
        "SECRET_PATH": names_encode(app, "preview", ver, "secret_path:app"),
        "DATA_ROOT": str(data_root),
        "PORT": "8000",
        "S3_ENDPOINT": f"http://{rustfs_proj}:9000",
        "S3_BUCKET": names_encode(app, "preview", ver, "s3_target").rsplit("/", 1)[1],
        "S3_REGION": "us-east-1",
        "OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:14318",
        "OTEL_SERVICE_NAME": f"infra3-{app}-preview",
    }
    print(f"==> preview booting blank-store {proj} ({ver})", flush=True)
    up = compose_run(proj, files, env, ["up", "-d", "--wait", "--wait-timeout", "180"])
    passed = up.returncode == 0 and app_passes(app, ver, app_container, has_journey)
    if passed:
        compose_run(proj, files, env, ["down", "-v", "--remove-orphans"])
    else:
        dump_and_down(proj, files, env)
    if network:
        subprocess.run(["docker", "network", "rm", network], stdout=subprocess.DEVNULL, check=False)
    return passed

try:
    for app in sorted(resolved_apps):
        spec = resolved_apps[app]
        ver, digest = spec["version"], spec["images"]["app"]
        if run_app_smoke(app, ver, digest, app):
            continue
        fb = rollback_of(app)
        if not fb:
            sys.exit(f"ERROR: preview failed for {app} and no last_green >= prod_pin ({floor_of(app)})")
        fb_ver, fb_digest = fb["version"], fb["images"]["app"]
        if (fb_ver, fb_digest) == (ver, digest):
            sys.exit(f"ERROR: preview failed for {app} ({ver}) with no distinct rollback candidate")
        if not run_app_smoke(app, fb_ver, fb_digest, f"{app}-fb"):
            sys.exit(f"ERROR: preview rollback candidate failed for {app} ({fb_ver})")
        resolved_apps[app] = fb
        pinned_back.append(app)
finally:
    compose_run(rustfs_proj, rustfs_files, rustfs_env, ["down", "-v", "--remove-orphans"])
if pinned_back and len(pinned_back) == len(train_names) and not iac_diff:
    print("PREVIEW_ALL_APPS_RED_NO_TAG", file=sys.stderr)
    sys.exit(1)
# The rollback was booted and reported above. A candidate failed, so the run is red and hands on
# no manifest.
if pinned_back:
    sys.stdout.flush()
    sys.exit(f"ERROR: preview candidate failed for {', '.join(pinned_back)}; the last green version booted")
# What this run verified. The workflow hands this file to the `train` job; no container mounts it.
manifest = json.dumps({"iac": head_sha, "apps": resolved_apps}, sort_keys=True)
if manifest_file := os.environ.get("PREVIEW_MANIFEST_FILE"):
    Path(manifest_file).write_text(manifest + "\n", encoding="utf-8")
print(f"PREVIEW_OK {manifest}")
PY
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
  plan-changeset-sha256)
    [ -s "$ARG2" ] || { echo "ERROR: plan-changeset-sha256 requires <plan_json>" >&2; exit 2; }
    plan_changeset_sha256 "$ARG2"
    ;;
  verify-pr-changeset)
    if [ -z "$ARG2" ] || [ ! -s "$ARG3" ]; then
      echo "ERROR: verify-pr-changeset requires <stack_dir> <plan_json>" >&2
      exit 2
    fi
    verify_pr_changeset "$ARG2" "$ARG3"
    ;;
  preview-train)
    umask 077
    run_id="$(printf '%s' "${GITHUB_RUN_ID:-local}" | tr -cd 'a-zA-Z0-9-')"
    [ -n "$run_id" ] || run_id="local"
    pdir="${PREVIEW_WORK_DIR:-${RUNNER_TEMP:-/tmp}/infra3-preview-${run_id}}"
    preview_run_train "$pdir" "$run_id"
    ;;
  preview-teardown)
    umask 077
    run_id="$(printf '%s' "${GITHUB_RUN_ID:-local}" | tr -cd 'a-zA-Z0-9-')"
    [ -n "$run_id" ] || run_id="local"
    pdir="${PREVIEW_WORK_DIR:-${RUNNER_TEMP:-/tmp}/infra3-preview-${run_id}}"
    preview_teardown "$run_id" "$pdir"
    echo "PREVIEW_TEARDOWN_COMPLETE prefix=infra3-preview-${run_id}-"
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
      cs_sha="$(plan_changeset_sha256 "$tmp_dir/plan.json")"
      tfcmt \
        -owner "${TFCMT_REPO_OWNER:?TFCMT_REPO_OWNER required}" \
        -repo "${TFCMT_REPO_NAME:?TFCMT_REPO_NAME required}" \
        -pr "${TFCMT_PR_NUMBER}" \
        -config "${TFCMT_CONFIG:-$REPO_ROOT/.github/actions/iac/tfcmt.yaml}" \
        -var "target:${ARG2}" \
        -var "formal_status:${LAST_FORMAL_STATUS}" \
        -var "destroy_targets:${d_targets:-none}" \
        -var "changeset_sha256:${cs_sha}" \
        -var "pr_head_sha:${PR_HEAD_SHA:-${PLAN_BIND_SHA:-unknown}}" \
        -var "bind_sha:${PLAN_BIND_SHA:-unknown}" \
        plan --patch --disable-label -- tofu -chdir="$REPO_ROOT/$ARG2" show -no-color "$plan_out" >/dev/null
    fi
    ;;
  drift-plan)
    # Read-only check of one stack against its real state: no state lock, no plan file, no plan
    # output. Exit 0 = matches, 2 = differs, anything else = could not tell. The result line is
    # written only after `tofu plan` ran, so an earlier failure never reads as a difference.
    [ -n "$ARG2" ] || { echo "ERROR: drift-plan requires <stack_dir>" >&2; exit 1; }
    configure_plan_encryption "$ARG2"
    start_dokploy_tcp_tunnel
    tmp_dir="$(mktemp -d)"
    chmod 700 "$tmp_dir"
    tofu -chdir="$REPO_ROOT/$ARG2" init -input=false -no-color >/dev/null
    plan_rc=0
    tofu -chdir="$REPO_ROOT/$ARG2" plan -lock=false -input=false -no-color -detailed-exitcode >/dev/null 2>"$tmp_dir/plan.err" || plan_rc=$?
    if [ "$plan_rc" -ne 0 ] && [ "$plan_rc" -ne 2 ]; then
      grep -E '^(Error:|  on )' "$tmp_dir/plan.err" >&2 || true
    fi
    if [ -n "${DRIFT_RESULTS_FILE:-}" ]; then
      printf '%s=%s\n' "$ARG2" "$plan_rc" >>"$DRIFT_RESULTS_FILE"
    fi
    echo "DRIFT_PLAN: ${ARG2} exit=${plan_rc}"
    exit "$plan_rc"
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
    if [ "${REQUIRE_PR_CHANGESET_MATCH:-0}" = "1" ]; then
      # An apply that requires a match reads it from the release PR, never from the environment.
      unset EXPECTED_CHANGESET_SHA256 EXPECTED_PR_HEAD_SHA
      verify_pr_changeset "$ARG2" "$tmp_dir/plan.json"
    fi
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
    echo "Usage: bash .github/actions/iac/run_iac_stack.sh <fmt-check|validate-all|plan-summary|pr-plan|drift-plan|apply> [stack_dir] [plan_file]" >&2
    exit 2
    ;;
esac
