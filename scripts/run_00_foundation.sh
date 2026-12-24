#!/bin/bash
# Safe wrapper for stacks/00-foundation on the out-of-pool L2 operator workstation.
# Reads required fields from 1Password strictly in memory (never prints secrets or writes .tfvars).
# Usage: bash scripts/run_00_foundation.sh <fmt-check|init|validate|plan|plan-summary|plan-inspect|apply> [--confirm-approved-sha <40-hex>]
set -euo pipefail
set +x

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
STACK_DIR="$REPO_ROOT/stacks/00-foundation"
WS_DIR="${WS_PATH:-$HOME/agent_agy}"
OP_BIN="${INFRA3_OP_BIN:-$WS_DIR/.ws/bin/op}"
OP_TOKEN_FILE="${INFRA3_OP_TOKEN_FILE:-$WS_DIR/.ws/secrets/op-service-account.token}"

CMD="${1:-}"
shift || true
APPROVED_SHA=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --confirm-approved-sha)
      [ "$#" -ge 2 ] || { echo "ERROR: --confirm-approved-sha requires a 40-char SHA" >&2; exit 2; }
      APPROVED_SHA="$2"
      shift
      ;;
    *) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

case "$CMD" in
  fmt-check)
    exec tofu -chdir="$STACK_DIR" fmt -check
    ;;
  init|validate|plan|plan-summary|plan-inspect|apply)
    ;;
  *)
    echo "Usage: bash scripts/run_00_foundation.sh <fmt-check|init|validate|plan|plan-summary|plan-inspect|apply> [--confirm-approved-sha <40-hex>]" >&2
    exit 2
    ;;
esac

if [ "$CMD" = "apply" ]; then
  if ! printf '%s' "$APPROVED_SHA" | grep -Eq '^[0-9a-f]{40}$'; then
    echo "ERROR: apply requires --confirm-approved-sha <40-char-hex-sha>" >&2
    exit 2
  fi
  head_sha="$(git -C "$REPO_ROOT" rev-parse HEAD)"
  if [ "$head_sha" != "$APPROVED_SHA" ]; then
    echo "ERROR: HEAD ($head_sha) does not match approved SHA ($APPROVED_SHA)" >&2
    exit 1
  fi
  if [ -n "$(git -C "$REPO_ROOT" status --porcelain)" ]; then
    echo "ERROR: working tree is dirty; refusing to apply unreviewed edits" >&2
    exit 1
  fi
fi

command -v tofu >/dev/null 2>&1 || { echo "ERROR: tofu CLI missing" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "ERROR: jq missing" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 CLI missing" >&2; exit 1; }
[ -x "$OP_BIN" ] || { echo "ERROR: 1Password wrapper missing or not executable: $OP_BIN" >&2; exit 1; }
[ -s "$OP_TOKEN_FILE" ] || { echo "ERROR: 1Password service account token file missing: $OP_TOKEN_FILE" >&2; exit 1; }

VAULT_ID="$("$OP_BIN" vault list --format json | jq -r 'if type == "array" and length == 1 then .[0].id else "" end')"
[ -n "$VAULT_ID" ] || { echo "ERROR: expected exactly 1 visible 1Password vault" >&2; exit 1; }

ITEMS_JSON="$("$OP_BIN" item list --vault "$VAULT_ID" --format json)"

item_json_by_title() {
  local title="$1" required="${2:-1}" item_id
  item_id="$(printf '%s' "$ITEMS_JSON" | jq -r --arg t "$title" 'map(select(.title == $t)) | if length == 1 then .[0].id else "" end')"
  if [ -z "$item_id" ]; then
    if [ "$required" = "1" ]; then
      echo "ERROR: required 1Password item not found (or ambiguous): $title" >&2
      exit 1
    fi
    return 1
  fi
  "$OP_BIN" item get "$item_id" --vault "$VAULT_ID" --format json
}

field_val() {
  local json="$1" label="$2" required="${3:-1}" val
  val="$(printf '%s' "$json" | jq -r --arg l "$label" '([.fields[]? | select(.label == $l) | .value] | first) // ""')"
  if [ -z "$val" ] && [ "$required" = "1" ]; then
    echo "ERROR: required 1Password field missing: $label" >&2
    exit 1
  fi
  printf '%s' "$val"
}

pve_item="$(item_json_by_title "infra3/ci/pve-token")"
cf_item="$(item_json_by_title "infra3/ci/cloudflare-tokens")"
cloud_item="$(item_json_by_title "infra3/env/CLOUD_SECRETS")"
id_item="$(item_json_by_title "infra3/env/IDENTITY")"
hw_item="$(item_json_by_title "infra3/env/HOST_ISP_HW")"
net_item="$(item_json_by_title "infra3/env/NETWORK")"
ssh_item="$(item_json_by_title "ops00/ssh-key")"

pve_token_id="$(field_val "$pve_item" "PVE_TOKEN_ID")"
pve_token_secret="$(field_val "$pve_item" "PVE_TOKEN_SECRET")"
ssh_pub_primary="$(field_val "$ssh_item" "public_key")"

ssh_keys_json="$(jq -n --arg k1 "$ssh_pub_primary" '[$k1 | select(length > 0)]')"
if infra_ssh_item="$(item_json_by_title "Infra-SSH" 0)"; then
  ssh_pub_secondary="$(field_val "$infra_ssh_item" "public key" 0)"
  if [ -n "$ssh_pub_secondary" ]; then
    ssh_keys_json="$(jq -n --arg k1 "$ssh_pub_primary" --arg k2 "$ssh_pub_secondary" '[$k1, $k2] | map(select(length > 0)) | unique')"
  fi
fi

AWS_ACCESS_KEY_ID="$(field_val "$cf_item" "R2_STATE_PROD_ACCESS_KEY_ID")"
AWS_SECRET_ACCESS_KEY="$(field_val "$cf_item" "R2_STATE_PROD_SECRET_ACCESS_KEY")"
AWS_ENDPOINT_URL_S3="$(field_val "$cf_item" "R2_S3_ENDPOINT")"
AWS_REGION="auto"

TF_VAR_pve_api_endpoint="$(field_val "$pve_item" "PVE_API_ENDPOINT")"
TF_VAR_pve_api_token="${pve_token_id}=${pve_token_secret}"
TF_VAR_pve_node_name="$(field_val "$hw_item" "HOST_NODE_NAME")"
TF_VAR_operator_lan_ip="$(field_val "$hw_item" "OPS_LAN_IP")"
TF_VAR_lan_gateway_ip="$(field_val "$net_item" "ONT_LAN_IP")"
python3 -c '
import pathlib, sys, yaml
facts = yaml.safe_load(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
expected = str(facts["networks"]["lan"]["reserved"]["router"])
if sys.argv[2] != expected:
    sys.stderr.write(f"ERROR: ONT_LAN_IP does not match facts.yaml networks.lan.reserved.router ({expected})\n")
    sys.exit(1)
' "$REPO_ROOT/facts.yaml" "$TF_VAR_lan_gateway_ip"
TF_VAR_ssh_authorized_keys="$ssh_keys_json"
TF_VAR_cloudflare_api_token="$(field_val "$cf_item" "CF_CI_API_TOKEN")"
TF_VAR_cloudflare_account_id="$(field_val "$cloud_item" "CF_ACCOUNT_ID")"
TF_VAR_owner_email="$(field_val "$id_item" "OWNER_EMAIL")"
TF_VAR_ai_email="$(field_val "$id_item" "AI_EMAIL")"

export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_ENDPOINT_URL_S3 AWS_REGION
export TF_VAR_pve_api_endpoint TF_VAR_pve_api_token TF_VAR_pve_node_name
export TF_VAR_operator_lan_ip TF_VAR_lan_gateway_ip TF_VAR_ssh_authorized_keys
export TF_VAR_cloudflare_api_token TF_VAR_cloudflare_account_id
export TF_VAR_owner_email TF_VAR_ai_email

unset pve_item cf_item cloud_item id_item hw_item net_item ssh_item infra_ssh_item
unset pve_token_id pve_token_secret ssh_pub_primary ssh_pub_secondary ssh_keys_json ITEMS_JSON

tmp_dir=""
cleanup() {
  if [ -n "$tmp_dir" ] && [ -d "$tmp_dir" ]; then
    rm -rf "$tmp_dir"
  fi
}
trap cleanup EXIT

case "$CMD" in
  init)
    tofu -chdir="$STACK_DIR" init -input=false
    ;;
  validate)
    tofu -chdir="$STACK_DIR" validate
    ;;
  plan)
    tofu -chdir="$STACK_DIR" plan -input=false -no-color
    ;;
  plan-summary)
    tmp_dir="$(mktemp -d)"
    chmod 700 "$tmp_dir"
    tofu -chdir="$STACK_DIR" plan -input=false -no-color -out="$tmp_dir/tfplan" >/dev/null
    tofu -chdir="$STACK_DIR" show -json "$tmp_dir/tfplan" | jq -r '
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
  plan-inspect)
    tmp_dir="$(mktemp -d)"
    chmod 700 "$tmp_dir"
    tofu -chdir="$STACK_DIR" plan -input=false -no-color -out="$tmp_dir/tfplan" >/dev/null
    tofu -chdir="$STACK_DIR" show -json "$tmp_dir/tfplan" | python3 -c '
import json, sys

SENSITIVE_KEYS = {"email", "account_id", "keys", "password"}

def redact(val, sens, key_name=""):
    if sens is True:
        return "<SENSITIVE>"
    if key_name in SENSITIVE_KEYS:
        return "<REDACTED>"
    if isinstance(val, dict):
        sdict = sens if isinstance(sens, dict) else {}
        return {k: redact(v, sdict.get(k), k) for k, v in val.items() if v is not None}
    if isinstance(val, list):
        slist = sens if isinstance(sens, list) else []
        return [
            redact(v, slist[i] if i < len(slist) else False, key_name)
            for i, v in enumerate(val)
        ]
    return val

plan = json.load(sys.stdin)
for rc in plan.get("resource_changes", []):
    actions = rc["change"]["actions"]
    if actions == ["no-op"]:
        continue
    after = redact(rc["change"].get("after"), rc["change"].get("after_sensitive"))
    addr = rc["address"]
    print(f"=== {actions} {addr} ===")
    print(json.dumps(after, indent=2, sort_keys=True))
'
    ;;
  apply)
    tofu -chdir="$STACK_DIR" apply -input=false -auto-approve
    ;;
esac
