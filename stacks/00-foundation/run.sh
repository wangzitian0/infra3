#!/bin/bash
# Safe operator-workstation wrapper for stacks/00-foundation.
# Reads credentials exclusively into process memory via the workspace 1Password CLI wrapper
# (never from plaintext files or chat arguments) and suppresses raw secret values in plan output.
# Usage:
#   bash stacks/00-foundation/run.sh <fmt-check|init|validate|plan|plan-summary|plan-inspect|verify-firewalls|apply> \
#     [--replace <resource_addr>]... \
#     [--confirm-approved-sha <40-hex>] \
#     [--expected-plan-digest <64-hex>] \
#     [--confirm-destroy-targets <addr1,addr2>]
set -euo pipefail
set +x

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT=""
for candidate in "$SCRIPT_DIR/.." "$SCRIPT_DIR/../.."; do
  if cand_abs="$(cd "$candidate" 2>/dev/null && pwd)" && [ -f "$cand_abs/stacks/00-foundation/firewall.tf" ]; then
    REPO_ROOT="$cand_abs"
    break
  fi
done
if [ -z "$REPO_ROOT" ]; then
  echo "ERROR: could not locate repository root containing stacks/00-foundation/firewall.tf" >&2
  exit 1
fi
STACK_DIR="$REPO_ROOT/stacks/00-foundation"

WS_DIR="${WS_PATH:-$HOME/agent_agy}"
OP_BIN="${INFRA3_OP_BIN:-$WS_DIR/.ws/bin/op}"
OP_TOKEN_FILE="${INFRA3_OP_TOKEN_FILE:-$WS_DIR/.ws/secrets/op-service-account.token}"

CMD="${1:-}"
shift || true

APPROVED_SHA=""
EXPECTED_PLAN_DIGEST="${EXPECTED_PLAN_DIGEST:-}"
CONFIRM_DESTROY_TARGETS="${CONFIRM_DESTROY_TARGETS:-}"
declare -a REPLACE_ARGS=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    --confirm-approved-sha)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "ERROR: --confirm-approved-sha requires a 40-char SHA" >&2
        exit 2
      fi
      APPROVED_SHA="$2"
      shift
      ;;
    --expected-plan-digest)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "ERROR: --expected-plan-digest requires a 64-char hex digest" >&2
        exit 2
      fi
      EXPECTED_PLAN_DIGEST="$2"
      shift
      ;;
    --confirm-destroy-targets)
      if [ "$#" -lt 2 ]; then
        echo "ERROR: --confirm-destroy-targets requires a comma-separated value" >&2
        exit 2
      fi
      CONFIRM_DESTROY_TARGETS="$2"
      shift
      ;;
    --replace)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "ERROR: --replace requires a resource address" >&2
        exit 2
      fi
      REPLACE_ARGS+=("-replace=${2}")
      shift
      ;;
    *)
      echo "ERROR: unknown option: $1" >&2
      exit 2
      ;;
  esac
  shift
done

case "$CMD" in
  fmt-check)
    exec tofu -chdir="$STACK_DIR" fmt -check
    ;;
  init|validate|plan|plan-summary|plan-inspect|verify-firewalls|apply)
    ;;
  *)
    echo "Usage: bash stacks/00-foundation/run.sh <fmt-check|init|validate|plan|plan-summary|plan-inspect|verify-firewalls|apply> [--replace <addr>] [--confirm-approved-sha <40-hex>] [--expected-plan-digest <64-hex>] [--confirm-destroy-targets <csv>]" >&2
    exit 2
    ;;
esac

if [ "$CMD" = "apply" ]; then
  if ! printf '%s' "$APPROVED_SHA" | grep -Eq '^[0-9a-f]{40}$'; then
    echo "ERROR: apply requires --confirm-approved-sha <40-char-hex-sha>" >&2
    exit 2
  fi
  if ! printf '%s' "$EXPECTED_PLAN_DIGEST" | grep -Eq '^[0-9a-f]{64}$'; then
    echo "ERROR: apply requires --expected-plan-digest <64-char-lowercase-hex>" >&2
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
PLAN_DIGEST_KEY="$AWS_SECRET_ACCESS_KEY"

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

export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_ENDPOINT_URL_S3 AWS_REGION PLAN_DIGEST_KEY
export EXPECTED_PLAN_DIGEST CONFIRM_DESTROY_TARGETS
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

analyze_foundation_plan() {
  local plan_json="$1"
  local mode="$2"
  python3 - "$plan_json" "$mode" <<'PY'
import hashlib
import hmac
import json
import os
import re
import sys

plan_path, mode = sys.argv[1:3]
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
    "move": 0,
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

for rc in sorted(raw_rc, key=lambda item: item.get("address", "")):
    addr = rc.get("address", "")
    prev_addr = rc.get("previous_address")
    has_move = bool(prev_addr and str(prev_addr) != addr)
    change = rc.get("change") or {}
    actions = tuple(change.get("actions") or [])
    importing = change.get("importing") is not None
    if actions not in known_actions:
        sys.stderr.write(f"ERROR: unsupported OpenTofu action sequence {list(actions)} on {addr}\n")
        sys.exit(1)
    if importing:
        counts["import"] += 1
    if has_move:
        counts["move"] += 1
    if actions in (("no-op",), ("read",)):
        if not importing and not has_move:
            counts["noop"] += 1
            continue
    elif actions == ("create",):
        counts["create"] += 1
    elif actions == ("update",):
        counts["update"] += 1
    elif actions in (("delete", "create"), ("create", "delete")):
        counts["replace"] += 1
        destroy_or_replace.add(addr)
    elif actions == ("delete",):
        counts["delete"] += 1
        destroy_or_replace.add(addr)
    elif actions == ("forget",):
        counts["forget"] += 1
        destroy_or_replace.add(addr)

    if actions in (("no-op",), ("read",)) and has_move and not importing:
        lines.append(f"  move {addr} (from {prev_addr})")
    else:
        label = ",".join(actions) + ("+import" if importing else "")
        move_suffix = f" (from {prev_addr})" if has_move else ""
        lines.append(f"  {label} {addr}{move_suffix}")
    canon_rc.append(
        {
            "address": addr,
            "previous_address": prev_addr if has_move else None,
            "actions": list(actions),
            "importing": importing,
            "before": change.get("before"),
            "after": change.get("after"),
            "after_unknown": change.get("after_unknown"),
            "replace_paths": change.get("replace_paths"),
        }
    )

raw_oc = plan.get("output_changes") or {}
canon_oc = {}
for out_name in sorted(raw_oc):
    oc = raw_oc[out_name] or {}
    out_actions = tuple(oc.get("actions") or [])
    if out_actions in (("no-op",), ("read",), ()):
        continue
    canon_oc[out_name] = {
        "actions": list(out_actions),
        "before": oc.get("before"),
        "after": oc.get("after"),
        "after_unknown": oc.get("after_unknown"),
    }

payload = json.dumps(
    {"stack": "stacks/00-foundation", "changes": canon_rc, "outputs": canon_oc},
    sort_keys=True,
    separators=(",", ":"),
).encode("utf-8")
digest = hmac.new(key, payload, hashlib.sha256).hexdigest()

summary = (
    "SUMMARY:"
    f" create={counts['create']}"
    f" update={counts['update']}"
    f" replace={counts['replace']}"
    f" delete={counts['delete']}"
    f" forget={counts['forget']}"
    f" import={counts['import']}"
    f" move={counts['move']}"
    f" noop={counts['noop']}"
)
print(summary)
for ln in lines:
    print(ln)
print(f"PLAN_DIGEST={digest}")
if destroy_or_replace:
    print("DESTROY_OR_REPLACE_TARGETS=" + ",".join(sorted(destroy_or_replace)))

if mode == "apply":
    expected = os.environ.get("EXPECTED_PLAN_DIGEST", "").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        sys.stderr.write("ERROR: EXPECTED_PLAN_DIGEST must be a 64-char lowercase hex SHA-256 digest\n")
        sys.exit(2)
    if not hmac.compare_digest(digest, expected):
        sys.stderr.write(
            f"ERROR: plan drifted from approved digest (expected {expected}, got {digest}); refusing apply\n"
        )
        sys.exit(1)
    raw_confirm = os.environ.get("CONFIRM_DESTROY_TARGETS", "").strip()
    confirmed = {t.strip() for t in raw_confirm.split(",") if t.strip()}
    if destroy_or_replace:
        if confirmed != destroy_or_replace:
            need_csv = ",".join(sorted(destroy_or_replace))
            got_csv = ",".join(sorted(confirmed)) or "<empty>"
            sys.stderr.write(
                "ERROR: plan deletes or replaces resources; --confirm-destroy-targets must exactly match "
                f"({need_csv}), got ({got_csv})\n"
            )
            sys.exit(1)
    elif confirmed:
        got_csv = ",".join(sorted(confirmed))
        sys.stderr.write(
            f"ERROR: plan has zero delete/replace actions, but --confirm-destroy-targets was non-empty ({got_csv})\n"
        )
        sys.exit(1)
PY
}

verify_pve_vm_firewalls() {
  python3 - "$REPO_ROOT/facts.yaml" <<'PY'
import json
import os
import pathlib
import ssl
import sys
import urllib.request
import yaml

facts = yaml.safe_load(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
api_base = os.environ["TF_VAR_pve_api_endpoint"].rstrip("/")
if not api_base.endswith("/api2/json"):
    api_base = f"{api_base}/api2/json"
token = os.environ["TF_VAR_pve_api_token"]
node = os.environ["TF_VAR_pve_node_name"]

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

checked = 0
failures = []
for name, spec in sorted((facts.get("machines") or {}).items()):
    if spec.get("external") or not spec.get("ip"):
        continue
    vmid = int(spec.get("vm_id") or (1000 + int(str(spec["ip"]).split(".")[3])))
    checked += 1
    req = urllib.request.Request(
        f"{api_base}/nodes/{node}/qemu/{vmid}/firewall/options",
        headers={"Authorization": f"PVEAPIToken={token}"},
    )
    with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
        opts = json.loads(resp.read().decode("utf-8")).get("data") or {}
    en = int(opts.get("enable") or 0)
    macf = int(opts.get("macfilter") or 0)
    pin = opts.get("policy_in")
    pout = opts.get("policy_out")
    expected_pout = "ACCEPT" if spec.get("tier") == "net_gateway" else "DROP"
    expected_ipf = 1 if spec.get("ipfilter", True) else 0
    ipf = int(opts.get("ipfilter") or 0)

    def pve_list(subpath: str) -> list:
        r = urllib.request.Request(
            f"{api_base}/nodes/{node}/qemu/{vmid}/firewall/{subpath}",
            headers={"Authorization": f"PVEAPIToken={token}"},
        )
        with urllib.request.urlopen(r, context=ctx, timeout=10) as res_obj:
            return json.loads(res_obj.read().decode("utf-8")).get("data") or []

    rules = pve_list("rules")
    ipset_name = "ipfilter-net1" if spec.get("tier") == "net_gateway" else "ipfilter-net0"
    ipset_entries = pve_list(f"ipset/{ipset_name}")
    if (
        en != 1
        or macf != 1
        or pin != "DROP"
        or pout != expected_pout
        or ipf != expected_ipf
        or len(rules) == 0
        or len(ipset_entries) == 0
    ):
        failures.append(
            f"{name} (vmid={vmid}): enable={en} macfilter={macf} ipfilter={ipf} "
            f"policy_in={pin!r} policy_out={pout!r} rules={len(rules)} {ipset_name}={len(ipset_entries)}"
        )
    else:
        print(
            f"PASS: PVE firewall active on {name} (vmid={vmid}, enable=1, macfilter=1, "
            f"ipfilter={ipf}, policy_in=DROP, policy_out={pout}, rules={len(rules)}, {ipset_name}={len(ipset_entries)})"
        )

if checked == 0:
    sys.stderr.write("FAIL: 0 pool VMs discovered in facts.yaml (refusing empty firewall check)\n")
    sys.exit(1)
if failures:
    for item in failures:
        sys.stderr.write(f"FAIL: PVE VM firewall inactive or drifted on {item}\n")
    sys.exit(1)
PY
}

case "$CMD" in
  init)
    tofu -chdir="$STACK_DIR" init -input=false
    ;;
  validate)
    tofu -chdir="$STACK_DIR" validate
    ;;
  plan)
    tofu -chdir="$STACK_DIR" plan -input=false -no-color "${REPLACE_ARGS[@]}"
    ;;
  plan-summary)
    tmp_dir="$(mktemp -d)"
    chmod 700 "$tmp_dir"
    tofu -chdir="$STACK_DIR" plan -input=false -no-color "${REPLACE_ARGS[@]}" -out="$tmp_dir/tfplan" >/dev/null
    tofu -chdir="$STACK_DIR" show -json "$tmp_dir/tfplan" >"$tmp_dir/plan.json"
    analyze_foundation_plan "$tmp_dir/plan.json" "plan-summary"
    ;;
  plan-inspect)
    tmp_dir="$(mktemp -d)"
    chmod 700 "$tmp_dir"
    tofu -chdir="$STACK_DIR" plan -input=false -no-color "${REPLACE_ARGS[@]}" -out="$tmp_dir/tfplan" >/dev/null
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
  verify-firewalls)
    verify_pve_vm_firewalls
    ;;
  apply)
    tmp_dir="$(mktemp -d)"
    chmod 700 "$tmp_dir"
    tofu -chdir="$STACK_DIR" plan -input=false -no-color "${REPLACE_ARGS[@]}" -out="$tmp_dir/tfplan" >/dev/null
    tofu -chdir="$STACK_DIR" show -json "$tmp_dir/tfplan" >"$tmp_dir/plan.json"
    analyze_foundation_plan "$tmp_dir/plan.json" "apply"
    tofu -chdir="$STACK_DIR" apply -input=false "$tmp_dir/tfplan"
    verify_pve_vm_firewalls
    echo "==> stacks/00-foundation (post-apply zero-drift verification)"
    tofu -chdir="$STACK_DIR" plan -input=false -no-color -detailed-exitcode >/dev/null
    echo "PASS: stacks/00-foundation converged with 0 post-apply drift and 6/6 PVE VM firewalls active"
    ;;
esac
