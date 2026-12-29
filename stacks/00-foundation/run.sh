#!/bin/bash
# Operator-workstation wrapper for stacks/00-foundation using 1Password CLI `op run` and OpenTofu 1.13 native AES-GCM plan encryption (TF_ENCRYPTION).
# Usage:
#   bash stacks/00-foundation/run.sh <fmt-check|init|validate|plan-summary|verify-firewalls|apply> \
#     [--plan-file <path>] \
#     [--replace <resource_addr>]... \
#     [--confirm-approved-sha <40-hex>] \
#     [--expected-plan-sha256 <64-hex>] \
#     [--confirm-destroy-targets <addr1,addr2>]
# verify-firewalls and apply also read the datacenter firewall switch and never write it: the
# API token needs Sys.Audit on / without propagation, on top of its pool grants.
set -euo pipefail
set +x

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
STACK_DIR="$REPO_ROOT/stacks/00-foundation"
IAC_HELPER="$REPO_ROOT/.github/actions/iac/run_iac_stack.sh"
ORIG_ARGS=("$@")

CMD="${1:-}"
shift || true

DEFAULT_PLAN_DIR="${TMPDIR:-/tmp}/infra3-00-foundation-$(id -u)"
PLAN_FILE="$DEFAULT_PLAN_DIR/plan.tfplan"
APPROVED_SHA=""
EXPECTED_PLAN_SHA256="${EXPECTED_PLAN_SHA256:-}"
CONFIRM_DESTROY_TARGETS="${CONFIRM_DESTROY_TARGETS:-}"
declare -a REPLACE_ARGS=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    --plan-file)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "ERROR: --plan-file requires a path" >&2
        exit 2
      fi
      PLAN_FILE="$2"
      shift
      ;;
    --confirm-approved-sha)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "ERROR: --confirm-approved-sha requires a 40-char SHA" >&2
        exit 2
      fi
      APPROVED_SHA="$2"
      shift
      ;;
    --expected-plan-sha256)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "ERROR: --expected-plan-sha256 requires a 64-char hex SHA-256" >&2
        exit 2
      fi
      EXPECTED_PLAN_SHA256="$2"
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
  init|validate|plan-summary|verify-firewalls)
    ;;
  apply)
    [[ "$APPROVED_SHA" =~ ^[0-9a-f]{40}$ ]] || { echo "ERROR: apply requires --confirm-approved-sha <40-char-hex>" >&2; exit 2; }
    [[ "$EXPECTED_PLAN_SHA256" =~ ^[0-9a-f]{64}$ ]] || { echo "ERROR: apply requires --expected-plan-sha256 <64-char-hex>" >&2; exit 2; }
    [ -s "$PLAN_FILE" ] || { echo "ERROR: encrypted plan file missing: $PLAN_FILE (run plan-summary first)" >&2; exit 2; }
    head_sha="$(git -C "$REPO_ROOT" rev-parse HEAD)"
    [ "$head_sha" = "$APPROVED_SHA" ] || { echo "ERROR: HEAD ($head_sha) does not match approved SHA ($APPROVED_SHA)" >&2; exit 1; }
    [ -z "$(git -C "$REPO_ROOT" status --porcelain)" ] || { echo "ERROR: working tree is dirty; refusing apply" >&2; exit 1; }
    actual_sha="$(sha256sum "$PLAN_FILE" | awk '{print $1}')"
    [ "$actual_sha" = "$EXPECTED_PLAN_SHA256" ] || { echo "ERROR: plan sha256 mismatch (expected $EXPECTED_PLAN_SHA256, got $actual_sha)" >&2; exit 1; }
    ;;
  *)
    echo "Usage: bash stacks/00-foundation/run.sh <fmt-check|init|validate|plan-summary|verify-firewalls|apply> [options]" >&2
    exit 2
    ;;
esac

# Resolve 1Password item references via `op run --env-file=...` only after local CLI/git pre-flight passes.
if [ "${INFRA3_OP_LOADED:-0}" != "1" ]; then
  WS_DIR="${WS_PATH:-$HOME/agent_agy}"
  OP_BIN="${INFRA3_OP_BIN:-$WS_DIR/.ws/bin/op}"
  OP_TOKEN_FILE="${INFRA3_OP_TOKEN_FILE:-$WS_DIR/.ws/secrets/op-service-account.token}"
  [ -x "$OP_BIN" ] || { echo "ERROR: 1Password wrapper missing: $OP_BIN" >&2; exit 1; }
  [ -s "$OP_TOKEN_FILE" ] || { echo "ERROR: 1Password token file missing: $OP_TOKEN_FILE" >&2; exit 1; }
  command -v jq >/dev/null 2>&1 || { echo "ERROR: jq missing" >&2; exit 1; }

  vault_id="$("$OP_BIN" vault list --format json | jq -r 'if type == "array" and length == 1 then .[0].id else "" end')"
  [ -n "$vault_id" ] || { echo "ERROR: expected exactly 1 visible 1Password vault" >&2; exit 1; }

  op_env="$(mktemp)"
  chmod 600 "$op_env"
  trap 'rm -f "$op_env"' EXIT

  "$OP_BIN" item list --vault "$vault_id" --format json | jq -r --arg v "$vault_id" '
    (INDEX(.[]; .title)) as $m |
    def id($t): ($m[$t].id // error("missing 1Password item: \($t)"));
    "AWS_ACCESS_KEY_ID=op://\($v)/\(id("infra3/ci/cloudflare-tokens"))/R2_STATE_PROD_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY=op://\($v)/\(id("infra3/ci/cloudflare-tokens"))/R2_STATE_PROD_SECRET_ACCESS_KEY",
    "STATE_ENCRYPTION_KEY=op://\($v)/\(id("infra3/ci/cloudflare-tokens"))/STATE_ENCRYPTION_KEY_PROD",
    "AWS_ENDPOINT_URL_S3=op://\($v)/\(id("infra3/ci/cloudflare-tokens"))/R2_S3_ENDPOINT",
    "PVE_TOKEN_ID=op://\($v)/\(id("infra3/ci/pve-token"))/PVE_TOKEN_ID",
    "PVE_TOKEN_SECRET=op://\($v)/\(id("infra3/ci/pve-token"))/PVE_TOKEN_SECRET",
    "TF_VAR_pve_api_endpoint=op://\($v)/\(id("infra3/ci/pve-token"))/PVE_API_ENDPOINT",
    "TF_VAR_pve_node_name=op://\($v)/\(id("infra3/env/HOST_ISP_HW"))/HOST_NODE_NAME",
    "TF_VAR_operator_lan_ip=op://\($v)/\(id("infra3/env/HOST_ISP_HW"))/OPS_LAN_IP",
    "TF_VAR_lan_gateway_ip=op://\($v)/\(id("infra3/env/NETWORK"))/ONT_LAN_IP",
    "TF_VAR_cloudflare_api_token=op://\($v)/\(id("infra3/ci/cloudflare-tokens"))/CF_CI_API_TOKEN",
    "TF_VAR_cloudflare_account_id=op://\($v)/\(id("infra3/env/CLOUD_SECRETS"))/CF_ACCOUNT_ID",
    "TF_VAR_owner_email=op://\($v)/\(id("infra3/env/IDENTITY"))/OWNER_EMAIL",
    "TF_VAR_ai_email=op://\($v)/\(id("infra3/env/IDENTITY"))/AI_EMAIL",
    "SSH_PUB_PRIMARY=op://\($v)/\(id("ops00/ssh-key"))/public_key",
    (if $m["Infra-SSH"] != null then "SSH_PUB_SECONDARY=op://\($v)/\($m["Infra-SSH"].id)/public key" else empty end)
  ' > "$op_env"

  INFRA3_OP_LOADED=1 "$OP_BIN" run --no-masking --env-file="$op_env" -- "$0" "${ORIG_ARGS[@]}"
  exit $?
fi

export AWS_REGION="auto"
: "${STATE_ENCRYPTION_KEY:?}"
export STATE_ENCRYPTION_KEY
export TF_VAR_pve_api_token="${PVE_TOKEN_ID:?}=${PVE_TOKEN_SECRET:?}"
TF_VAR_ssh_authorized_keys="$(jq -n --arg k1 "${SSH_PUB_PRIMARY:-}" --arg k2 "${SSH_PUB_SECONDARY:-}" '[$k1, $k2] | map(select(length > 0)) | unique')"
export TF_VAR_ssh_authorized_keys
export EXPECTED_PLAN_SHA256 CONFIRM_DESTROY_TARGETS
unset PVE_TOKEN_ID PVE_TOKEN_SECRET SSH_PUB_PRIMARY SSH_PUB_SECONDARY

python3 -c '
import pathlib, sys, yaml
facts = yaml.safe_load(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
expected = str(facts["networks"]["lan"]["reserved"]["router"])
if sys.argv[2] != expected:
    sys.stderr.write(f"ERROR: ONT_LAN_IP does not match facts.yaml networks.lan.reserved.router ({expected})\n")
    sys.exit(1)
' "$REPO_ROOT/facts.yaml" "${TF_VAR_lan_gateway_ip:?}"

tree_state="clean"
if [ -n "$(git -C "$REPO_ROOT" status --porcelain)" ]; then
  tree_state="dirty:$(git -C "$REPO_ROOT" status --porcelain | sha256sum | awk '{print $1}')"
fi
bind_sha="${APPROVED_SHA:-$(git -C "$REPO_ROOT" rev-parse HEAD)}"
TF_ENCRYPTION="$(PLAN_BIND_SHA="${bind_sha}:${tree_state}" bash "$IAC_HELPER" print-tf-encryption stacks/00-foundation)"
export TF_ENCRYPTION

tmp_dir=""
trap 'if [ -n "$tmp_dir" ] && [ -d "$tmp_dir" ]; then rm -rf "$tmp_dir"; fi' EXIT

verify_pve_vm_firewalls() {
  local startup_mode="${1:-strict}"
  python3 - "$REPO_ROOT/facts.yaml" "$startup_mode" <<'PY'
import json, os, pathlib, ssl, sys, urllib.error, urllib.request, yaml

facts = yaml.safe_load(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
startup_mode = sys.argv[2]
endpoint = os.environ["TF_VAR_pve_api_endpoint"].rstrip("/").removesuffix("/api2/json")
token = os.environ["TF_VAR_pve_api_token"]
node = os.environ["TF_VAR_pve_node_name"]
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE


def api_get(path: str):
    req = urllib.request.Request(
        f"{endpoint}/api2/json/{path}",
        headers={"Authorization": f"PVEAPIToken={token}"},
    )
    with urllib.request.urlopen(req, context=ctx, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8")).get("data")


def pve_get(subpath: str):
    return api_get(f"nodes/{node}/qemu/{subpath}")


failures, checked = [], 0

# The datacenter switch belongs to the rescue plane: it is set by hand and only read here.
# With it off, PVE applies none of the VM rules checked below. PVE reads a value above 1 as
# a temporary enable that lapses, so only 1 counts as on.
try:
    switch = (api_get("cluster/firewall/options") or {}).get("enable")
except urllib.error.HTTPError as exc:
    if exc.code != 403:
        raise
    failures.append(
        "datacenter: the firewall switch cannot be read (HTTP 403); "
        "the API token needs Sys.Audit on / without propagation"
    )
else:
    if switch != 1:
        failures.append(f"datacenter: the firewall switch is not on (enable={switch})")
    else:
        print("PASS: datacenter firewall switch is on (enable=1, read only)")

for name, m in sorted((facts.get("machines") or {}).items()):
    if m.get("external"):
        continue
    checked += 1
    vmid = 1000 + int(str(m["ip"]).split(".")[3])
    is_gw = m.get("tier") == "net_gateway"
    exp_ipf, exp_pout, ipset = (0, "ACCEPT", "ipfilter-net1") if is_gw else (1, "DROP", "ipfilter-net0")
    opts = pve_get(f"{vmid}/firewall/options") or {}
    rules = pve_get(f"{vmid}/firewall/rules") or []
    ips = pve_get(f"{vmid}/firewall/ipset/{ipset}") or []
    cfg = pve_get(f"{vmid}/config") or {}
    startup = str(cfg.get("startup") or "")
    exp_order = f"order={m.get('boot_order')}"
    onboot_ok = cfg.get("onboot") == 1
    order_set = exp_order in startup.split(",")
    allow_unset_disposable = startup_mode == "post-apply" and not m.get("keep") and startup == ""
    startup_ok = onboot_ok and (order_set or allow_unset_disposable)
    if allow_unset_disposable:
        sys.stderr.write(
            f"WARN: L1 startup order unset on rebuilt disposable VM {name} (vmid={vmid}); "
            f"run 'sudo qm set {vmid} --startup {exp_order}' on PVE host.\n"
        )
    if (
        opts.get("enable") != 1
        or opts.get("macfilter") != 1
        or opts.get("ipfilter") != exp_ipf
        or opts.get("policy_in") != "DROP"
        or opts.get("policy_out") != exp_pout
        or not rules
        or not ips
        or not startup_ok
    ):
        failures.append(
            f"{name} (vmid={vmid}): enable={opts.get('enable')} macfilter={opts.get('macfilter')} "
            f"ipfilter={opts.get('ipfilter')} policy_in={opts.get('policy_in')!r} "
            f"policy_out={opts.get('policy_out')!r} rules={len(rules)} {ipset}={len(ips)} "
            f"onboot={cfg.get('onboot')} startup={startup!r} (expected {exp_order})"
        )
    else:
        print(
            f"PASS: PVE firewall & boot order active on {name} (vmid={vmid}, enable=1, macfilter=1, "
            f"ipfilter={exp_ipf}, policy_in=DROP, policy_out={exp_pout}, rules={len(rules)}, "
            f"{ipset}={len(ips)}, startup={startup})"
        )

if checked == 0 or failures:
    for item in failures or ["0 pool VMs discovered in facts.yaml"]:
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
  plan-summary)
    install -d -m 0700 "$(dirname "$PLAN_FILE")"
    tmp_dir="$(mktemp -d)"
    chmod 700 "$tmp_dir"
    tofu -chdir="$STACK_DIR" plan -input=false -no-color "${REPLACE_ARGS[@]}" -out="$PLAN_FILE" >/dev/null
    chmod 600 "$PLAN_FILE"
    tofu -chdir="$STACK_DIR" show -json "$PLAN_FILE" > "$tmp_dir/plan.json"
    bash "$IAC_HELPER" summarize-plan-json "$tmp_dir/plan.json"
    bash "$IAC_HELPER" verify-formal-plan "stacks/00-foundation" "$tmp_dir/plan.json"
    printf 'PLAN_FILE: %s\n' "$PLAN_FILE"
    printf 'PLAN_SHA256: %s\n' "$(sha256sum "$PLAN_FILE" | awk '{print $1}')"
    ;;
  verify-firewalls)
    verify_pve_vm_firewalls strict
    ;;
  apply)
    tmp_dir="$(mktemp -d)"
    chmod 700 "$tmp_dir"
    tofu -chdir="$STACK_DIR" show -json "$PLAN_FILE" > "$tmp_dir/plan.json"
    bash "$IAC_HELPER" verify-formal-plan "stacks/00-foundation" "$tmp_dir/plan.json"
    bash "$IAC_HELPER" verify-destroy-targets "$tmp_dir/plan.json"
    tofu -chdir="$STACK_DIR" apply -input=false "$PLAN_FILE"
    drift_rc=0
    tofu -chdir="$STACK_DIR" plan -input=false -no-color -detailed-exitcode >/dev/null || drift_rc=$?
    [ "$drift_rc" -eq 0 ] || echo "FAIL: post-apply plan exit $drift_rc (2 means drift)" >&2
    verify_pve_vm_firewalls post-apply
    [ "$drift_rc" -eq 0 ] || exit "$drift_rc"
    echo "PASS: stacks/00-foundation converged with 0 post-apply drift and 6/6 PVE VM firewalls active"
    ;;
esac
