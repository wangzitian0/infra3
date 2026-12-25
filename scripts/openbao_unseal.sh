#!/bin/bash
# WAN-gated exponential-backoff auto-unseal helper for OpenBao on dokploy00 (R-013, R-019).
# Reads unseal share(s) from 1Password only when OpenBao is initialized, sealed,
# bootstrap credentials exist, and WAN reachability succeeds.
# Never prints tokens or unseal keys to stdout/stderr.
set -euo pipefail

OPENBAO_ADDR="${OPENBAO_ADDR:-http://127.0.0.1:8200}"
OP_SERVICE_ACCOUNT_TOKEN_FILE="${OP_SERVICE_ACCOUNT_TOKEN_FILE:-/etc/openbao/op-service-account.token}"
OP_VAULT_PROD_NAME="${OP_VAULT_PROD_NAME:-infra3-prod}"
OP_UNSEAL_ITEM="${OP_UNSEAL_ITEM:-openbao-unseal}"
OP_UNSEAL_FIELD="${OP_UNSEAL_FIELD:-unseal_key}"
OP_BIN="${OP_BIN:-op}"
UNSEAL_WAN_PROBE_URL="${UNSEAL_WAN_PROBE_URL:-https://my.1password.com}"
UNSEAL_WAN_PROBE_INTERVAL_SEC="${UNSEAL_WAN_PROBE_INTERVAL_SEC:-5}"
UNSEAL_BACKOFF_INITIAL_SEC="${UNSEAL_BACKOFF_INITIAL_SEC:-5}"
UNSEAL_BACKOFF_MULTIPLIER="${UNSEAL_BACKOFF_MULTIPLIER:-2}"
UNSEAL_BACKOFF_CAP_SEC="${UNSEAL_BACKOFF_CAP_SEC:-1200}"
UNSEAL_LOCAL_WAIT_ATTEMPTS="${UNSEAL_LOCAL_WAIT_ATTEMPTS:-30}"
UNSEAL_LOCAL_WAIT_SEC="${UNSEAL_LOCAL_WAIT_SEC:-2}"
UNSEAL_MAX_ATTEMPTS="${UNSEAL_MAX_ATTEMPTS:-0}"
SLEEP_BIN="${SLEEP_BIN:-sleep}"

require_int_min() {
  local name="$1"
  local val="$2"
  local min="$3"
  if [[ ! "$val" =~ ^[0-9]+$ ]] || [ "$val" -lt "$min" ]; then
    echo "ERROR: ${name}=${val} must be an integer >= ${min}" >&2
    exit 2
  fi
}

require_int_min "UNSEAL_WAN_PROBE_INTERVAL_SEC" "$UNSEAL_WAN_PROBE_INTERVAL_SEC" 1
require_int_min "UNSEAL_BACKOFF_INITIAL_SEC" "$UNSEAL_BACKOFF_INITIAL_SEC" 1
require_int_min "UNSEAL_BACKOFF_MULTIPLIER" "$UNSEAL_BACKOFF_MULTIPLIER" 1
require_int_min "UNSEAL_BACKOFF_CAP_SEC" "$UNSEAL_BACKOFF_CAP_SEC" 1
require_int_min "UNSEAL_LOCAL_WAIT_ATTEMPTS" "$UNSEAL_LOCAL_WAIT_ATTEMPTS" 1
require_int_min "UNSEAL_LOCAL_WAIT_SEC" "$UNSEAL_LOCAL_WAIT_SEC" 0
require_int_min "UNSEAL_MAX_ATTEMPTS" "$UNSEAL_MAX_ATTEMPTS" 0

if [ "$UNSEAL_WAN_PROBE_INTERVAL_SEC" -gt 15 ]; then
  echo "ERROR: UNSEAL_WAN_PROBE_INTERVAL_SEC=${UNSEAL_WAN_PROBE_INTERVAL_SEC} exceeds 15s post-WAN recovery ceiling (R-019)" >&2
  exit 2
fi
unseal_10_elapsed=0
unseal_step_delay="$UNSEAL_BACKOFF_INITIAL_SEC"
for _ in $(seq 1 10); do
  if [ "$unseal_step_delay" -gt "$UNSEAL_BACKOFF_CAP_SEC" ]; then
    unseal_step_delay="$UNSEAL_BACKOFF_CAP_SEC"
  fi
  unseal_10_elapsed=$((unseal_10_elapsed + unseal_step_delay))
  unseal_step_delay=$((unseal_step_delay * UNSEAL_BACKOFF_MULTIPLIER))
  if [ "$unseal_step_delay" -gt "$UNSEAL_BACKOFF_CAP_SEC" ]; then
    unseal_step_delay="$UNSEAL_BACKOFF_CAP_SEC"
  fi
done
if [ "$unseal_10_elapsed" -le 3600 ]; then
  echo "ERROR: backoff schedule (UNSEAL_BACKOFF_INITIAL_SEC=${UNSEAL_BACKOFF_INITIAL_SEC}, UNSEAL_BACKOFF_MULTIPLIER=${UNSEAL_BACKOFF_MULTIPLIER}, UNSEAL_BACKOFF_CAP_SEC=${UNSEAL_BACKOFF_CAP_SEC}) reaches 11th call in ${unseal_10_elapsed}s (must exceed 3600s for <=10 calls/hr)" >&2
  exit 2
fi

read_seal_status() {
  local raw
  if ! raw="$(curl -fsS --max-time 3 "${OPENBAO_ADDR%/}/v1/sys/seal-status" 2>/dev/null)"; then
    return 1
  fi
  python3 - "$raw" <<'PY'
import json
import sys

data = json.loads(sys.argv[1])
init = bool(data.get("initialized", False))
sealed = bool(data.get("sealed", True))
print(f"{str(init).lower()} {str(sealed).lower()}")
PY
}

attempt_unseal_once() {
  python3 - \
    "$OPENBAO_ADDR" \
    "$OP_SERVICE_ACCOUNT_TOKEN_FILE" \
    "$OP_VAULT_PROD_NAME" \
    "$OP_UNSEAL_ITEM" \
    "$OP_UNSEAL_FIELD" \
    "$OP_BIN" <<'PY'
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

addr, token_file, vault_name, item_name, field_name, op_bin = sys.argv[1:7]

try:
    token = Path(token_file).read_text(encoding="utf-8").strip()
except OSError:
    sys.exit(1)
if not token:
    sys.exit(1)

env = {k: v for k, v in os.environ.items() if not k.startswith("OP_")}
env["OP_SERVICE_ACCOUNT_TOKEN"] = token

ref = f"op://{vault_name}/{item_name}/{field_name}"
try:
    proc = subprocess.run(
        [op_bin, "read", ref],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
except (OSError, subprocess.TimeoutExpired):
    sys.exit(1)

if proc.returncode != 0:
    sys.exit(1)

shares = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
if not shares:
    sys.exit(1)

unseal_url = f"{addr.rstrip('/')}/v1/sys/unseal"
for share in shares:
    payload = json.dumps({"key": share}).encode("utf-8")
    req = urllib.request.Request(
        unseal_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except (OSError, urllib.error.URLError, ValueError):
        sys.exit(1)
    if not body.get("sealed", True):
        sys.exit(0)

sys.exit(1)
PY
}

status=""
for ((i = 1; i <= UNSEAL_LOCAL_WAIT_ATTEMPTS; i++)); do
  if status="$(read_seal_status)"; then
    break
  fi
  if [ "$i" -lt "$UNSEAL_LOCAL_WAIT_ATTEMPTS" ]; then
    "$SLEEP_BIN" "$UNSEAL_LOCAL_WAIT_SEC"
  fi
done

if [ -z "$status" ]; then
  echo "ERROR: OpenBao seal-status unreachable at ${OPENBAO_ADDR%/}/v1/sys/seal-status" >&2
  exit 1
fi

read -r initialized sealed <<<"$status"
if [ "$initialized" != "true" ]; then
  echo "OpenBao is not initialized yet; skipping auto-unseal"
  exit 0
fi
if [ "$sealed" != "true" ]; then
  echo "OpenBao is already unsealed; zero 1Password calls made"
  exit 0
fi

if [ ! -s "$OP_SERVICE_ACCOUNT_TOKEN_FILE" ]; then
  echo "Bootstrap token file missing at ${OP_SERVICE_ACCOUNT_TOKEN_FILE}; skipping auto-unseal"
  exit 0
fi

attempt=1
delay="$UNSEAL_BACKOFF_INITIAL_SEC"

while true; do
  if status="$(read_seal_status)"; then
    read -r initialized sealed <<<"$status"
    if [ "$initialized" != "true" ]; then
      echo "OpenBao is not initialized yet; skipping auto-unseal"
      exit 0
    fi
    if [ "$sealed" != "true" ]; then
      echo "OpenBao is unsealed"
      exit 0
    fi
  fi

  if ! curl -fsSI --max-time 5 "$UNSEAL_WAN_PROBE_URL" >/dev/null 2>&1; then
    if [ "$UNSEAL_MAX_ATTEMPTS" -gt 0 ] && [ "$attempt" -ge "$UNSEAL_MAX_ATTEMPTS" ]; then
      echo "ERROR: OpenBao unseal failed after ${attempt} attempts" >&2
      exit 1
    fi
    echo "OpenBao unseal attempt ${attempt} waiting for WAN; sleeping ${UNSEAL_WAN_PROBE_INTERVAL_SEC}s"
    "$SLEEP_BIN" "$UNSEAL_WAN_PROBE_INTERVAL_SEC"
    attempt=$((attempt + 1))
    continue
  fi

  if attempt_unseal_once; then
    echo "OpenBao unsealed successfully on attempt ${attempt}"
    exit 0
  fi

  if [ "$UNSEAL_MAX_ATTEMPTS" -gt 0 ] && [ "$attempt" -ge "$UNSEAL_MAX_ATTEMPTS" ]; then
    echo "ERROR: OpenBao unseal failed after ${attempt} attempts" >&2
    exit 1
  fi

  echo "OpenBao unseal attempt ${attempt} failed after WAN probe; sleeping ${delay}s (exponential backoff cap=${UNSEAL_BACKOFF_CAP_SEC}s)"
  "$SLEEP_BIN" "$delay"
  delay=$((delay * UNSEAL_BACKOFF_MULTIPLIER))
  if [ "$delay" -gt "$UNSEAL_BACKOFF_CAP_SEC" ]; then
    delay="$UNSEAL_BACKOFF_CAP_SEC"
  fi
  attempt=$((attempt + 1))
done
