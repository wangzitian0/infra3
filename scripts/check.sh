#!/usr/bin/env bash
# Single-command local pre-flight check matching CI (.github/workflows/ci.yml).
# Flags:
#   --fix          regenerate names.json, skill mirrors, and docs/wiki/Requirements.md first
#   --python-only  skip external CLI checks (shellcheck/tofu/ansible-playbook) explicitly
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

PY="${PYTHON:-.venv/bin/python}"
RUFF="${RUFF:-.venv/bin/ruff}"
PYTEST="${PYTEST:-.venv/bin/pytest}"

DO_FIX=0
PYTHON_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --fix) DO_FIX=1 ;;
    --python-only) PYTHON_ONLY=1 ;;
    *)
      echo "ERROR: unknown flag '${arg}' (supported: --fix, --python-only)" >&2
      exit 2
      ;;
  esac
done

require_tool_or_skip() {
  local name="$1"
  local bin="$2"
  if [ "$PYTHON_ONLY" -eq 1 ]; then
    echo "SKIPPED (--python-only): ${name}"
    return 1
  fi
  if [ -n "$bin" ]; then
    return 0
  fi
  echo "ERROR: cannot tell — missing required tool '${name}' (pass --python-only for local Python-only checks)" >&2
  exit 1
}

if [ "$DO_FIX" -eq 1 ]; then
  "$PY" -m lib.names --generate
  "$PY" -m lib.engine.hygiene --sync-skills
  "$PY" -m lib.engine render-wiki
fi

"$RUFF" check .
"$PY" -m lib.engine.hygiene
"$PY" -m lib.names --check
"$PY" -m lib.engine check
"$PY" -m lib.engine --check-wiki
bash -n scripts/*.sh .github/actions/iac/*.sh stacks/00-foundation/run.sh

SHELLCHECK_BIN=""
if command -v shellcheck >/dev/null 2>&1; then
  SHELLCHECK_BIN="$(command -v shellcheck)"
fi
if require_tool_or_skip "shellcheck" "$SHELLCHECK_BIN"; then
  "$SHELLCHECK_BIN" scripts/*.sh .github/actions/iac/*.sh stacks/00-foundation/run.sh
fi

TOFU_BIN=""
if command -v tofu >/dev/null 2>&1; then
  TOFU_BIN="$(command -v tofu)"
fi
if require_tool_or_skip "tofu" "$TOFU_BIN"; then
  bash .github/actions/iac/run_iac_stack.sh fmt-check
  bash .github/actions/iac/run_iac_stack.sh validate-all
fi

ANSIBLE_PB=""
if [ -x ".venv/bin/ansible-playbook" ]; then
  ANSIBLE_PB=".venv/bin/ansible-playbook"
elif command -v ansible-playbook >/dev/null 2>&1; then
  ANSIBLE_PB="$(command -v ansible-playbook)"
fi
if require_tool_or_skip "ansible-playbook" "$ANSIBLE_PB"; then
  for pb in hosts/*/playbook.yml; do
    "$ANSIBLE_PB" -i localhost, --syntax-check "$pb"
  done
fi

if "$PY" -c "import xdist" >/dev/null 2>&1; then
  "$PYTEST" -q -n auto --dist worksteal
else
  "$PYTEST" -q
fi
