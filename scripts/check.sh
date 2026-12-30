#!/usr/bin/env bash
# Single-command local pre-flight check (--pre | --fix | --python-only | --full).
set -euo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${PYTHON:-.venv/bin/python}"
RUFF="${RUFF:-.venv/bin/ruff}"
PYTEST="${PYTEST:-.venv/bin/pytest}"
DO_FIX=0; PYTHON_ONLY=0; RUN_FULL=0; PRE_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --pre) PRE_ONLY=1 ;;
    --fix) DO_FIX=1 ;;
    --python-only) PYTHON_ONLY=1 ;;
    --full) RUN_FULL=1 ;;
    *) echo "ERROR: unknown flag '${arg}' (supported: --pre, --fix, --python-only, --full)" >&2; exit 2 ;;
  esac
done
if [ "$PRE_ONLY" -eq 1 ] && { [ "$RUN_FULL" -eq 1 ] || [ "$DO_FIX" -eq 1 ]; }; then
  echo "ERROR: --pre cannot be combined with --full or --fix" >&2
  exit 2
fi
need_tool() {
  if [ "$PYTHON_ONLY" -eq 1 ]; then echo "SKIPPED (--python-only): $1"; return 1; fi
  if [ -n "$2" ]; then return 0; fi
  echo "ERROR: cannot tell — missing required tool '$1' (pass --python-only for local Python-only checks)" >&2
  exit 1
}
if [ "$DO_FIX" -eq 1 ]; then "$PY" -m lib.names --generate && "$PY" -m formal.engine render-wiki; fi
"$PY" -I formal/engine/graph.py --check
"$RUFF" check .
if [ "$PRE_ONLY" -eq 0 ]; then "$PY" -m formal.engine.hygiene; fi
"$PY" -m lib.names --check
bash -n scripts/*.sh .github/actions/iac/*.sh stacks/00-foundation/run.sh
if need_tool "shellcheck" "$(command -v shellcheck 2>/dev/null || true)"; then
  shellcheck scripts/*.sh .github/actions/iac/*.sh stacks/00-foundation/run.sh
fi
if [ "$PRE_ONLY" -eq 1 ]; then exit 0; fi
HAVE_TOFU=0
if need_tool "tofu" "$(command -v tofu 2>/dev/null || true)"; then
  HAVE_TOFU=1
  bash .github/actions/iac/run_iac_stack.sh fmt-check
fi
ANSIBLE_PB="${ANSIBLE_PLAYBOOK:-$([ -x .venv/bin/ansible-playbook ] && echo .venv/bin/ansible-playbook || command -v ansible-playbook 2>/dev/null || true)}"
if need_tool "ansible-playbook" "$ANSIBLE_PB"; then
  for pb in hosts/*/playbook.yml; do "$ANSIBLE_PB" -i localhost, --syntax-check "$pb"; done
fi
"$PY" -m formal.engine check --check-wiki --ratchet
if [ "$HAVE_TOFU" -eq 1 ]; then bash .github/actions/iac/run_iac_stack.sh validate-all; fi
pytest_args=(-q)
if "$PY" -c "import xdist" >/dev/null 2>&1; then pytest_args+=(-n auto --dist worksteal); fi
if [ "$RUN_FULL" -eq 0 ]; then pytest_args+=(-m "not proof"); fi
"$PYTEST" "${pytest_args[@]}"
