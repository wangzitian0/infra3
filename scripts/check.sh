#!/usr/bin/env bash
# Single-command local pre-flight check matching CI (.github/workflows/ci.yml).
# Pass --fix to regenerate names.json and docs/wiki/Requirements.md first.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

PY="${PYTHON:-.venv/bin/python}"
RUFF="${RUFF:-.venv/bin/ruff}"
PYTEST="${PYTEST:-.venv/bin/pytest}"

if [ "${1:-}" = "--fix" ]; then
  "$PY" -m lib.names --generate
  "$PY" -m lib.engine.hygiene --sync-skills
  "$PY" -m lib.engine render-wiki
fi

"$RUFF" check .
"$PY" -m lib.engine.hygiene
"$PY" -m lib.names --check
"$PY" -m lib.engine --check-wiki
"$PY" -m lib.engine check
bash -n scripts/*.sh .github/actions/iac/*.sh stacks/00-foundation/run.sh
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck scripts/*.sh .github/actions/iac/*.sh stacks/00-foundation/run.sh
fi
if command -v tofu >/dev/null 2>&1; then
  bash .github/actions/iac/run_iac_stack.sh fmt-check
  bash .github/actions/iac/run_iac_stack.sh validate-all
fi
ANSIBLE_PB=""
if [ -x ".venv/bin/ansible-playbook" ]; then
  ANSIBLE_PB=".venv/bin/ansible-playbook"
elif command -v ansible-playbook >/dev/null 2>&1; then
  ANSIBLE_PB="ansible-playbook"
fi
if [ -n "$ANSIBLE_PB" ]; then
  for pb in hosts/*/playbook.yml; do
    "$ANSIBLE_PB" -i localhost, --syntax-check "$pb"
  done
fi
"$PYTEST" -q
