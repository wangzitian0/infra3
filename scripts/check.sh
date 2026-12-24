#!/usr/bin/env bash
# Single-command local pre-flight check matching CI (.github/workflows/ci.yml).
# Pass --fix to regenerate names.json and docs/wiki/Requirements-Pilot.md first.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

PY="${PYTHON:-.venv/bin/python}"
RUFF="${RUFF:-.venv/bin/ruff}"
PYTEST="${PYTEST:-.venv/bin/pytest}"

if [ "${1:-}" = "--fix" ]; then
  "$PY" -m lib.names --generate
  "$PY" -m lib.formal render-wiki
fi

"$RUFF" check .
"$PY" -m lib.names --check
"$PY" -m lib.validate
"$PY" -m lib.formal --check-wiki
"$PY" -m lib.formal check
"$PY" -m lib.formal simulate-deadlocks
bash -n scripts/*.sh
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck scripts/*.sh
fi
"$PYTEST" -q
