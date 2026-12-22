#!/bin/bash
# runner00 pre-job gate invoked via ACTIONS_RUNNER_HOOK_JOB_STARTED.
# Fail-closed: rejects forks and untrusted event types even if GitHub settings drift.
set -euo pipefail

EXPECTED_REPO="${RUNNER_EXPECTED_REPO:-wangzitian0/infra3}"

if [ "${GITHUB_REPOSITORY:-}" != "$EXPECTED_REPO" ]; then
  echo "REJECT: unexpected repository '${GITHUB_REPOSITORY:-<empty>}' (expected '$EXPECTED_REPO')" >&2
  exit 1
fi

case "${GITHUB_EVENT_NAME:-}" in
  push|schedule|workflow_dispatch)
    exit 0
    ;;
  pull_request)
    if [ -z "${GITHUB_EVENT_PATH:-}" ] || [ ! -f "$GITHUB_EVENT_PATH" ]; then
      echo "REJECT: missing GITHUB_EVENT_PATH for pull_request" >&2
      exit 1
    fi
    head_repo="$(jq -r '.pull_request.head.repo.full_name // empty' "$GITHUB_EVENT_PATH")"
    if [ "$head_repo" = "$GITHUB_REPOSITORY" ]; then
      exit 0
    fi
    echo "REJECT: external PR head repo '${head_repo:-<empty>}'" >&2
    exit 1
    ;;
  *)
    echo "REJECT: unsupported event '${GITHUB_EVENT_NAME:-<empty>}'" >&2
    exit 1
    ;;
esac
