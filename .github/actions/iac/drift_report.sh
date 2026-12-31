#!/bin/bash
# Files the result of the scheduled drift check (.github/workflows/drift.yml).
#   DRIFT_STACKS   the stacks that had to be checked, space separated
#   DRIFT_RESULTS  "<stack>=<exit>" words written by `run_iac_stack.sh drift-plan`
# A stack without a result was not checked and counts as exit 1: "could not tell" is never a pass.
# The repository is public (Q39): the issue and the log carry stack names and exit codes only.
set -euo pipefail

ISSUE_TITLE="drift: a stack differs from what the repository declares or could not be checked"

repo="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
# `read` stops at the first newline, and a stack it drops would pass unchecked.
read -ra stacks <<<"$(printf '%s' "${DRIFT_STACKS:-}" | tr '\n' ' ')"
[ "${#stacks[@]}" -gt 0 ] || { echo "ERROR: DRIFT_STACKS is empty" >&2; exit 1; }
read -ra results <<<"$(printf '%s' "${DRIFT_RESULTS:-}" | tr '\n' ' ')"

findings=()
for stack in "${stacks[@]}"; do
  code=""
  for result in "${results[@]}"; do
    # The first non-zero result wins: a later pass never hides it.
    if [ "${result%%=*}" = "$stack" ] && [ "${code:-0}" = "0" ]; then
      code="${result#*=}"
    fi
  done
  [[ "$code" =~ ^[0-9]+$ ]] || code=1
  [ "$code" = "0" ] || findings+=("- \`${stack}\`: exit ${code}")
done

if [ "${#findings[@]}" -eq 0 ]; then
  echo "PASS: ${#stacks[@]} stacks match what the repository declares"
  exit 0
fi

printf '%s\n' "${findings[@]}"
body="$(printf '%s\n' \
  "Exit 2: the stack differs from its declared state (production.json, or for staging the commit it was last applied from)." \
  "Any other code: it could not be checked." \
  "" \
  "${findings[@]}")"

# Only an issue this workflow opened is reused: anyone can open one with the same title.
existing="$(gh api --paginate \
  "repos/${repo}/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100" \
  --jq ".[] | select(.pull_request == null and .title == \"${ISSUE_TITLE}\") | .number")"
existing="${existing%%$'\n'*}"

if [ -n "$existing" ]; then
  gh issue comment "$existing" --repo "$repo" --body "$body"
else
  gh issue create --repo "$repo" --title "$ISSUE_TITLE" --body "$body"
fi
exit 1
