#!/usr/bin/env bash
# Hands resources from the state of one stack to another and calls no provider, so a secret that
# only the state holds survives. OpenTofu has no command for two remote states: its `state mv`
# takes a second file only for local ones, so both are pulled, moved as files and pushed.
# Run it through run.sh, which loads the keys of the state store:
#   bash stacks/00-foundation/run.sh move-state <from_stack> <to_stack> <new_backup_dir> <address>...
#   bash stacks/00-foundation/run.sh restore-state <from_stack> <to_stack> <backup_dir>
# The way back is the move in the other direction. `restore-state` is only for a move that stopped
# between its two writes: it takes the resources out of <to_stack> again.
set -euo pipefail
umask 077
export TF_ENCRYPTION REPO_ROOT="${REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
IAC_HELPER="$(dirname "${BASH_SOURCE[0]}")/../../.github/actions/iac/run_iac_stack.sh"
# Plain states stay in memory. `init` also puts the providers that the states name there: about 440 MB.
[ "$(df --output=avail -m /dev/shm | tail -n 1)" -ge 500 ] || { echo "ERROR: /dev/shm needs 500 MB of free room" >&2; exit 1; }
tmp_dir="$(mktemp -d -p /dev/shm)"
trap 'rm -rf "$tmp_dir"' EXIT
trap 'exit 130' HUP INT TERM
mkdir "$tmp_dir/copy" "$tmp_dir/mv"
printf 'terraform {\n  backend "local" { path = "state" }\n}\n' > "$tmp_dir/copy/main.tf"

fail() { echo "ERROR: $*" >&2; exit 1; }

use_key_of() { TF_ENCRYPTION="$(bash "$IAC_HELPER" print-tf-encryption "$1")"; }

# Only the backend of the stack: an `init` in the checkout would write its provider lock file.
backend_of() {
  use_key_of "$1"
  dir="$tmp_dir/at/$1"
  [ ! -d "$dir" ] || return 0
  mkdir -p "$dir"
  cp "$REPO_ROOT/$1/backend.tf" "$dir/"
  tofu -chdir="$dir" init -input=false -no-color >/dev/null
}

pull_state() {
  backend_of "$1"
  tofu -chdir="$dir" state pull > "$2"
  jq -e '(.resources | type) == "array" and (.lineage // "") != ""' "$2" >/dev/null || fail "no state to read for $1"
}

# Writes state $2 as the successor of state $3. OpenTofu refuses it when $3 is no longer the latest.
push_after() {
  backend_of "$1"
  jq --argjson last "$(jq .serial "$3")" '.serial = $last + 1' "$2" > "$tmp_dir/next.json"
  tofu -chdir="$dir" state push "$tmp_dir/next.json" >/dev/null
}

# A backup is a local state file, encrypted with the key of stack $1.
write_backup() {
  use_key_of "$1"
  tofu -chdir="$tmp_dir/copy" state push "$2" >/dev/null
  jq -e '(has("resources") | not) and (.encrypted_data | length) > 0' "$tmp_dir/copy/state" >/dev/null
  mv "$tmp_dir/copy/state" "$3"
}

read_backup() {
  use_key_of "$1"
  cp "$2" "$tmp_dir/copy/state"
  tofu -chdir="$tmp_dir/copy" state pull > "$3"
  rm "$tmp_dir/copy/state"
}

instances() { # every instance that the given states hold, with all its attributes
  jq -sS '[.[].resources[] | .instances[] as $i | del(.instances) + {i: $i}] | sort' "$@"
}

move_state() {
  local from="$1" to="$2" backup="$3" address side dir
  shift 3
  mkdir "$backup" # an existing directory may hold the backup of an earlier try
  for side in from to; do
    pull_state "${!side}" "$tmp_dir/$side.json"
    write_backup "${!side}" "$tmp_dir/$side.json" "$backup/$side.tfstate"
    read_backup "${!side}" "$backup/$side.tfstate" "$tmp_dir/$side.back"
    diff <(instances "$tmp_dir/$side.json") <(instances "$tmp_dir/$side.back") >/dev/null ||
      fail "the backup of ${!side} does not read back"
    cp "$tmp_dir/$side.json" "$tmp_dir/mv/$side.json"
  done
  for address in "$@"; do
    env -u TF_ENCRYPTION tofu -chdir="$tmp_dir/mv" state mv -backup=- -backup-out=- \
      -state=from.json -state-out=to.json "$address" "$address"
  done
  diff <(instances "$tmp_dir"/{from,to}.json) <(instances "$tmp_dir"/mv/{from,to}.json) >/dev/null ||
    fail "the move would change more than the place of a resource; nothing was written"
  echo "BACKUP: $backup/from.tfstate ($from), $backup/to.tfstate ($to)"
  if [ "${CONFIRM_MOVE_STATE:-}" != "$from->$to" ]; then
    echo "CHECKED: nothing was written; set CONFIRM_MOVE_STATE='$from->$to' and a new backup directory to move"
    return 0
  fi
  trap '' HUP INT TERM # the two writes belong together
  # The receiver first: a stop in between leaves a resource in both states, never in none.
  push_after "$to" "$tmp_dir/mv/to.json" "$tmp_dir/to.json" || fail "$to was not written; nothing has moved"
  push_after "$from" "$tmp_dir/mv/from.json" "$tmp_dir/from.json" ||
    fail "$to has the resources and $from still has them too; run restore-state $from $to $backup"
  echo "MOVED: $# address(es) from $from to $to"
}

restore_state() {
  pull_state "$1" "$tmp_dir/from.json"
  pull_state "$2" "$tmp_dir/to.json"
  read_backup "$2" "$3/to.tfstate" "$tmp_dir/old.json"
  # What goes must still be in <from_stack>, and nothing else may have changed since.
  jq -es '(.[0] - .[1] - .[2]) + (.[1] - .[0]) == []' <(instances "$tmp_dir/to.json") \
    <(instances "$tmp_dir/old.json") <(instances "$tmp_dir/from.json") >/dev/null ||
    fail "$2 holds something that neither its backup nor $1 has; nothing was written"
  push_after "$2" "$tmp_dir/old.json" "$tmp_dir/to.json"
  echo "RESTORED: $2 from $3"
}

tofu -chdir="$tmp_dir/copy" init -input=false -no-color >/dev/null
case "${1:-}:$#" in
  move-state:[5-9] | move-state:[1-9][0-9]) move_state "${@:2}" ;;
  restore-state:4) restore_state "${@:2}" ;;
  *) sed -n '5,7s/^# *//p' "$0" >&2; exit 2 ;;
esac
