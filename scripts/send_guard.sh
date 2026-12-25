#!/usr/bin/env bash
# One way leads to a person: the last button of the approval page, the queue, the client, and smtp.rs. The compiler
# refuses to send anything but an `Approved` mail. This finds what it cannot see: a second caller of any step.
set -euo pipefail
cd "$(dirname "$0")/.."

# How many lines name it, in the whole repository without tests and documents.
check() {
  local expected=$1
  shift
  mapfile -t hits < <(git grep -nE "$@" -- . ':(exclude)*.md' ':(exclude)scripts/send_guard.sh' \
    ':(exclude,glob)crates/*/tests/**' ':(exclude)crates/mcp-core/src/approval/tests.rs' || true)
  if [ "${#hits[@]}" -ne "$expected" ]; then
    printf '%s: found %s lines, expected %s\n' "$*" "${#hits[@]}" "$expected"
    printf '%s\n' "${hits[@]+"${hits[@]}"}"
    exit 1
  fi
}

check 2 '\bon_press\b'                      # the buttons, and then each step with its one caller
check 2 '\bcarry_out\b'
check 2 '\blast_yes\b'
check 2 '\bclaim\b'
check 2 '\bsync_all\b'                      # a press is on the disk before it counts, no test can cut the power
check 12 '\bApproved\b'                     # every line that names a mail with the owner's yes
check 1 '\boutbound\.send\b'
check 1 '\bsmtp::send\b'
check 1 -i '\brcpt\b'                       # nothing else talks to a mail server
check 0 'lettre|mail-send|sendmail|^name = "[^"]*smtp'  # and no library does, Cargo.lock names all of them
check 2 '\bonly_the_owner\b'                # the login, and the layer in front of every route
check 3 -i 'access-jwt|\bACCESS_LOGIN\b'    # nobody keeps a login and uses it a second time
echo "Send guard passed."
