#!/usr/bin/env bash
# Count every step from the button of the approval page to the call that sends.
# A tool that approves by itself turns this red.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

check() {
  local pattern="$1"
  local expected="$2"
  mapfile -t hits < <(grep -REIn --include='*.rs' "$pattern" crates/*/src || true)
  if [ "${#hits[@]}" -ne "$expected" ]; then
    printf '%s: found %s, expected %s\n' "$pattern" "${#hits[@]}" "$expected"
    printf '%s\n' "${hits[@]+"${hits[@]}"}"
    exit 1
  fi
}

# Trait method, SMTP implementation, and the one caller in the Proton client.
check 'async fn send_stored_mail' 3
# The page confirm path is the only caller of the send runner.
check 'async fn run_send' 1
check 'async fn confirm_send' 1
check 'confirm_send\(' 2
check 'post\(press_confirm\)' 1
# No tool handler may call the SMTP send.
if grep -REIn --include='*.rs' 'smtp::send_stored_mail' crates/proton-mcp/src/tools; then
  echo "a tool must not call the send"
  exit 1
fi

echo "Send-call guard passed."
