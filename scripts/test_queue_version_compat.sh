#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
bash -n "$0"
rustfmt +1.85.1 --edition 2021 --check "$root/crates/proton-mcp/tests/support/queue_version_fixture.rs"
historical=7ac696e1bb8b081bd26c24eddb0b52ff78e6b25c
current=$(git -C "$root" rev-parse HEAD)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/proton-queue-version.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

printf 'current=%s\nhistorical=%s\n' "$current" "$historical"
mkdir -p "$tmp/current" "$tmp/historical"
git -C "$root" archive "$current" | tar -x -C "$tmp/current"
git -C "$tmp/historical" init -q
git -C "$tmp/historical" remote add origin https://github.com/LordGnomish/homelab-mcp-rs.git
GIT_TERMINAL_PROMPT=0 git -C "$tmp/historical" -c credential.helper= -c core.askPass= fetch -q --depth=1 origin "$historical"
git -C "$tmp/historical" checkout -q FETCH_HEAD
test "$(git -C "$tmp/historical" rev-parse HEAD)" = "$historical"

for version in current historical; do
    mkdir -p "$tmp/$version/crates/proton-mcp/tests/support"
    cp "$root/crates/proton-mcp/tests/support/queue_version_fixture.rs" "$tmp/$version/crates/proton-mcp/tests/support/queue_version_fixture.rs"
    cat >> "$tmp/$version/crates/proton-mcp/tests/approval.rs" <<'EOF'

#[cfg(test)]
mod queue_version_fixture {
    include!("support/queue_version_fixture.rs");
}
EOF
done

run_role() {
    local version=$1
    local role=$2
    local dir=$3
    local target=$4
    mkdir -p "$dir"
    printf '\n== %s %s ==\n' "$version" "$role"
    (
        cd "$tmp/$version"
        PROTON_QUEUE_FIXTURE_ROLE="$role" \
        PROTON_QUEUE_FIXTURE_DIR="$dir" \
        CARGO_TARGET_DIR="$target" \
            cargo +1.85.1 test --locked -p proton-mcp --test approval queue_version_fixture::queue_version_fixture_role -- --exact --nocapture
    )
}

run_role historical write "$tmp/upgrade" "$tmp/target-historical"
run_role current read "$tmp/upgrade" "$tmp/target-current"
run_role current write "$tmp/rollback" "$tmp/target-current"
run_role historical read "$tmp/rollback" "$tmp/target-historical"
