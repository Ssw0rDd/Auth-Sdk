#!/usr/bin/env bash
# `cargo audit bin` on a built binary: the dependency list that cargo-auditable
# embedded is checked against a fresh RustSec database, so the shipped artifact
# is checked and not only Cargo.lock.
#
#   scripts/ci/audit-bin.sh path/to/sdk-auth-server
#
# Any advisory, and any warning (unmaintained, unsound, yanked), is fatal,
# except the IDs in the `ignore = [...]` list of deny.toml: that file stays the
# only exception list, here as in `cargo deny check`.
set -euo pipefail

bin="${1:?usage: audit-bin.sh <binary>}"
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

ignores=$(awk '/^ignore *= *\[/{f=1} f{print} f && /\]/{exit}' "$root/deny.toml" | grep -o 'RUSTSEC-[0-9]*-[0-9]*' || true)
args=()
for id in $ignores; do args+=(--ignore "$id"); done
echo "[audit-bin] ${bin}; exceptions from deny.toml: ${ignores:-none}"

# The options belong to `cargo audit`, before the `bin` subcommand.
cargo audit --deny warnings ${args[@]+"${args[@]}"} bin "$bin"
