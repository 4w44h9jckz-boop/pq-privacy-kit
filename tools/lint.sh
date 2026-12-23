#!/usr/bin/env bash
# Formatting and clippy for the kit's own crates. Vendored crates are left as they are.
set -euo pipefail
cd "$(dirname "$0")/.."
kit=()
for m in crates/*/Cargo.toml examples/*/Cargo.toml; do
  kit+=(-p "$(sed -n 's/^name = "\(.*\)"/\1/p' "$m" | head -1)")
done
cargo fmt "${kit[@]}" -- --check
cargo clippy "${kit[@]}" --no-deps --all-targets -- -D warnings
