#!/usr/bin/env bash
# Proves the development key file's boundary: no workspace crate enables it, it
# does not compile unless asked for, and a release build refuses it.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh

feature=insecure-dev-keyfile

if cargo tree --locked --workspace -e normal -f '{p} {f}' | grep -q "$feature"; then
  echo "FAIL: a workspace crate enables $feature" >&2
  exit 1
fi
echo "PASS: no workspace crate enables $feature"

# The compile_fail doctest in keys.rs, and its positive control with the feature.
cargo test --locked -p sss-native --doc keys
cargo test --locked -p sss-native --features "$feature" --doc keys
echo "PASS: DevKeyFile is unreachable by default and compiles only with the feature"

cargo check --locked --release -p sss-native
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
if cargo check --locked --release -p sss-native --features "$feature" 2> "$log"; then
  echo "FAIL: a release build accepted $feature" >&2
  exit 1
fi
if ! grep -q 'refused in release builds' "$log"; then
  cat "$log" >&2
  echo "FAIL: the release build failed for another reason" >&2
  exit 1
fi
echo "PASS: a release build is refused with $feature and builds without it"
