#!/usr/bin/env bash
# Everything, in the order CI runs it, including the conductor suite and both
# demonstration cases. Needs about 12 GB of disk. Stops at the first failure.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh

cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p sss-native --all-targets --features insecure-dev-keyfile -- -D warnings
RUSTFLAGS='--cfg getrandom_backend="custom"' \
  cargo clippy --locked --target wasm32-unknown-unknown -p sss_integrity -p sss -- -D warnings
cargo test --locked
cargo test --locked -p sss-holochain
cargo test --locked -p sss-native --features insecure-dev-keyfile
python3 scripts/diag/test_core_identity.py
scripts/check-key-boundary.sh
scripts/check-repo.sh
scripts/test-conductors-isolated.sh
scripts/demo.sh --check
