#!/usr/bin/env bash
# Builds the zomes to WASM and packs the DNA and hApp.
set -euo pipefail
cd "$(dirname "$0")/.."

# hdk pulls in getrandom, whose wasm backend the conductor supplies at runtime.
env -u CARGO_TARGET_DIR RUSTFLAGS='--cfg getrandom_backend="custom" -C link-arg=--allow-undefined' \
  cargo build --release --target wasm32-unknown-unknown -p sss_integrity -p sss

hc dna pack dnas/sss/workdir
hc app pack workdir
