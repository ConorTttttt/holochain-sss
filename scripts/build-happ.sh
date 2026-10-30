#!/usr/bin/env bash
# Builds the zomes to WASM and packs the DNA and hApp.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh

# hdk pulls in getrandom, whose wasm backend the conductor supplies at runtime.
# Panic locations embed source paths. Remapping them keeps the builder's home
# directory out of the bundle, and its DNA hash independent of the machine. Each
# element is passed whole, as these paths may contain spaces.
rustflags=(
  --cfg 'getrandom_backend="custom"'
  -Clink-arg=--allow-undefined
  "--remap-path-prefix=$SSS_ROOT=/build/holochain-sss"
  "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/build/cargo"
  "--remap-path-prefix=$(rustc --print sysroot)=/build/rust"
)
encoded="$(IFS=$'\x1f'; echo "${rustflags[*]}")"
env -u CARGO_TARGET_DIR -u RUSTFLAGS CARGO_ENCODED_RUSTFLAGS="$encoded" \
  cargo build --locked --release --target wasm32-unknown-unknown -p sss_integrity -p sss

hc dna pack dnas/sss/workdir
hc app pack workdir
sha256sum dnas/sss/workdir/sss.dna workdir/holochain-sss.happ \
  target/wasm32-unknown-unknown/release/sss_integrity.wasm \
  target/wasm32-unknown-unknown/release/sss.wasm
echo "DNA hash: $(hc dna hash dnas/sss/workdir/sss.dna)"
