#!/usr/bin/env bash
# Runs the multi-agent suite on real conductors. Extra arguments go to cargo test.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh

scripts/build-happ.sh
cargo test --locked -p sss-integration "$@"
