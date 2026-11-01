#!/usr/bin/env bash
# Runs the social-recovery demonstration on real conductors. Arguments go to it.
#
# With --check, runs both acceptance cases instead. Five guardians, threshold
# three: with two offline the vault must open, and with three offline the engine
# must refuse. A crash exits 101, so it cannot pass as a refusal.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh

scripts/build-happ.sh
if [ "${1:-}" != --check ]; then
  exec cargo run --locked -p social-recovery -- "$@"
fi

output="$(mktemp)"
errors="$(mktemp)"
trap 'rm -f "$output" "$errors"' EXIT
run_case() {
  local offline=$1 expected_code=$2 expected_line=$3 code=0
  cargo run --locked -p social-recovery -- --guardians 5 --threshold 3 --offline "$offline" \
    2>"$errors" | tee "$output" || code=${PIPESTATUS[0]}
  if [ "$code" -ne "$expected_code" ] || ! grep -q "$expected_line" "$output"; then
    tail -n 20 "$errors" >&2
    echo "FAIL: --offline $offline exited $code, expected $expected_code and \"$expected_line\"" >&2
    exit 1
  fi
  echo "PASS: 5 guardians, threshold 3, $offline offline: exit $code"
}
run_case 2 0 '^Vault decrypted: '
run_case 3 1 '^Recovery refused: '
