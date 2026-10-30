#!/usr/bin/env bash
# Runs each conductor test in its own process, two at a time, appending one line
# per test to a results file. Slower than test-conductors.sh, but an interrupted
# run still leaves usable evidence, and tests cannot load each other's conductors.
#
# Each line reads "<exit code> <seconds>s <test name>".
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh

scripts/build-happ.sh
CARGO_TARGET_DIR="$SSS_NATIVE_TARGET" cargo test -p sss-integration --no-run

export SSS_RESULTS_DIR="${SSS_RESULTS_DIR:-$(dirname "$SSS_NATIVE_TARGET")}"
results="$SSS_RESULTS_DIR/results.txt"
: > "$results"
for name in recovery_e2e security websocket; do
  binary=$(ls -t "$SSS_NATIVE_TARGET/debug/deps/$name"-* | grep -v '\.d$' | head -1)
  "$binary" --list 2>/dev/null | sed -n 's/: test$//p' | while read -r test; do
    echo "$binary $test"
  done
done | xargs -P 2 -L 1 bash -c '
  started=$(date +%s)
  "$0" --exact "$1" --nocapture > "$SSS_RESULTS_DIR/test-$1.log" 2>&1
  code=$?
  echo "$code $(( $(date +%s) - started ))s $1" >> "$SSS_RESULTS_DIR/results.txt"'
echo "ALL_DONE $(wc -l < "$results") tests, $(grep -cv '^0 ' "$results") failed" >> "$results"
! grep -qv '^0 ' <(grep -v '^ALL_DONE' "$results")
