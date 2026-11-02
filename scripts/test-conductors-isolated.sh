#!/usr/bin/env bash
# Runs each conductor test in its own process, two at a time, appending one line
# per test to a results file. Slower than test-conductors.sh, but an interrupted
# run still leaves usable evidence, and tests cannot load each other's conductors.
#
# Each line reads "<exit code> <seconds>s <test name>". The last reads "ALL_DONE"
# only if every listed test ran. The exit status is non-zero unless all passed.
#
# Set SSS_RESULTS_DIR to keep runs apart, SSS_TEST_JOBS to change the parallelism
# and SSS_TEST_TIMEOUT to change the limit per test, in seconds.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh

# Raising this is part of adding a test. It stops a suite that lost tests, or
# never listed any, from reporting success.
expected_tests=37

export SSS_RESULTS_DIR="${SSS_RESULTS_DIR:-$SSS_NATIVE_TARGET/conductor-results}"
export SSS_TEST_TIMEOUT="${SSS_TEST_TIMEOUT:-1200}"
mkdir -p "$SSS_RESULTS_DIR"
results="$SSS_RESULTS_DIR/results.txt"
: > "$results"

scripts/build-happ.sh
build_log="$SSS_RESULTS_DIR/build.log"
cargo test --locked -p sss-integration --no-run 2>&1 | tee "$build_log"

plan="$SSS_RESULTS_DIR/plan.txt"
: > "$plan"
sed -n 's/^ *Executable tests\/.* (\(.*\))$/\1/p' "$build_log" | while read -r binary; do
  "$binary" --list 2>/dev/null | sed -n 's/: test$//p' | while read -r test; do
    printf '%s\t%s\n' "$binary" "$test" >> "$plan"
  done
done
planned=$(wc -l < "$plan")
if [ "$planned" -ne "$expected_tests" ]; then
  echo "error: listed $planned conductor tests, expected $expected_tests" >&2
  exit 1
fi

xargs -d '\n' -n 1 -P "${SSS_TEST_JOBS:-2}" bash -c '
  IFS=$'"'"'\t'"'"' read -r binary test <<< "$0"
  started=$(date +%s)
  code=0
  timeout "$SSS_TEST_TIMEOUT" "$binary" --exact "$test" --nocapture \
    > "$SSS_RESULTS_DIR/test-$test.log" 2>&1 || code=$?
  echo "$code $(( $(date +%s) - started ))s $test" >> "$SSS_RESULTS_DIR/results.txt"
' < "$plan" || true

ran=$(wc -l < "$results")
failed=$(grep -cv '^0 ' "$results" || true)
[ "$ran" -eq "$planned" ] && echo "ALL_DONE $ran tests, $failed failed" >> "$results"
cat "$results"
[ "$ran" -eq "$planned" ] && [ "$failed" -eq 0 ]
