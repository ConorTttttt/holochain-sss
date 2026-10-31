#!/usr/bin/env bash
# Runs one conductor test a bounded number of times, in separate processes, and
# keeps what is needed to diagnose a crash.
#
#   scripts/diag/run-test.sh <binary> <test> <runs> <jobs> <out-dir>
#
# Each line of <out-dir>/ledger.txt reads
#   <class> code=<status> signal=<n> printed_pass=<0|1> pid=<n> start=<ticks> <seconds>s run=<n>
# where <class> is one of pass, assertion, timeout, signal, abnormal.
# "signal" and "abnormal" are failures even when the test had printed a pass.
#
# A timed-out run is killed, with its thread states saved, and leaves no core.
# Set SSS_DIAG_TIMEOUT to change the limit per run, in seconds, and
# SSS_DIAG_MAX_CORES to change how many core dumps are kept. Core dumps hold test
# process memory, which includes throwaway test keys and shares: they stay
# private to this user and must never be uploaded. Backtraces are taken without
# local variables, so they do not contain such values.
#
# Needs a kernel core_pattern that honours `ulimit -c`. With Apport, cores land
# in /var/lib/apport/coredump, which is where this looks for them. A core is kept
# only if scripts/diag/core-identity.py ties it to the exact process and build;
# otherwise ledger-notes.txt says why not. Set SSS_DIAG_CORE_WAIT to change how
# long to wait for a core to appear, in seconds. Apport keeps five cores per user,
# so a burst of crashes can displace one before it is copied here.
set -euo pipefail
[ $# -eq 5 ] || { sed -n 2,6p "$0" >&2; exit 2; }
binary=$(readlink -f "$1"); test=$2; runs=$3; jobs=$4; out=$5
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
mkdir -p "$out"; chmod 700 "$out"; out=$(cd "$out" && pwd)

census="$out/exit-census.so"
[ -e "$census" ] || gcc -shared -fPIC -O1 -o "$census" "$here/exit-census.c"

binary_sha256=$(sha256sum "$binary" | cut -d' ' -f1)
{
  echo "commit=$(git -C "$root" rev-parse HEAD)"
  echo "dirty_files=$(git -C "$root" status --porcelain | wc -l)"
  echo "binary=$binary"
  echo "binary_sha256=$binary_sha256"
  echo "test=$test runs=$runs jobs=$jobs started=$(date -Is)"
  echo "kernel=$(uname -r) cpus=$(nproc)"
  echo "core_pattern=$(cat /proc/sys/kernel/core_pattern)"
  echo "RUSTFLAGS=${RUSTFLAGS:-} ASAN_OPTIONS=${ASAN_OPTIONS:-}"
  echo "abort_control=${SSS_DIAG_ABORT_AT_EXIT:-0}"
} >> "$out/build-info.txt"

export binary binary_sha256 test out census root
export SSS_DIAG_TIMEOUT="${SSS_DIAG_TIMEOUT:-900}"
export SSS_DIAG_MAX_CORES="${SSS_DIAG_MAX_CORES:-3}"
export SSS_DIAG_CORE_WAIT="${SSS_DIAG_CORE_WAIT:-120}"
export here

one() {
  local run=$1 log="$out/$1.log" started code=0 class signal=0 pass core kept start
  started=$(date +%s)
  # The test runs as a direct child, so `wait` reports its real status. timeout(1)
  # is not used: its reporting of a child killed by a signal varies by version.
  # Apport's directory is root-owned, so a core left there cannot be removed by
  # this script. Keep room for several on the root filesystem before allowing one.
  ( [ "$(df --output=avail -BG / | tail -1 | tr -dc 0-9)" -lt 6 ] || ulimit -c unlimited
    LD_PRELOAD="$census" exec "$binary" --exact "$test" --nocapture
  ) > "$log" 2>&1 &
  local child=$!
  # Stays readable until `wait` below reaps the process. The process start time
  # follows the last ")", as the command name may contain anything.
  start=$(sed 's/.*) //' "/proc/$child/stat" 2>/dev/null | cut -d' ' -f20 || true)
  ( limit=$(( $(date +%s) + SSS_DIAG_TIMEOUT ))
    while kill -0 "$child" 2>/dev/null; do
      if [ "$(date +%s)" -ge "$limit" ]; then
        touch "$out/$run.timed-out"
        for task in /proc/"$child"/task/*; do
          echo "$(cat "$task/comm") $(cat "$task/wchan" 2>/dev/null)"
        done | sort | uniq -c | sort -rn > "$out/$run.threads-at-timeout.txt"
        kill -KILL "$child"; break
      fi
      sleep 2
    done ) > /dev/null 2>&1 &
  local watchdog=$!
  wait "$child" || code=$?
  wait "$watchdog" || true
  pass=$(grep -c '^test result: ok' "$log" || true)
  if [ -e "$out/$run.timed-out" ]; then class=timeout
  elif [ "$code" -gt 128 ]; then class=signal; signal=$((code - 128))
  elif [ "$code" -eq 101 ]; then class=assertion
  elif [ "$code" -eq 0 ] && [ "$pass" -ge 1 ]; then class=pass
  else class=abnormal; fi
  echo "$class code=$code signal=$signal printed_pass=$pass pid=$child start=${start:-unknown} $(( $(date +%s) - started ))s run=$run" >> "$out/ledger.txt"

  [ "$class" = signal ] || return 0
  core=$(python3 "$here/core-identity.py" find --binary "$binary" --pid "$child" \
    --start "${start:-0}" --sha256 "$binary_sha256" --wait "$SSS_DIAG_CORE_WAIT" 2>> "$out/ledger-notes.txt" || true)
  [ -n "$core" ] || { echo "run $run: no core attributed" >> "$out/ledger-notes.txt"; return 0; }
  ( flock 9
    kept=$(ls "$out"/*.core 2>/dev/null | wc -l)
    if [ "$kept" -lt "$SSS_DIAG_MAX_CORES" ]; then
      cp "$core" "$out/$run.core"; chmod 600 "$out/$run.core"
      gdb -q -batch -nx -ex 'set pagination off' -ex 'info threads' \
        -ex 'thread apply all bt 40' "$binary" "$out/$run.core" \
        > "$out/$run.backtrace.txt" 2>&1 || true
      grep -nE 'malloc_printerr|_int_free|_int_malloc|abort|OPENSSL_cleanup|sqlite3' \
        "$out/$run.backtrace.txt" | head -40 > "$out/$run.backtrace-summary.txt" || true
    else
      echo "run $run: core limit reached, not kept" >> "$out/ledger-notes.txt"
    fi
    ) 9> "$out/.lock"
}
export -f one

seq 1 "$runs" | xargs -P "$jobs" -I{} bash -c 'one {}'
{ echo "total=$(wc -l < "$out/ledger.txt")"; cut -d' ' -f1 "$out/ledger.txt" | sort | uniq -c
  echo "finished=$(date -Is)"; } | tee "$out/summary.txt"
