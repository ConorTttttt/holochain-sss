#!/usr/bin/env bash
# Shows that scripts/diag/run-test.sh attaches a core only to the process that
# left it. Several processes of two builds crash at once, the second build under
# the same path as the first, and decoys are offered. Needs a kernel core_pattern
# that writes cores to Apport's directory, and leaves small cores there, which
# only root can remove. Apport keeps five cores per user and discards the oldest,
# so running this displaces any core not yet copied elsewhere.
#
# The check is on the result of each run: a core is kept only for its own process.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/core-attribution.XXXXXX")
trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL: $1" >&2; exit 1; }

cat > "$work/crash.c" <<'C'
#include <stdlib.h>
#include <unistd.h>
#ifndef BUILD
#define BUILD 1
#endif
volatile int build = BUILD;
int main(void) { usleep(20000 * (getpid() % 25)); abort(); }
C
gcc -g -Wl,--build-id -DBUILD=1 -o "$work/crasher" "$work/crash.c"

export SSS_DIAG_CORE_WAIT=30 SSS_DIAG_MAX_CORES=4
"$here/run-test.sh" "$work/crasher" crash 4 4 "$work/runs" > /dev/null
for run in 1 2 3 4; do
  line=$(grep " run=$run\$" "$work/runs/ledger.txt")
  case "$line" in signal*) ;; *) fail "run $run was not classed as a signal: $line" ;; esac
  pid=$(sed -n 's/.* pid=\([0-9]*\) .*/\1/p' <<< "$line")
  [ -s "$work/runs/$run.core" ] || fail "run $run kept no core"
  recorded=$(python3 "$here/core-identity.py" show "$work/runs/$run.core" | sed 's/pid=\([0-9]*\).*/\1/')
  [ "$recorded" = "$pid" ] || fail "run $run (pid $pid) was given the core of pid $recorded"
done
echo "PASS: 4 simultaneous crashes, each with its own core"

# Keep one of those cores and try to make it pass for something else.
victim=$(grep ' run=1$' "$work/runs/ledger.txt")
pid=$(sed -n 's/.* pid=\([0-9]*\) .*/\1/p' <<< "$victim")
start=$(sed -n 's/.* start=\([0-9]*\) .*/\1/p' <<< "$victim")
exe=$(readlink -f "$work/crasher")
sanitized=${exe//\//_}; name="core.${sanitized//./_}.1000.boot.$pid.$start"
mkdir "$work/cores"
find_core() {
  python3 "$here/core-identity.py" find --dir "$work/cores" --binary "$exe" \
    --pid "$1" --start "$2" --wait 1
}
install -m 600 "$work/runs/1.core" "$work/cores/$name"
[ "$(find_core "$pid" "$start")" = "$work/cores/$name" ] || fail "the true core was not found"
echo "PASS: the true core is found"

find_core "$pid" 1 2> /dev/null && fail "accepted a core from another start time"
find_core 1 "$start" 2> /dev/null && fail "accepted a core from another process id"
echo "PASS: a reused process id does not match"

# Newer, and named exactly for this process, but written by another.
install -m 600 "$work/runs/2.core" "$work/cores/$name"
find_core "$pid" "$start" 2> /dev/null && fail "accepted another process's core under this name"
echo "PASS: a misnamed core is refused"

# Same path, same process id, different build.
install -m 600 "$work/runs/1.core" "$work/cores/$name"
gcc -g -Wl,--build-id -DBUILD=2 -o "$work/crasher" "$work/crash.c"
find_core "$pid" "$start" 2> /dev/null && fail "accepted a core from another build"
echo "PASS: a core from another build is refused"

# Rust test binaries have no build id, so the hash taken at the start decides.
gcc -g -Wl,--build-id=none -DBUILD=1 -o "$work/crasher" "$work/crash.c"
"$here/run-test.sh" "$work/crasher" crash 1 1 "$work/plain" > /dev/null
[ -s "$work/plain/1.core" ] || fail "a core was not kept for a binary with no build id"
hash=$(sed -n 's/^binary_sha256=//p' "$work/plain/build-info.txt")
line=$(cat "$work/plain/ledger.txt")
pid=$(sed -n 's/.* pid=\([0-9]*\) .*/\1/p' <<< "$line")
start=$(sed -n 's/.* start=\([0-9]*\) .*/\1/p' <<< "$line")
install -m 600 "$work/plain/1.core" "$work/cores/${name%.*.*}.$pid.$start"
find_plain() {
  python3 "$here/core-identity.py" find --dir "$work/cores" --binary "$exe" \
    --pid "$pid" --start "$start" --sha256 "$hash" --wait 1
}
find_plain > /dev/null || fail "the true core of a binary with no build id was not found"
gcc -g -Wl,--build-id=none -DBUILD=2 -o "$work/crasher" "$work/crash.c"
find_plain 2> /dev/null && fail "accepted a core after the binary changed"
echo "PASS: with no build id, a core is refused once the binary has changed"
