# Sourced by the other scripts.
#
# OpenSSL's Configure writes the absolute build path into configdata.pm inside
# unescaped single quotes, so conductor crates cannot build in a target directory
# whose path contains an apostrophe. The fix belongs upstream, so for such a
# checkout their target directory moves to the user's cache. WASM always stays in
# ./target, where dna.yaml expects it, and needs no OpenSSL.
SSS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export SSS_ROOT
case "$SSS_ROOT" in
  *\'*) sss_default_target="${XDG_CACHE_HOME:-$HOME/.cache}/holochain-sss/target" ;;
  *) sss_default_target="$SSS_ROOT/target" ;;
esac
export SSS_NATIVE_TARGET="${SSS_NATIVE_TARGET:-${CARGO_TARGET_DIR:-$sss_default_target}}"
case "$SSS_NATIVE_TARGET" in
  *\'*)
    echo "error: target directory contains an apostrophe: $SSS_NATIVE_TARGET" >&2
    echo "Set SSS_NATIVE_TARGET to a path without one." >&2
    exit 1
    ;;
esac
export CARGO_TARGET_DIR="$SSS_NATIVE_TARGET"
