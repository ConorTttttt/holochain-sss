# Sourced by the other scripts.
#
# The conductor tests link a vendored OpenSSL, whose Configure step generates
# broken Perl if the build path contains an apostrophe. Their target directory
# therefore lives outside the checkout. WASM stays in ./target, where dna.yaml
# expects it, and needs no OpenSSL.
export SSS_NATIVE_TARGET="${SSS_NATIVE_TARGET:-$HOME/.cache/holochain-sss/target}"
