#!/usr/bin/env bash
# Enters the pinned Holonix shell, or runs a command in it from the checkout.
#
# `nix develop` generates a broken shell script when started from, or pointed at,
# a path containing an apostrophe. This starts it from / and, for such a checkout,
# from a copy of flake.nix and flake.lock, which carry all of the pins.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
flake="$root"
case "$root" in
  *\'*)
    flake="${XDG_CACHE_HOME:-$HOME/.cache}/holochain-sss/flake"
    mkdir -p "$flake"
    cp "$root/flake.nix" "$root/flake.lock" "$flake/"
    ;;
esac
[ $# -gt 0 ] || set -- bash
cd /
exec nix develop "$flake" --command bash -c 'cd "$0" && exec "$@"' "$root" "$@"
