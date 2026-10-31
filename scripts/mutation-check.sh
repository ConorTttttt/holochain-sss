#!/usr/bin/env bash
# Disables one safety check at a time and confirms that some test notices. A
# surviving mutant means that check is untested.
#
# Works on a throwaway copy: an interrupted run must never be able to leave a
# security check disabled in the real tree. Native tests only.
set -euo pipefail
source="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cp -r "$source/crates" "$source/adapters" "$source/scripts" "$source/Cargo.lock" "$source/Cargo.toml" "$work/"
cd "$work"
python3 -I - <<'PY'
import re
text = open("Cargo.toml").read()
text = re.sub(
    r"members = \[.*?\]\n# `cargo test`",
    'members = ["crates/sss-core", "crates/sss-protocol", "crates/sss-native", "adapters/holochain"]\n# `cargo test`',
    text, count=1, flags=re.S)
text = re.sub(r'\[profile\.release\.package\.sss(_integrity)?\]\nopt-level = "z"\n', "", text)
open("Cargo.toml", "w").write(text)
PY
python3 -I scripts/mutation_check.py
