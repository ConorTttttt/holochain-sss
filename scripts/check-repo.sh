#!/usr/bin/env bash
# Repository integrity: pins, lockfiles, version consistency, referenced scripts,
# and nothing sensitive tracked. Needs git and cargo, and builds nothing.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
problem() {
  echo "FAIL: $1" >&2
  fail=1
}

for file in Cargo.lock flake.lock flake.nix LICENSE README.md CHANGELOG.md docs/SECURITY.md \
  docs/ROADMAP.md docs/RELEASE_CHECKLIST.md docs/ADVISORIES.md; do
  git ls-files --error-unmatch "$file" > /dev/null 2>&1 || problem "$file is not tracked"
done

cargo metadata --locked --format-version 1 > /dev/null || problem "Cargo.lock is out of date"

# The compatibility target. Changing it is a release decision, so it is spelled
# out here as well as in the manifests.
for pin in 'hdi = "=0.8.1"' 'hdk = "=0.7.1"' 'holochain = { version = "=0.7.1"'; do
  grep -qF "$pin" Cargo.toml || problem "Cargo.toml lost the pin: $pin"
done
grep -qF 'holonix.url = "github:holochain/holonix?ref=main-0.7"' flake.nix \
  || problem "flake.nix no longer tracks Holonix main-0.7"
grep -q '"rev"' flake.lock || problem "flake.lock pins no revision"

while read -r manifest; do
  grep -q '^version.workspace = true' "$manifest" \
    || problem "$manifest does not inherit the workspace version"
done < <(git ls-files '*Cargo.toml' | grep -v '^Cargo.toml$')

# Every script named anywhere must exist and be executable.
while read -r script; do
  [ -f "$script" ] || { problem "$script is referenced but missing"; continue; }
  case "$script" in
    *.sh) [ "$script" = scripts/env.sh ] || [ -x "$script" ] || problem "$script is not executable" ;;
  esac
done < <(git grep -hoIE 'scripts/[a-z_-]+\.(sh|py)' -- . ':!CHANGELOG.md' | sort -u)

# Sensitive files, by name and by content. Values are never printed.
if git ls-files | grep -iE '\.(masterkey|sqlite[^/]*|pem|key|p12|pfx|dna|happ)$|(^|/)\.env'; then
  problem "sensitive or generated files are tracked"
fi
pattern='BEGIN [A-Z ]*PRIVATE'' KEY|gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9-]{20,}|AKIA[0-9A-Z]{16}'
if git grep -lIE "$pattern" -- . ':!Cargo.lock' ':!flake.lock'; then
  problem "possible secrets in the files above"
fi

[ "$fail" -eq 0 ] && echo "PASS: repository integrity"
exit "$fail"
