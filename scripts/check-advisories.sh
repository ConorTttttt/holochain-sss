#!/usr/bin/env bash
# Runs cargo audit and fails on any advisory not reviewed in docs/ADVISORIES.md,
# or on any reviewed there that no longer applies. Nothing is ignored: every
# finding is still printed. Needs network access for the advisory database.
set -euo pipefail
cd "$(dirname "$0")/.."

report="$(mktemp)"
trap 'rm -f "$report"' EXIT
cargo audit --json > "$report" || true
python3 -I - "$report" <<'PY'
import json
import re
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text())
found = {}
for item in report["vulnerabilities"]["list"]:
    advisory, package = item["advisory"], item["package"]
    found[advisory["id"]] = f'{package["name"]} {package["version"]}: {advisory["title"]}'
for kind, items in report.get("warnings", {}).items():
    for item in items:
        advisory = item.get("advisory")
        if advisory:
            found[advisory["id"]] = f'{item["package"]["name"]} {item["package"]["version"]} ({kind}): {advisory["title"]}'

reviewed = set(re.findall(r"RUSTSEC-\d{4}-\d{4}", Path("docs/ADVISORIES.md").read_text()))
for identifier in sorted(found):
    state = "reviewed" if identifier in reviewed else "NEW"
    print(f"{state:9}{identifier}  {found[identifier]}")
new = set(found) - reviewed
stale = reviewed - set(found)
for identifier in sorted(stale):
    print(f"STALE    {identifier}  no longer reported; update docs/ADVISORIES.md")
print(f"{len(found)} findings, {len(new)} new, {len(stale)} stale")
sys.exit(1 if new or stale else 0)
PY
