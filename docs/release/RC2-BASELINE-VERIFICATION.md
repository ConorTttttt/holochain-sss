# RC2 baseline verification — Sprint 1 / G3 and G4

**Candidate:** `release/v0.1.0-rc.2` / `b80e39f1edf67cf3f69d553cc922ed4b2397ba9d`

**Base:** `main` / `6527458d2fb47bf0f6087a461283bb53803ad73e`. GitHub comparison: 27 commits ahead, zero behind.

**Freeze declaration (recorded 2026-11-10):** For Sprint 1 purposes the exact release candidate is `b80e39f1edf67cf3f69d553cc922ed4b2397ba9d`. Do **not** accept later commits on the moving RC2 branch as part of the candidate. A new commit requires a new reviewed candidate SHA, an updated inventory and re-execution of affected verification. This is a **procedural freeze**, not enforced by branch-protection rules; recheck the remote head before any release action. No product-code change is included in this documentation branch.

## Verified CI evidence, exact SHA

Run: [GitHub Actions CI #41444544054](https://github.com/ConorTttttt/holochain-sss/actions/runs/41444544054), triggered by push on 2026-11-02 12:25 UTC; conclusion **SUCCESS**, `head_sha=b80e39f1edf67cf3f69d553cc922ed4b2397ba9d`. This is an existing completed run, not a test run performed on 2026-11-10.

| CI job/step | Conclusion | Evidence |
|---|---|---|
| Format, lint, native tests, WASM | PASS | [job 125274286998](https://github.com/ConorTttttt/holochain-sss/actions/runs/41444544054/job/125274286998) |
| Repository integrity and dependency locking | PASS | same job: log says `PASS: repository integrity` |
| Cargo formatting | PASS | same job |
| Clippy native crates, dev key feature, and WASM zomes | PASS | same job |
| Native tests, adapter tests, and feature tests | PASS | same job (individual `test result: ok` lines; zero failures) |
| Development-key boundary | PASS | same job |
| WASM / DNA / hApp build | PASS | same job; DNA hash below |
| Dependency advisories | PASS | [job 125274286629](https://github.com/ConorTttttt/holochain-sss/actions/runs/41444544054/job/125274286629) |

**DNA hash printed by build log:** `uhC0kAWHk_BfAzip2d2d1QLaP0TKhlsabjZjCue99rb3ebiG3DJgW`.

**Advisories:** 31 findings (13 vulnerabilities and 18 warnings) listed and recognized by the advisory check. Successful review is **not evidence the vulnerabilities are fixed**. [Release advisory tracking](https://github.com/ConorTttttt/holochain-sss/issues/28).

**Provenance:** GitHub Actions job statuses and downloaded raw GitHub-hosted job logs, checked on 2026-11-10. The generic combined-status endpoint returned no status contexts, but the Actions workflow run and check-runs endpoints confirm 2 completed successful checks for this exact SHA. Do not treat the empty combined-status response as CI failure.

## Verification coverage not yet established for the frozen SHA

- [ ] **Conductor suite**: No successful GitHub `Conductors` workflow run on `b80e39f1edf67cf3f69d553cc922ed4b2397ba9d` verified.
- [ ] **Whole-workspace Clippy**: Only the native/development/WASM Clippy variants are proven from the CI job; the separate `Conductors` workflow includes `cargo clippy --locked --workspace --all-targets -- -D warnings`.
- [ ] **Both demonstration cases**: No exact-SHA recent `scripts/demo.sh --check` evidence established here.
- [ ] **Bundle checksums**: DNA *identity hash* is recorded, but this is not a `sha256sum` for the DNA and hApp file bytes. No downloaded build artifact or `SHA256SUMS` file was available from this CI run.
- [ ] **Independent code review and risk sign-off**: Not established by CI.
- [ ] **Fresh local replication**: This assistant environment lacks Nix, Cargo and a checked-out copy of the private repo. No new native/WASM test execution is claimed; existing GitHub CI evidence has been inspected instead.

## Evidence and status policy

- G3: **identity captured; procedural freeze recorded; formal owner approval/branch-drift check pending**.
- G4: **fast CI subgate PASS for the exact SHA**; **full gate pending** artifact checksums and any required evidence from separate conductor/workspace checks. See issue #4.
- G6: **pending** install/review of the dispatch workflow on the default branch (or an independently executed manual procedure).

The experiment is unaudited; none of these observations authorize a public or production release.
