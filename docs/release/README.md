# RC2 release baseline evidence index — Sprint 1

**Assembled:** 2026-11-10. **Baseline candidate:** `b80e39f1edf67cf3f69d553cc922ed4b2397ba9d`; base `6527458d2fb47bf0f6087a461283bb53803ad73e`. This evidence branch is based on `main`, NOT the candidate; it adds documentation and a workflow proposal only, and does not change RC2.

## Change inventory

GitHub compare says **27 ahead / 0 behind**, **54 net files** in the branch diff. The 27 individual commits and their per-commit changed paths are recorded in these five files:

- [RC2-CHANGE-INVENTORY-01.md](RC2-CHANGE-INVENTORY-01.md) — commits 1–6, each SHA, date, message, file changes.
- [RC2-CHANGE-INVENTORY-02.md](RC2-CHANGE-INVENTORY-02.md) — commits 7–12, each SHA, date, message, file changes.
- [RC2-CHANGE-INVENTORY-03.md](RC2-CHANGE-INVENTORY-03.md) — commits 13–18, each SHA, date, message, file changes.
- [RC2-CHANGE-INVENTORY-04.md](RC2-CHANGE-INVENTORY-04.md) — commits 19–24, each SHA, date, message, file changes.
- [RC2-CHANGE-INVENTORY-05.md](RC2-CHANGE-INVENTORY-05.md) — commits 25–27, each SHA, date, message, file changes.

**Current review state:** Metadata and scope accounted for. Independent per-file security/code review **not complete**, so G1 remains open.

## Net changed files by category

### CI/workflows (2)

- `.github/workflows/ci.yml`
- `.github/workflows/conductors.yml`

### Build/root/examples (7)

- `.gitignore`
- `CHANGELOG.md`
- `Cargo.lock`
- `README.md`
- `examples/social-recovery/Cargo.toml`
- `examples/social-recovery/src/main.rs`
- `flake.nix`

### Holochain adapters/zomes (4)

- `adapters/holochain/Cargo.toml`
- `adapters/holochain/src/lib.rs`
- `adapters/holochain/tests/poll.rs`
- `dnas/sss/zomes/coordinator/sss/src/lib.rs`

### Rust crates (10)

- `crates/sss-native/Cargo.toml`
- `crates/sss-native/src/engine.rs`
- `crates/sss-native/src/error.rs`
- `crates/sss-native/src/keys.rs`
- `crates/sss-native/src/lib.rs`
- `crates/sss-native/tests/common/mod.rs`
- `crates/sss-native/tests/dev_key_file.rs`
- `crates/sss-native/tests/inbox.rs`
- `crates/sss-native/tests/persistence.rs`
- `crates/sss-native/tests/recovery.rs`

### Documentation (7)

- `docs/ADVISORIES.md`
- `docs/API.md`
- `docs/ARCHITECTURE.md`
- `docs/INTEGRATION.md`
- `docs/RELEASE_CHECKLIST.md`
- `docs/ROADMAP.md`
- `docs/SECURITY.md`

### Scripts/diagnostics (17)

- `scripts/build-happ.sh`
- `scripts/check-advisories.sh`
- `scripts/check-key-boundary.sh`
- `scripts/check-repo.sh`
- `scripts/demo.sh`
- `scripts/diag/core-identity.py`
- `scripts/diag/exit-census.c`
- `scripts/diag/run-test.sh`
- `scripts/diag/test-core-attribution.sh`
- `scripts/diag/test_core_identity.py`
- `scripts/env.sh`
- `scripts/mutation-check.sh`
- `scripts/mutation_check.py`
- `scripts/nix-shell.sh`
- `scripts/test-all.sh`
- `scripts/test-conductors-isolated.sh`
- `scripts/test-conductors.sh`

### Integration tests (7)

- `tests/Cargo.toml`
- `tests/src/lib.rs`
- `tests/tests/inbox.rs`
- `tests/tests/recovery_e2e.rs`
- `tests/tests/security.rs`
- `tests/tests/shutdown.rs`
- `tests/tests/websocket.rs`


## Verification and risk evidence

- [RC2-BASELINE-VERIFICATION.md](RC2-BASELINE-VERIFICATION.md): exact-SHA fast CI run, checked step-by-step; full gate still missing heavy suite and file SHA256 sums.
- [RC2-RISK-REGISTER.md](RC2-RISK-REGISTER.md): 16 known risks/findings, GitHub issues, public-release and production blockers. No new risk acceptance signed.
- [RC2-MANUAL-VERIFICATION.md](RC2-MANUAL-VERIFICATION.md): SHA-pinned fallback procedure, not yet executed.
- [Proposed Conductors workflow](../../.github/workflows/conductors.yml): explicit full-SHA checkout with provenance and archived run artifacts; requires review and a merge onto `main` before GitHub dispatch can be used.

## Final Sprint 1 exit constraints

- [ ] Freeze approval and drift check, G3
- [ ] Independent review signoff on all 27 commits and 54 net changed files, G1
- [ ] Risk-owner / security acceptance signoff and backlog reconciliation, G2 and G5
- [x] Fast CI on frozen SHA passes, verified run [41444544054](https://github.com/ConorTttttt/holochain-sss/actions/runs/41444544054)
- [ ] Executable full conductor workflow on `main` or proven manual procedure, G6
- [ ] Conductor run evidence and bundle file SHA-256, G4/G6
- [ ] G7 independent exit decision

This index is a **working baseline**, not a release go decision.
