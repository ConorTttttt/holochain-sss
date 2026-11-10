# RC2 change inventory — commits 1–6 of 27

**Preliminary scope inventory — independent security/code review pending.** Exact candidate: `b80e39f1edf67cf3f69d553cc922ed4b2397ba9d` (2026-11-10 retrieval). Per-file metadata from GitHub commit API.

| # | SHA | Date | Message | Files | Changed lines |
|---:|---|---|---|---:|---:|
| 1 | [`fe1017678b`](https://github.com/ConorTttttt/holochain-sss/commit/fe1017678b567cec443c2c268df14d1331532701) | 2026-10-30 | Prepare v0.1.0 experimental release | 29 | 1088 |
| 2 | [`8045d10433`](https://github.com/ConorTttttt/holochain-sss/commit/8045d1043352abf172dc7804874d21bcd34e0e13) | 2026-10-30 | Run CI on release branches | 1 | 2 |
| 3 | [`a8923a8baa`](https://github.com/ConorTttttt/holochain-sss/commit/a8923a8baa8f179556a2eab7ec38d85f265119e0) | 2026-10-31 | Record release candidate verification | 4 | 68 |
| 4 | [`04a13c4651`](https://github.com/ConorTttttt/holochain-sss/commit/04a13c4651fc274725110d9feb0ebdb29866b9ea) | 2026-10-31 | Stop conductors before a test process exits | 8 | 322 |
| 5 | [`5af83a2b8e`](https://github.com/ConorTttttt/holochain-sss/commit/5af83a2b8e0bc4f387688b2eeb6d6925c0df31c2) | 2026-10-31 | Give the restart test a wait that allows one retry | 5 | 92 |
| 6 | [`150e251c33`](https://github.com/ConorTttttt/holochain-sss/commit/150e251c33a5757879f10a388e0e8ec7783a9f3d) | 2026-10-31 | Record the stability investigation | 1 | 26 |

## 1. Prepare v0.1.0 experimental release

SHA: `fe1017678b567cec443c2c268df14d1331532701`. **Review: Pending.** 

- `.github/workflows/ci.yml` — added, +69/-0
- `.github/workflows/conductors.yml` — added, +61/-0
- `.gitignore` — modified, +17/-2
- `CHANGELOG.md` — added, +61/-0
- `README.md` — modified, +47/-22
- `adapters/holochain/Cargo.toml` — modified, +2/-0
- `crates/sss-native/Cargo.toml` — modified, +9/-0
- `crates/sss-native/src/keys.rs` — modified, +37/-7
- `crates/sss-native/tests/dev_key_file.rs` — added, +94/-0
- `crates/sss-native/tests/persistence.rs` — modified, +13/-33
- `docs/ADVISORIES.md` — added, +78/-0
- `docs/API.md` — modified, +6/-4
- `docs/INTEGRATION.md` — modified, +3/-2
- `docs/RELEASE_CHECKLIST.md` — added, +66/-0
- `docs/ROADMAP.md` — modified, +32/-21
- `docs/SECURITY.md` — modified, +49/-16
- `examples/social-recovery/src/main.rs` — modified, +16/-4
- `flake.nix` — modified, +3/-0
- `scripts/build-happ.sh` — modified, +18/-2
- `scripts/check-advisories.sh` — added, +38/-0
- `scripts/check-key-boundary.sh` — added, +33/-0
- `scripts/check-repo.sh` — added, +52/-0
- `scripts/demo.sh` — added, +29/-0
- `scripts/env.sh` — modified, +20/-5
- `scripts/mutation_check.py` — modified, +22/-1
- `scripts/nix-shell.sh` — added, +19/-0
- `scripts/test-all.sh` — added, +18/-0
- `scripts/test-conductors-isolated.sh` — modified, +41/-14
- `scripts/test-conductors.sh` — modified, +1/-1

## 2. Run CI on release branches

SHA: `8045d1043352abf172dc7804874d21bcd34e0e13`. **Review: Pending.** 

- `.github/workflows/ci.yml` — modified, +1/-1

## 3. Record release candidate verification

SHA: `a8923a8baa8f179556a2eab7ec38d85f265119e0`. **Review: Pending.** 

- `CHANGELOG.md` — modified, +4/-2
- `docs/RELEASE_CHECKLIST.md` — modified, +6/-5
- `docs/ROADMAP.md` — modified, +39/-4
- `docs/SECURITY.md` — modified, +5/-3

## 4. Stop conductors before a test process exits

SHA: `04a13c4651fc274725110d9feb0ebdb29866b9ea`. **Review: Pending.** 

- `scripts/diag/exit-census.c` — added, +82/-0
- `scripts/diag/run-test.sh` — added, +101/-0
- `scripts/test-conductors-isolated.sh` — modified, +1/-1
- `tests/src/lib.rs` — modified, +77/-0
- `tests/tests/recovery_e2e.rs` — modified, +2/-0
- `tests/tests/security.rs` — modified, +28/-0
- `tests/tests/shutdown.rs` — added, +27/-0
- `tests/tests/websocket.rs` — modified, +3/-0

## 5. Give the restart test a wait that allows one retry

SHA: `5af83a2b8e0bc4f387688b2eeb6d6925c0df31c2`. **Review: Pending.** 

- `adapters/holochain/src/lib.rs` — modified, +33/-11
- `docs/API.md` — modified, +6/-1
- `scripts/diag/exit-census.c` — modified, +8/-1
- `tests/src/lib.rs` — modified, +14/-3
- `tests/tests/security.rs` — modified, +12/-3

## 6. Record the stability investigation

SHA: `150e251c33a5757879f10a388e0e8ec7783a9f3d`. **Review: Pending.** 

- `docs/ROADMAP.md` — modified, +21/-5
