# RC2 change inventory — commits 7–12 of 27

**Preliminary scope inventory — independent security/code review pending.** Exact candidate: `b80e39f1edf67cf3f69d553cc922ed4b2397ba9d` (2026-11-10 retrieval). Per-file metadata from GitHub commit API.

| # | SHA | Date | Message | Files | Changed lines |
|---:|---|---|---|---:|---:|
| 7 | [`777eaf0bf9`](https://github.com/ConorTttttt/holochain-sss/commit/777eaf0bf9b34f7d5b0398310bbb01c0ce0be512) | 2026-10-31 | Never skip an inbox message that has not been finished | 12 | 1079 |
| 8 | [`d64da92d72`](https://github.com/ConorTttttt/holochain-sss/commit/d64da92d7261f10ba7f82878fc5e224205323634) | 2026-10-31 | Define when conductor shutdown is complete, and reach it on every path | 10 | 2319 |
| 9 | [`879edc95d7`](https://github.com/ConorTttttt/holochain-sss/commit/879edc95d7c8a3c9ca5a3531614515d76f8830b8) | 2026-10-31 | Make the inbox limits hold under concurrent delivery | 3 | 335 |
| 10 | [`e13726eb12`](https://github.com/ConorTttttt/holochain-sss/commit/e13726eb125e17ec4ef486b502fd2d15577c0532) | 2026-10-31 | Attribute a core dump only to the process that left it | 3 | 309 |
| 11 | [`c710f5be16`](https://github.com/ConorTttttt/holochain-sss/commit/c710f5be16024c9fb04d55e48f3d394ea804d22e) | 2026-10-31 | Stop Kitsune with its conductor, and record the review's findings | 6 | 186 |
| 12 | [`98b5547936`](https://github.com/ConorTttttt/holochain-sss/commit/98b55479362f238e83a910639646cdc32a921c16) | 2026-10-31 | Show that retries alone do not give up a held message | 1 | 4 |

## 7. Never skip an inbox message that has not been finished

SHA: `777eaf0bf9b34f7d5b0398310bbb01c0ce0be512`. **Review: Pending.** 

- `.github/workflows/ci.yml` — modified, +2/-0
- `Cargo.lock` — modified, +3/-0
- `adapters/holochain/Cargo.toml` — modified, +5/-0
- `adapters/holochain/src/lib.rs` — modified, +36/-25
- `adapters/holochain/tests/poll.rs` — added, +372/-0
- `crates/sss-native/src/engine.rs` — modified, +185/-5
- `crates/sss-native/src/error.rs` — modified, +56/-0
- `crates/sss-native/src/lib.rs` — modified, +1/-1
- `crates/sss-native/tests/inbox.rs` — added, +362/-0
- `scripts/mutation-check.sh` — modified, +2/-2
- `scripts/mutation_check.py` — modified, +20/-1
- `scripts/test-all.sh` — modified, +1/-0

## 8. Define when conductor shutdown is complete, and reach it on every path

SHA: `d64da92d7261f10ba7f82878fc5e224205323634`. **Review: Pending.** 

- `Cargo.lock` — modified, +1/-1
- `examples/social-recovery/Cargo.toml` — modified, +0/-1
- `examples/social-recovery/src/main.rs` — modified, +16/-13
- `scripts/test-conductors-isolated.sh` — modified, +1/-1
- `tests/Cargo.toml` — modified, +1/-0
- `tests/src/lib.rs` — modified, +150/-60
- `tests/tests/recovery_e2e.rs` — modified, +104/-102
- `tests/tests/security.rs` — modified, +772/-747
- `tests/tests/shutdown.rs` — modified, +76/-25
- `tests/tests/websocket.rs` — modified, +125/-123

## 9. Make the inbox limits hold under concurrent delivery

SHA: `879edc95d7c8a3c9ca5a3531614515d76f8830b8`. **Review: Pending.** 

- `dnas/sss/zomes/coordinator/sss/src/lib.rs` — modified, +43/-25
- `scripts/test-conductors-isolated.sh` — modified, +1/-1
- `tests/tests/inbox.rs` — added, +265/-0

## 10. Attribute a core dump only to the process that left it

SHA: `e13726eb125e17ec4ef486b502fd2d15577c0532`. **Review: Pending.** 

- `scripts/diag/core-identity.py` — added, +197/-0
- `scripts/diag/run-test.sh` — modified, +19/-8
- `scripts/diag/test-core-attribution.sh` — added, +85/-0

## 11. Stop Kitsune with its conductor, and record the review's findings

SHA: `c710f5be16024c9fb04d55e48f3d394ea804d22e`. **Review: Pending.** 

- `CHANGELOG.md` — modified, +15/-0
- `docs/API.md` — modified, +35/-6
- `docs/ARCHITECTURE.md` — modified, +5/-2
- `docs/ROADMAP.md` — modified, +32/-1
- `docs/SECURITY.md` — modified, +9/-6
- `tests/src/lib.rs` — modified, +67/-8

## 12. Show that retries alone do not give up a held message

SHA: `98b55479362f238e83a910639646cdc32a921c16`. **Review: Pending.** 

- `crates/sss-native/tests/inbox.rs` — modified, +2/-2
