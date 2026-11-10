# RC2 change inventory — commits 13–18 of 27

**Preliminary scope inventory — independent security/code review pending.** Exact candidate: `b80e39f1edf67cf3f69d553cc922ed4b2397ba9d` (2026-11-10 retrieval). Per-file metadata from GitHub commit API.

| # | SHA | Date | Message | Files | Changed lines |
|---:|---|---|---|---:|---:|
| 13 | [`e5548d57e2`](https://github.com/ConorTttttt/holochain-sss/commit/e5548d57e24727fb60cb7b9665db5ee33d95716c) | 2026-10-31 | Wait for the held worker before testing the barrier against it | 1 | 8 |
| 14 | [`aee1b02e5c`](https://github.com/ConorTttttt/holochain-sss/commit/aee1b02e5c659a3c5cb9ecec70e6dba98f860c49) | 2026-11-01 | Hold the core-discovery deadline while a core is still growing | 3 | 335 |
| 15 | [`9a33896e58`](https://github.com/ConorTttttt/holochain-sss/commit/9a33896e58790924344c13fabbd106ac0d5eb569) | 2026-11-01 | Keep a message until it can be judged, whatever its inbox position | 13 | 1959 |
| 16 | [`96b9e785b1`](https://github.com/ConorTttttt/holochain-sss/commit/96b9e785b137c6f2b217a6655bfd03b8bdd715b8) | 2026-11-01 | Own each conductor from creation, and outlast its workers | 5 | 547 |
| 17 | [`70eadbf8b3`](https://github.com/ConorTttttt/holochain-sss/commit/70eadbf8b307275f1439566d2b1eba49f6ee9c27) | 2026-11-01 | Pin down the quarantine behaviours that mutation testing left open | 2 | 68 |
| 18 | [`abd6d0486d`](https://github.com/ConorTttttt/holochain-sss/commit/abd6d0486defd5a1554480105978566e2635e66d) | 2026-11-01 | Keep offering shares until a restarted guardian can be reached | 1 | 6 |

## 13. Wait for the held worker before testing the barrier against it

SHA: `e5548d57e24727fb60cb7b9665db5ee33d95716c`. **Review: Pending.** 

- `tests/tests/shutdown.rs` — modified, +7/-1

## 14. Hold the core-discovery deadline while a core is still growing

SHA: `aee1b02e5c659a3c5cb9ecec70e6dba98f860c49`. **Review: Pending.** 

- `scripts/diag/core-identity.py` — modified, +78/-33
- `scripts/diag/test_core_identity.py` — added, +223/-0
- `scripts/test-all.sh` — modified, +1/-0

## 15. Keep a message until it can be judged, whatever its inbox position

SHA: `9a33896e58790924344c13fabbd106ac0d5eb569`. **Review: Pending.** 

- `CHANGELOG.md` — modified, +13/-2
- `adapters/holochain/src/lib.rs` — modified, +107/-44
- `adapters/holochain/tests/poll.rs` — modified, +192/-3
- `crates/sss-native/src/engine.rs` — modified, +388/-99
- `crates/sss-native/src/error.rs` — modified, +45/-10
- `crates/sss-native/src/lib.rs` — modified, +1/-1
- `crates/sss-native/tests/inbox.rs` — modified, +740/-70
- `crates/sss-native/tests/recovery.rs` — modified, +2/-2
- `docs/API.md` — modified, +48/-5
- `docs/SECURITY.md` — modified, +12/-0
- `scripts/mutation_check.py` — modified, +51/-11
- `tests/src/lib.rs` — modified, +1/-1
- `tests/tests/inbox.rs` — modified, +109/-2

## 16. Own each conductor from creation, and outlast its workers

SHA: `96b9e785b137c6f2b217a6655bfd03b8bdd715b8`. **Review: Pending.** 

- `docs/INTEGRATION.md` — modified, +6/-1
- `scripts/test-conductors-isolated.sh` — modified, +1/-1
- `tests/src/lib.rs` — modified, +296/-88
- `tests/tests/security.rs` — modified, +1/-1
- `tests/tests/shutdown.rs` — modified, +150/-2

## 17. Pin down the quarantine behaviours that mutation testing left open

SHA: `70eadbf8b307275f1439566d2b1eba49f6ee9c27`. **Review: Pending.** 

- `crates/sss-native/tests/inbox.rs` — modified, +66/-0
- `scripts/mutation_check.py` — modified, +1/-1

## 18. Keep offering shares until a restarted guardian can be reached

SHA: `abd6d0486defd5a1554480105978566e2635e66d`. **Review: Pending.** 

- `tests/tests/inbox.rs` — modified, +5/-1
