# RC2 change inventory — commits 19–24 of 27

**Preliminary scope inventory — independent security/code review pending.** Exact candidate: `b80e39f1edf67cf3f69d553cc922ed4b2397ba9d` (2026-11-10 retrieval). Per-file metadata from GitHub commit API.

| # | SHA | Date | Message | Files | Changed lines |
|---:|---|---|---|---:|---:|
| 19 | [`ac04b7fdbe`](https://github.com/ConorTttttt/holochain-sss/commit/ac04b7fdbea5f3692061e56b6bfebcc5172f6e44) | 2026-11-01 | Record the second remediation, and keep the reason a demonstration failed | 2 | 27 |
| 20 | [`1aa71df0a2`](https://github.com/ConorTttttt/holochain-sss/commit/1aa71df0a2e7c0f2f7739808654e2f1b691c079d) | 2026-11-02 | Wake waiting messages durably, authenticate the cited binding, check shares early | 8 | 1034 |
| 21 | [`f5f64cd3b2`](https://github.com/ConorTttttt/holochain-sss/commit/f5f64cd3b2596a6e0e4f7990946cb97ec6885c8a) | 2026-11-02 | Own each conductor's directory before Holochain builds it | 5 | 377 |
| 22 | [`ab5920ae01`](https://github.com/ConorTttttt/holochain-sss/commit/ab5920ae01304c241bea5e42925d7ac38f5889af) | 2026-11-02 | Accept a core only once every byte its ELF headers declare is present | 2 | 264 |
| 23 | [`cabd80ed41`](https://github.com/ConorTttttt/holochain-sss/commit/cabd80ed416a8d358b930a216735e69679c4e5cb) | 2026-11-02 | Document the third remediation's behaviour and its limits | 3 | 60 |
| 24 | [`e67aaba071`](https://github.com/ConorTttttt/holochain-sss/commit/e67aaba071205412ae73c1beaead117a4fa87255) | 2026-11-02 | Look a sender's bindings up once per hold, and only while a message waits | 3 | 212 |

## 19. Record the second remediation, and keep the reason a demonstration failed

SHA: `ac04b7fdbea5f3692061e56b6bfebcc5172f6e44`. **Review: Pending.** 

- `docs/ROADMAP.md` — modified, +21/-0
- `scripts/demo.sh` — modified, +4/-2

## 20. Wake waiting messages durably, authenticate the cited binding, check shares early

SHA: `1aa71df0a2e7c0f2f7739808654e2f1b691c079d`. **Review: Pending.** 

- `adapters/holochain/src/lib.rs` — modified, +61/-27
- `adapters/holochain/tests/poll.rs` — modified, +156/-0
- `crates/sss-native/src/engine.rs` — modified, +243/-84
- `crates/sss-native/src/error.rs` — modified, +2/-1
- `crates/sss-native/tests/common/mod.rs` — modified, +1/-1
- `crates/sss-native/tests/inbox.rs` — modified, +355/-2
- `crates/sss-native/tests/recovery.rs` — modified, +52/-11
- `scripts/mutation_check.py` — modified, +28/-10

## 21. Own each conductor's directory before Holochain builds it

SHA: `f5f64cd3b2596a6e0e4f7990946cb97ec6885c8a`. **Review: Pending.** 

- `Cargo.lock` — modified, +2/-0
- `scripts/test-conductors-isolated.sh` — modified, +1/-1
- `tests/Cargo.toml` — modified, +2/-0
- `tests/src/lib.rs` — modified, +165/-14
- `tests/tests/shutdown.rs` — modified, +187/-5

## 22. Accept a core only once every byte its ELF headers declare is present

SHA: `ab5920ae01304c241bea5e42925d7ac38f5889af`. **Review: Pending.** 

- `scripts/diag/core-identity.py` — modified, +115/-22
- `scripts/diag/test_core_identity.py` — modified, +119/-8

## 23. Document the third remediation's behaviour and its limits

SHA: `cabd80ed416a8d358b930a216735e69679c4e5cb`. **Review: Pending.** 

- `CHANGELOG.md` — modified, +23/-0
- `docs/API.md` — modified, +13/-2
- `docs/SECURITY.md` — modified, +20/-2

## 24. Look a sender's bindings up once per hold, and only while a message waits

SHA: `e67aaba071205412ae73c1beaead117a4fa87255`. **Review: Pending.** 

- `adapters/holochain/src/lib.rs` — modified, +24/-9
- `adapters/holochain/tests/poll.rs` — modified, +165/-1
- `scripts/mutation_check.py` — modified, +12/-1
