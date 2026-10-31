# Changelog

All notable changes. This project is experimental and has not been audited.
Versions below 1.0 may break anything between releases.

## [0.1.0] - Unreleased

First experimental developer release. **Not production-ready. Do not protect anything
valuable with it.** Open blockers are in `docs/SECURITY.md`.

### Included

- `sss-core`: Shamir sharing of a random 256-bit key over GF(256) with `vsss-rs`, share
  commitments and a key-committing verifier.
- `sss-protocol`: wire types, which compile to WASM.
- `sss-native`: sealed channels, encrypted transactional storage, and the owner,
  guardian and requester state machines.
- `sss-holochain`: `SssNode`, driving the engine through zome calls or a WebSocket.
- Integrity and coordinator zomes for Holochain 0.7.1 (`hdk` 0.7.1, `hdi` 0.8.1).
- `social-recovery`: a demonstration on real conductors.

Format versions: share 1, plan 1, packet 1, protocol 1. These are independent of the
package version.

### Fixed

- A valid message could be lost for good if a local failure, such as a full outbox,
  stopped it being applied. `poll` advanced past it. Inbox progress now never passes
  an unfinished message. See `docs/API.md`.
- Concurrent deliveries could pass the inbox's duplicate and quota checks together.
  The write is now strict and `send_sealed` retries it. **Mixed versions:** the DNA
  hash is unchanged, so this coordinator shares a network with the previous one.
- `PollReport.unsent` counted failed attempts. It now counts what is left in the outbox.

### Added

- `Error::OutboxFull`, `Disposition`, and `PollReport`'s `abandoned` and `stalled`.
- `Engine::{begin_inbox, process_inbox, finish_inbox, set_outbox_limit}`.

### Changed since the initial commit

- **Breaking:** `DevKeyFile` now requires the `insecure-dev-keyfile` feature, is
  refused in release builds, and is built with `insecure_for_development`, not `new`.
- **DNA hash changed:** WASM source paths are remapped, so bundles no longer contain
  the builder's home directory and the hash no longer depends on the build machine.
  From `uhC0k2J3FtEuSelBbbMFvLajeR4tXf-y2OgZ9jXUDi0p6UBQqtGCE`, one builder's result for
  the initial commit, to `uhC0kAWHk_BfAzip2d2d1QLaP0TKhlsabjZjCue99rb3ebiG3DJgW`. A
  different hash is a different network: agents on the old DNA cannot reach agents on
  the new one, and nothing migrates. No released DNA used the old hash.
- `social-recovery --offline 3` now attempts recovery and reports the engine's
  refusal. It previously only counted approvals.

### Fixed

- `scripts/test-conductors-isolated.sh` no longer runs stale binaries after a failed
  build, picks binaries by modification time, or passes when no tests are listed.
- `scripts/mutation-check.sh` now confirms the unmutated tree passes first.
- `scripts/test-all.sh`, referenced by `Cargo.toml`, now exists.
- Scripts use `--locked`.

### Added

- GitHub Actions workflows, `scripts/check-repo.sh`, `scripts/check-key-boundary.sh`,
  `scripts/check-advisories.sh`, `scripts/demo.sh` and `scripts/nix-shell.sh`.
- `docs/ADVISORIES.md` and `docs/RELEASE_CHECKLIST.md`.
- Five more mutation checks, covering master-key handling.

### Known limitations

- No production `MasterKeySource` exists.
- 12 advisories inherited from Holochain 0.7.1. See `docs/ADVISORIES.md`.
- The dealer is trusted: no verifiable secret sharing.
- No forward secrecy on enrolment, and store rollback is undetected.
- One unexplained heap-corruption abort during shutdown, in about 1,344 conductor
  test processes. Not reproduced, not fixed. See `docs/ROADMAP.md`.
- After a guardian restart, delivery can take minutes under heavy load, which can
  exceed the 60 second wait in the restart test. No share is lost.
- Tested on Linux x86-64 only, and never across separate machines.
