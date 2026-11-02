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
- A valid message could be given up on after 7 days and 64 polls, and a recovery
  request that arrived before its share was rejected. A message that may yet become
  valid now waits in a durable quarantine, and whether it may is decided from its
  contents and this node's state, not its position in the inbox. **Breaking:**
  `InboxOutcome::Abandoned`, `PollReport.abandoned` and `Disposition::Reorder` are gone.
  A share ahead of a guardian's decision is now held, not refused, and only if valid.
- `core-identity.py` could poll for ever on a core that kept growing.
- A recovery request waiting for its share could miss being woken and lapse, if
  recording that the share's message was finished failed after the share was
  stored, or if the request's own retry met a local failure. Waking is now recorded
  in the transaction that stores the share or invitation, and is cleared only by
  trying the message. A settlement failure is now `InboxOutcome::Stopped`, not an
  `Err` that ended the poll. **Storage:** `Quarantined` gains `woken`, read as false
  from existing stores.
- A guardian could refuse a valid recovery request if the requester had published
  two bindings of the same key: `SssNode` kept one per key. It now keeps every
  binding, and a request is authenticated against exactly the one it cites. A
  request citing a binding not yet seen waits for it until the request's deadline,
  instead of being refused at once. **Breaking:** `Inbound.sender_binding:
  Option<_>` is now `sender_bindings: Vec<_>`.
- A share for a plan not yet heard of could wait indefinitely however malformed.
  Everything checkable without the invitation is now checked first.
- The conductor harness let a conductor that failed inside Holochain's constructor
  take its database directory with it while its databases were still open. The
  harness now owns the directory before construction, and waits for every file in
  it to close before releasing it.
- `core-identity.py` accepted a core whose identity notes were whole but whose
  later segments were missing. A core now counts as written only once every byte
  its ELF headers declare is present.
- `SssNode` looked up a sender's bindings again on every poll while the lookups
  failed, even after the request waiting for them had lapsed or been discarded. A
  held message now has its sender looked up once, at the next poll, and again only
  after a retry on the quarantine's schedule holds it again. No sender is looked up
  for a message that has lapsed or been discarded.
- `core-identity.py` did not check the section header table. A core declaring one
  beyond its end, or a section beyond it, counted as whole. The table, extended
  section numbering, and every section with contents in the file are now checked.

### Added

- `Error::OutboxFull`, `Disposition`, and `PollReport`'s `overflowed` and `stalled`.
- `Engine::bindings_found` and `Quarantined::woken`.
- `Engine::{begin_inbox, process_inbox, due_messages, finish_inbox, set_outbox_limit}`.
- Quarantine: `Error::Awaiting`, `Wait`, `Quarantined`, `InboxOutcome::{Held, Overflowed}`,
  `Engine::{quarantine, retry_quarantine, discard_quarantined, set_quarantine_limits}`
  and `SssNode::{poll_at, quarantine, discard_quarantined}`. Existing stores need no
  migration: records of the old form are removed, and those messages are read again.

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
