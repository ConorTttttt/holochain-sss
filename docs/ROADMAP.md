# Roadmap

Status: experimental prototype, not production-ready. A milestone is marked done
only with evidence from a test run; see "Verification record".

## Milestones

| Milestone | Status | Evidence |
|---|---|---|
| 0. Research and compatibility | Done | `CRYPTO_LIBRARY_SELECTION.md`, standalone probes |
| 1. Standalone primitive | Done | `sss-core` and `sss-protocol` tests |
| 2. Secure Holochain integration | Done | Zomes, adapter, conductor tests |
| 3. End-to-end demonstration | Done | `recovery_e2e`, `examples/social-recovery` |
| 4. Hardening and documentation | Done for this prototype | Security tests, these documents |
| 5. v0.1.0 release preparation | See `RELEASE_CHECKLIST.md` | CI, clean-checkout verification, key gating, advisory review |
| Production readiness | **Not started** | See `SECURITY.md`, "Production blockers" |

## Open issues

Most important first.

1. **Master-key provisioning.** Only `DevKeyFile` exists, behind the
   `insecure-dev-keyfile` feature. Needs OS keychain, HSM or Lair implementations of
   `MasterKeySource`.
2. **Independent review**, of this project and of `vsss-rs`.
3. **No forward secrecy on enrolment.** Sealed shares remain on guardians' chains
   for good, readable by anyone who later obtains that guardian's channel key.
   Options: a ratchet or ephemeral sender key on delivery, or wrapping shares in a
   fresh per-epoch key.
4. **Rollback of the native store** is undetected.
5. **Inbound denial of service.** Quotas exist, but scanning is linear in the inbox
   and a full inbox blocks delivery. Consider pre-authorized senders after first
   contact, and rate limits.
6. **Offline delivery needs both parties online at once.** See below.
7. **Channel-key rotation** is partly done: bindings rotate and validate, and a
   device-loss rotation is tested, but a guardian rotating its key needs a new
   epoch because rosters pin keys.
8. **Lost owner state with a lost chain.** `restore_plans` needs the source chain.
   An owner who lost the chain has no plan. Guardians could return the plan with
   their share, checked against the public commitment, but the owner would also
   have to find the guardians again without any roster.
9. **Signals.** `poll` is timer-driven. An `emit_signal` from `receive_sealed` would
   avoid latency and load. Not needed for correctness.
10. **`sss-integration` as a dependency of the example** pulls in a conductor. A
    packaged standalone sidecar binary does not exist.

## Verifiable secret sharing

Today a guardian checks its share against a commitment from a trusted dealer. That
catches corruption in transit and lies by a guardian at recovery. It does not catch
a dishonest dealer, because hash commitments say nothing about whether shares lie on
one polynomial.

**Feldman VSS** publishes `g^aᵢ` for each coefficient, so a guardian can check its
share against the polynomial. Binding is unconditional, but hiding is computational:
the commitments reveal `g^secret`. **Pedersen VSS** adds blinding for unconditional
hiding at the cost of a second polynomial, and computational binding.

`vsss-rs` provides both, **in prime-order groups**. Neither applies to the present
scheme. A commitment `g^a` needs a group whose exponents form the field of the
polynomial, and GF(2⁸) is not that field: sharing is byte-wise in characteristic 2,
with no homomorphism into a curve's scalar field. Moving to VSS is therefore not an
extension of the current mode. It needs:

| Change | Consequence |
|---|---|
| Field | A curve scalar field, such as Ristretto255 or secp256k1 |
| Secret encoding | A 32-byte key is not always a scalar. Either share a random scalar and derive the key from it with a KDF, or split the key into chunks. Deriving is simpler, and changes what "share an existing key" means. |
| Dependencies | `curve` features of `vsss-rs`, and a curve crate, in a graph that already has `curve25519-dalek` 4 and 5 |
| Format | `SssAlgorithm::Feldman…`, a new enumerator. Share and plan formats are versioned for this. Old shares stay readable. |
| Privacy | Commitments should stay in the plan, off the DHT. Feldman's `g^secret` is a public key for the secret, which must not be published casually. |
| Plan | Per-share hash commitments become unnecessary. |

Recommendation: add a Pedersen mode over Ristretto255 as a second `SssAlgorithm`,
deriving the application key from the shared scalar, and keep GF(256) for
self-custody where the dealer is the beneficiary.

**Share refresh.** With prime-field sharing, guardians could rerandomize shares
without the secret or the owner, by adding sharings of zero. That would give
proactive security. GF(256) has no such path here, as `create_next_epoch` needs the
owner to hold the secret. **Note** that a new epoch with the same secret leaves the
old shares valid for it.

**Robust reconstruction.** Commitments already find bad shares when spares exist.
Berlekamp-Welch style error correction would be needed without commitments.

## Guardian lifecycle

| Change | Mechanism | State |
|---|---|---|
| Replace all shares | `create_next_epoch`, same guardians, same secret | Implemented and tested |
| Replace a guardian | `create_next_epoch`, new roster | Implemented, but only the same-roster path is tested |
| Revoke a compromised guardian | New epoch with a **new secret**, re-encrypting what it protects | Application's job; the protocol offers no secret-preserving revocation |
| Change threshold | `create_next_epoch` | Implemented, not separately tested |
| Guardian retires voluntarily | Informs the owner out of band, then as above | No protocol message exists |
| Guardian's device is lost | New key binding, then a new epoch | Implemented in pieces |

Share replacement should eventually be two-phase. Today a guardian erases its old
share upon receiving the new one. If an owner dies mid-rotation, guardians would
disagree on the epoch, and fewer than `threshold` may hold a usable one.

## Other extensions

- **Store-and-forward.** Ciphertext on the DHT, addressed by a blinded tag, so that
  a guardian and requester need never be online together. The cost is permanently
  published ciphertext, which worsens the post-quantum exposure, and more metadata.
- **Timelocks.** A delay between a guardian's approval and release, with an owner
  veto, which greatly raises the cost of social engineering.
- **Verified guardian liveness.** Periodic challenges that a guardian still holds a
  share, using `verify_share` without revealing it.
- **Post-quantum channels.** A hybrid KEM for sealed messages.
- **Larger secrets.** Wrap with a shared key, rather than sharing long secrets.
- **Lair-backed X25519.** HDK 0.7 offers `create_x25519_keypair` and box operations
  held in Lair, which would keep the channel key out of the sidecar, though
  decrypted shares would still pass through a zome call unless Lair's API changes.

## Verification record

Run on 2026-10-30, Linux x86-64, 12 cores, against source tree `33054191` from a fresh
clone with an empty `CARGO_HOME`, in the flake's shell unless stated: Rust 1.95.0, `hc`
and `holochain` 0.7.1, `hdk` 0.7.1, `hdi` 0.8.1. Only documentation changed afterwards.

| Check | Command | Result |
|---|---|---|
| Format | `cargo fmt --all --check` | Clean |
| Lints | `cargo clippy --locked --workspace --all-targets -- -D warnings`, also with the feature and for WASM | Clean |
| Native tests | `cargo test --locked` | 115 passed, 0 failed |
| Native tests, key file | `cargo test --locked -p sss-native --features insecure-dev-keyfile` | 78 passed, 0 failed |
| Key boundary | `scripts/check-key-boundary.sh` | All three proofs passed |
| Repository integrity | `scripts/check-repo.sh` | Passed. Each check also seen to fail when broken |
| Zome build | `scripts/build-happ.sh` | Built and packed. DNA hash `uhC0kAWHk_BfAzip2d2d1QLaP0TKhlsabjZjCue99rb3ebiG3DJgW` |
| Bundle reproducibility | Same build from two paths and two `CARGO_HOME`s | Byte-identical WASM, DNA and hApp |
| Conductor suite, 2 and 4 jobs | `scripts/test-conductors-isolated.sh`, 11 passes | 175 of 176 test processes clean. See below |
| Conductor suite, apostrophe path | Same, Rust 1.99, `hc` 0.7.0, outside Nix | 16 passed, 0 failed |
| Demo, 5 guardians, 2 offline | `scripts/demo.sh --check` | Vault decrypted, exit 0. Also from the apostrophe path |
| Demo, 5 guardians, 3 offline | `scripts/demo.sh --check` | `Recovery refused: 2 valid shares supplied, 3 required`, exit 1. Also from the apostrophe path |
| Mutation check | `scripts/mutation-check.sh` | Baseline passes, 50 of 50 killed, native layer only (at `8045d10`) |
| Advisories | `scripts/check-advisories.sh` | 30 findings, 0 unreviewed. See `ADVISORIES.md` |

**One crash remains unexplained.** In one of 192 test processes on this tree, in a
pass with four jobs, `no_plaintext_share_or_key_reaches_any_conductor_database` passed
and the process then aborted with glibc's `corrupted size vs. prev_size in fastbins`.
That is heap corruption. No core dump was captured, so the cause is unknown, and
repeated attempts have not reproduced it.

Across 1,152 later conductor test processes there was no heap abort: plain runs at 2,
4 and 8 jobs, the full suite and the failing test under GDB, with `tcache` disabled,
with glibc's malloc checking, and with Rust-only AddressSanitizer (48 processes, no
reports). That makes it about 1 in 1,344 processes overall. Not recurring does not
mean fixed. Three of those conditions change timing or allocation, and AddressSanitizer
could not instrument the C code, so a stray write inside C would go unseen.

| Suspect | Evidence | Status |
| --- | --- | --- |
| Project code | Crates forbid `unsafe` or use none, the test harness has none, and there is no custom global allocator | Unlikely. Not excluded through a safe API misuse of a dependency |
| Shared state between tests | Each test runs in its own process, so tests share no heap | Rejected for the isolated runs |
| Harness hiding the abort | Exit 134 was recorded as a failure despite the printed pass | Rejected |
| OpenSSL cleanup racing SQLCipher | Holding the process open 20 s after `OPENSSL_cleanup`: 8 of 8 clean, and no SQLCipher crypto calls after cleanup in 3 probes (control: 51,754 calls in a normal run) | Rejected for those runs only |
| Conductor teardown | At exit 112 threads are alive, including 84 `sqlx-sqlite-worker`. `SweetConductor::drop` only spawns shutdown, so exit can overtake it | Open. Consistent with the crash, not shown to cause it |
| Concurrency, 2 against 4 jobs | Crash at 4 jobs once. Clean at 2, 3, 4, 6 and 8 | Inconclusive |
| `zstd-safe` advisories | No zstd symbols in the test binary (positive controls: `sqlite3_open`, `OPENSSL_cleanup`) | Rejected for the test binary |
| `lru`, `memmap2` advisories, other native dependencies | Linked into the test binary. No evidence for or against | Open |

**Stability investigation, branch `diag/stability-rc1`.** Status: mitigated but
unconfirmed. The cause of the abort is still unknown, and no core dump of it exists.

- Teardown fault, corrected. `SweetConductor`'s `Drop` spawns its shutdown on the test's
  runtime, which stops when the test returns. Eight baseline runs reached their last exit
  handler with 156 to 179 threads and 272 to 323 open database files. Every test now
  stops its conductors and waits for their databases: 196 later processes ended with 25
  to 27 threads and no open database file.
- SQLite, SQLCipher, OpenSSL, libsodium and Rust were built with AddressSanitizer, and
  disassembly confirmed checks in each C library. 40 processes on the old teardown and
  40 on the new reported no error. A double free in a real conductor process was
  detected. This run used the host glibc, not the pinned one, and did not reproduce the
  original abort.
- Core dumps need `ulimit -c unlimited` here. `scripts/diag/run-test.sh` sets it, and
  aborted and timed-out control runs were classified correctly.

glibc reports corruption when it next touches the damaged chunk, so "after the test"
is when it was detected. The damage may have happened earlier.

**Restart test timing under load.** `a_guardian_restart_between_request_and_approval_loses_nothing`
could miss its 60 second wait at 7 or 8 jobs. In 48 instrumented runs scheduler lag peaked
at 9 ms, and in two runs the first request after the restart never reached the owner. It
failed at Holochain's 60 second network timeout and the retry delivered in about 0.1
seconds. The wait now allows that one retry, 150 seconds, and `PollReport` records every
delivery attempt: 48 of 48 passed at 8 jobs. Why the request is lost is unknown.

**Independent review, branch `fix/codex-review-rc1`.** The cause of the abort is still
unknown. These changes do not bear on it beyond the teardown work below.

- Inbox loss, fixed. A local failure could advance the cursor past a valid message.
- Inbox limits, fixed. With relaxed ordering restored, eight concurrent copies of one
  packet were all stored, and the conductor test fails. With strict ordering, one is.
- Shutdown now means every SQLite worker thread has ended, and it happens on panics.
  Holochain 0.7.1 does not release a stopped conductor: `start_scheduler` holds it in a
  task that `shutdown` never stops (`conductor.rs:2741`), and `register_handler`
  stores it inside `holochain_p2p`, which it owns (`builder.rs:289`, `actor.rs:288`),
  a reference cycle. Its Kitsune instance also keeps running and using the databases.
  The harness removes Kitsune's spaces and closes the peer metadata pool, the only one
  exposed. The smallest upstream fix would abort the scheduler, clear the handler,
  stop Kitsune, and close the pools in `Conductor::shutdown`. No dependency is patched.
- **Open:** at 8 jobs, restart-test failures from an unfinished worker went from 9 of 72
  runs to 1 of 32, one worker on the `dht` database. The barrier reports this as a
  failure, and it is not understood. It stays strict rather than hide it.
- Lost request, **not explained**. The transport's `ConnectionResolution::Closed` branch
  returns success without sending, and could cause this, but was not the cause here.
  With instrumented copies of `kitsune2_transport_iroh` and `holochain_p2p`, 48 runs at
  8 jobs lost 3 requests. The branch was taken 0 times in 57,219 sends. Each lost frame
  reported a successful write 75 to 224 ms after the send, and the receiver's
  `holochain_p2p` never saw it. Where it went is unknown; a stream write only reaches a
  local buffer, so a connection replaced just afterwards is one possibility, untested.
  Separately, 77 `send_validation_receipts` requests timed out in the same runs. The
  outbox retry remains the recovery, and the branch was left alone.
- `CONTEXT_MAP` in `real_ribosome.rs` is inserted into before steps that can return
  early, and a call cancelled at runtime shutdown skips the removal. An entry would hold
  a workspace, and through it a database pool, for ever. Not observed, and not shown to
  be related to the `dht` worker. A drop guard would fix it. Not patched.

Native tests are simulations and unit tests. Only the conductor tests and demos ran
real conductors, each agent on its own, within one process on one machine. No test
has run across separate machines, on a public network, or for an extended period.

**Clean clone of `8045d10`, pinned shell:** format, lints, native tests, key boundary,
repository integrity, zome build, conductor suite, both demos, advisories (30 findings,
0 new) and mutation check (50 of 50 killed) all passed. The isolated conductor suite
passed seven times, four at 4 jobs and three at 2 jobs: 112 processes, 0 failures.

**CI:** the `CI` workflow passed on `8045d10`
([run 41133834475](https://github.com/ConorTttttt/holochain-sss/actions/runs/41133834475)),
producing the same DNA hash as local builds. `Conductors` has not run on GitHub, because
`workflow_dispatch` needs the workflow on the default branch.

## Second review remediation, 2026-11-01

Five findings from the second independent review, on `fix/codex-review-round2`. The
original abort remains unexplained, and nothing here bears on it.

- **Message durability.** Nothing is given up on for waiting. Messages wait in a durable
  quarantine, and arrival order is no longer evidence of anything. See `docs/API.md`.
- **Conductor lifecycle.** A `Network` owns each conductor from creation. Directories
  outlast their workers, and are kept if cleanup falls short.
- **Core discovery.** The deadline holds on every pass.
- **Evidence.** 33 conductor tests: 31 passed. One failure was a test race, fixed and
  rerun. The other is the `dht` worker below. 75 of 75 native mutants killed.
- **Open: the `dht` worker is not confined to restart tests.** It failed one run of the
  WebSocket test (6 workers, in the suite, then 24 of 24 clean) and one `demo.sh --check`
  (reason lost: that script discarded stderr, which it no longer does for a failure; 13
  later runs clean). The demonstration at `e5548d5` failed the same way in 1 of 10 runs
  and the new code in 0 of 10, with the same load. At `e5548d5` the open files were
  already `(deleted)`, which is the directory defect fixed here. The samples are too
  small to say that the rate changed in either direction. The barrier still fails such
  a run, and the database directories are now kept for study.
