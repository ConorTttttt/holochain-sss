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
| Production readiness | **Not started** | See `SECURITY.md`, "Production blockers" |

## Open issues

Most important first.

1. **Master-key provisioning.** Only `DevKeyFile` exists. Needs OS keychain, HSM or
   Lair implementations of `MasterKeySource`.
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

Last full run: 2026-10-30, Linux x86-64, from one final source state. No Rust source
or manifest changed after it. `hdk` 0.7.1, `hdi` 0.8.1, Holochain crates 0.7.1.

| Check | Command | Toolchain | Result |
|---|---|---|---|
| Native tests | `cargo test` | Rust 1.99 | 115 passed, 0 failed |
| Native tests | Same, in the flake's shell | Rust 1.95 | 115 passed, 0 failed |
| Zome build | `scripts/build-happ.sh` | Rust 1.99, `hc` 0.7.0 | Built and packed |
| Zome build | WASM build, in the flake's shell | Rust 1.95 | Built, not packed |
| Conductor tests | `scripts/test-conductors-isolated.sh` | Rust 1.99 | 16 passed, 0 failed |
| Demo, 5 guardians, 2 offline | `social-recovery --offline 2` | Rust 1.99 | Key recovered, vault decrypted, exit 0 |
| Demo, 5 guardians, 3 offline | `social-recovery --offline 3` | Rust 1.99 | Refused as designed, exit 1 |
| Mutation check | `scripts/mutation-check.sh` | Rust 1.99 | 45 of 45 killed, native layer only |
| Format and lints | `cargo fmt --check`, `clippy -D warnings` | Rust 1.99 | Clean, all crates and WASM targets |
| Advisories | `cargo audit` | | 12, all in the Holochain conductor graph. See `SECURITY.md` |

Native tests are simulations and unit tests. Only the conductor tests and demos ran
real conductors, each agent on its own, within one process on one machine. No test
has run across separate machines, on a public network, or for an extended period.
The conductor suite passed once from the final source: its stability under
repetition or load has not been measured.

The conductor suite has not been run inside the flake's shell, and the `sss.dna` under
test was packed by `hc` 0.7.0, while the flake provides 0.7.1.
