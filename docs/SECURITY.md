# Security

**Status: experimental prototype. Not audited, not formally verified and not
production-ready.** Do not protect anything valuable with this release. This
document states what the design provides, what it assumes, and what is missing.
"Verified" below means a test in this repository exercises the behaviour.

## What this is for

An owner splits a uniformly random 256-bit key among guardians, so that any
`threshold` of them can restore it and fewer learn nothing useful about it.

It is not a way to share a password, a recovery phrase with low entropy, or a
Holochain agent's private key.

## Parties

| Party | Holds | Trusted for |
|---|---|---|
| Owner (dealer) | The key, briefly. The plan. | Correct sharing. See below. |
| Guardian | One share, in a local encrypted store | Approving only genuine requests |
| Requester | A one-use destination key; shares in memory during recovery | Keeping the recovered key |
| Own conductor and Lair | The agent's signing key | Correct caller provenance and signatures |
| Other agents, DHT, network | Public records and ciphertext | Nothing |

## Assets and boundaries

| Data | Where it may exist | Where it must not |
|---|---|---|
| Key, shares | Native process memory; share ciphertext in the store, outbox and private entries | Zomes, public entries, logs, any plaintext file |
| Channel secret, master key | Native process; the channel secret encrypted in the store | Anywhere else |
| Manifest (guardian identities) | Native store, owner's private entry, sealed packets | Public entries |
| Recovery plan (verifier, commitments) | As for the manifest | Public entries. See "Plans are sensitive". |
| Plan digest, epoch | Public `PlanCommitment` entry | |
| X25519 public key | Public `EncryptionKeyBinding` entry | |

## Threat model

| Attacker | Result | Evidence |
|---|---|---|
| Reads the entire DHT | Sees key bindings and bare plan digests. No share, no key, no roster. | `no_plaintext_share_or_key_reaches_any_conductor_database`, `private_entries_and_plan_metadata_stay_on_their_authors_conductors` |
| Fewer than `threshold` guardians collude | Cannot reconstruct through this API; holds less than the threshold of a Shamir sharing. Any plan held gives a 256-bit offline search, no better. | `two_of_three_of_five_guardians_cannot_recover`, unit tests |
| Modifies or injects network traffic | Tampering fails decryption. Injection fails the sender checks. | `tampered_packets_change_nothing`, `a_forged_request_through_the_real_zomes_never_reaches_a_human` |
| Replays a message | No second effect, also after a restart. | `a_redelivered_packet_is_stored_once_and_acted_on_once` |
| Redirects a share by substituting a key | The destination key is inside the requester's sealed packet. | `shares_cannot_be_redirected_by_substituting_the_destination_key` |
| Claims another agent's identity | Provenance comes from the conductor, and the sender must match a binding that agent signed. | `a_forged_sender_identity_is_refused` |
| Requester outside the manifest | Refused before a human is asked. | `an_unauthorized_requester_is_refused_even_with_a_valid_binding` |
| Guardian submits a wrong share | Rejected by commitment and attributed. It still counts as a missing guardian. | `a_malicious_guardian_is_identified_and_an_honest_spare_completes_recovery` |
| Steals a guardian's database file | Ciphertext, unless they also get the master key. | `share_bytes_never_reach_the_disk_in_plaintext` |
| Rewrites rows in a database | Detected by associated data. | `a_row_moved_to_another_plan_or_index_fails_to_decrypt`, `a_row_relabelled_to_another_guardian_fails_to_decrypt` |

### What is not defended

- **`threshold` colluding guardians** can reconstruct the key without the owner. The
  mathematics allows this and nothing here prevents it. Approval is a workflow,
  not a cryptographic barrier. Choose guardians accordingly.
- **A compromised owner or requester host** has the key or can obtain it.
- **A compromised guardian host** yields that guardian's share. Compromising
  `threshold` hosts yields the key.
- **A stolen agent key** lets an attacker publish a new key binding and send a
  valid recovery request. Guardians see `requester_key_changed` and are the last
  line of defence. A social-engineered approval is indistinguishable from a real
  one. See "Recovery authorization".
- **Traffic analysis.** Chain actions are public: an observer sees that an agent
  committed a private entry and when, and its size can be inferred. Timing around
  a recovery may reveal who the guardians are. `call_remote` also exposes
  who contacts whom to the network layer.
- **Liveness.** Anyone can refuse to answer. Too few honest, online guardians means
  no recovery, permanently. A malicious share cannot be repaired.
- **Availability of the DHT and the `call_remote` path.** A guardian and a requester
  must be online together for a message to pass, though the outbox retries.
- **Denial of service.** `receive_sealed` is open to all agents and bounded by
  per-sender and total quotas, but quotas can be exhausted. See "Inbox grant".
- **Quantum adversaries.** X25519 does not resist them. Ciphertext recorded today
  could be opened later. Shares travelling to a fresh key in recovery still rely
  on X25519.

## Trust assumptions

**The dealer is trusted.** The owner could give guardians shares of nothing, or of
different polynomials. Commitments prove only that a share is the one the owner
committed to, not that the shares are consistent. Since the owner already has the
key and wants to recover it, this is acceptable for self-custody. It is not
acceptable where guardians must be sure the dealer shared honestly: that requires
verifiable secret sharing. See `ROADMAP.md`.

**The plan must be authentic.** It supplies the threshold and defines correctness.
The client checks a plan's digest against a commitment signed by the owner's agent
before recovery. An attacker who can substitute both the plan and the commitment
already controls the owner's agent.

**Own conductor and Lair are trusted** for caller provenance and for signing. The
native client treats zomes as untrusted for confidentiality, never giving them a
plaintext share, but trusts `InboxItem.sender`, which its own zome recorded from
the conductor's authenticated caller. A compromised local conductor can lie about
this. It cannot forge a sealed packet, because the sender key must have a binding
from the claimed agent, unless it also holds that agent's keys.

**Clocks.** Deadlines use local wall clocks, with five minutes of tolerated skew.
They bound liveness. They are not a security boundary: a guardian with a wrong
clock can approve an expired request, and that harms only that guardian's share.

**Key bindings prove authorship, not possession.** An agent can publish someone
else's public key. This gains nothing: the agent could not read messages sealed to
it, nor forge messages under it.

**Conductor storage.** With Holochain's `encryption` feature, as used by the tests
here, conductor databases are SQLCipher-encrypted on disk. Absence of plaintext
from them is therefore verified through Holochain's own state dump, not by scanning
files. Each such test carries a positive control, a value that must be found, so
that a dump that missed something would fail rather than pass silently.

## Cryptographic design

**Secret sharing.** `vsss-rs` GF(256), byte-wise, with random coefficients from the
OS. A share is 32 bytes plus its index.

**Confidentiality level.** Bare Shamir sharing is information-theoretic, but this
system is not. Anyone holding a plan has a verifier and commitments, so secrecy
against a plan holder with fewer than `threshold` shares is *computational*,
resting on a 2²⁵⁶ search. This is why the secret must be a random key: with a
guessable secret the verifier is an offline oracle. Hence:

**Plans are sensitive** and are kept off the DHT, though they contain no secret.

**Share commitment.** `SHA-256(domain ‖ plan_id ‖ epoch ‖ index ‖ value)` over the
entire value. Hashing per byte would be fatal, because GF(256) sharing treats each
byte separately and each byte could be guessed alone. The commitment catches a
wrong share early and attributes it. It adds no trust in the dealer.

**Key verifier.** A fixed 32-byte constant sealed with XChaCha20-Poly1305 under
`HKDF-SHA-256(key, salt = plan_id, info = domain)`, with every other plan field as
associated data. The constant makes the check key-committing, which the AEAD alone
is not. The key is never used directly, so it remains safe for its real purpose.

**Channels.** `crypto_box` (X25519 + XSalsa20Poly1305) with a fresh random nonce.
The construction has no associated data, so the context (protocol version, message
kind, plan, epoch, sequence, request, sender, recipient) is encrypted as a prefix
and compared after decryption, before the payload is used. The channel is mutually
authenticated between static keys but provides no forward secrecy: compromise of a
long-term channel key opens recorded enrolment traffic, including delivered shares.
Packets are retained on the guardian's private chain, so this matters.

**Destination keys.** Each recovery generates a fresh X25519 key, kept in memory
only. A share released to it is safe from later compromise of the requester's
long-term keys, though not from compromise of the guardian's.

## Recovery authorization

The threshold and the authorization policy are separate. Possession of enough
valid shares reconstructs the key regardless of any workflow. The policy governs
only whether an honest guardian releases its share:

1. The request is sealed by a key bound to an agent in the manifest's requesters,
   and cites exactly the binding action it was sealed under: one authored by that
   agent, for that key. An agent may publish several bindings, even of one key,
   and each is checked as itself. Bindings cannot be deleted or revoked, so a
   binding superseded by a rotation still authenticates its own key; the changed
   key is what `requester_key_changed` shows for the owner. A request citing a
   binding not yet seen waits for it, but only until the request's own deadline.
2. It names this plan's digest and epoch, and is unexpired.
3. A human approves it, seeing `requester_key_changed` if the owner's key differs.

Guardians should confirm out of band, by voice or in person, before approving. The
protocol cannot do this for them. Once reconstructed, a key cannot be un-recovered:
rotate whatever it protects if recovery was illegitimate.

## Quarantine

A message that may become valid is kept, encrypted, until it does, so a sender can make
a node store what it sends. Any agent can seal a message under a key it never publishes,
and that message waits for ever by design, because it looks exactly like a slow DHT.
That is bounded rather than prevented: 64 messages per sender, 1024 in all, and a
schedule that settles at one try an hour. Sybil identities can fill the total. Valid
messages then stay unread on the chain, are reported as `overflowed`, and block
neither later messages nor one another, but they do not take effect until an operator
discards what is filling quarantine. Each overflowing message makes the cursor stay
behind it, so polls reread that stretch of the inbox, which the inbox quotas bound.

What can be refused without local state is refused before anything waits. A share
for a plan this guardian has not heard of waits for the invitation, without a
deadline, only if it is coherent: its manifest names the sender as owner and this
guardian with its own key, its plan matches the manifest, and the share verifies
against the plan. Coherent is not genuine. An agent with a published binding can
still build a plan of its own naming this guardian and make it wait, within the
per-sender bound above. A recovery request always has a deadline.

Anything a message waits for that arrives by a message of its own, an invitation or
a share, marks the waiting messages due in the same transaction that stores it, so
no local failure or crash after that can leave them on their retry schedule.

## Inbox grant

`init` creates an **unrestricted** capability for exactly one function,
`receive_sealed`. Anything else would need a capability secret to be exchanged
before the first invitation, and there is no channel to do that over. The exposure
is limited: any agent can make a guardian store up to 512 packets of up to 64 KiB
on its chain, up to 16,384 in total. The cost of that write is the remaining risk;
quota checks scan the chain, and a full inbox blocks legitimate delivery. The quotas
count every message ever received, since a chain entry cannot be removed, so a
long-lived sender eventually reaches its 512. Enforcing
per-sender quotas at the transport, or pre-authorizing senders, is follow-up work.
Tested in `the_inbound_grant_exposes_only_receive_sealed`.

## Key management and storage

**Production blocker: no production key source exists.** A deployment must implement
`MasterKeySource` over an OS keychain, HSM or Lair. The `Lair`-held agent key is not
used for storage, and no such integration exists yet. A hardcoded or unencrypted
fallback is deliberately not offered: `SecureStore::open` takes a `MasterKey` and has
no default, and the store never writes that key anywhere
(`a_store_never_writes_its_master_key_to_disk`).

**`DevKeyFile` is not key protection.** It keeps the master key in a plain 32-byte
file, normally beside the database. It defends against a stolen database file and
against other users on the machine, and nothing else. Anything running as the same
user, any backup or disk image containing the file, and root can read the key and
decrypt the store. It adds no passphrase, no rotation and no hardware protection.

| Guard | Evidence |
|---|---|
| Absent unless the `insecure-dev-keyfile` feature is enabled. Off by default. | `compile_fail` doctest in `keys.rs`, with the same code as positive control under the feature |
| No crate in this workspace enables the feature. | `scripts/check-key-boundary.sh` |
| A release build with the feature does not compile. | `scripts/check-key-boundary.sh` |
| The constructor is named `insecure_for_development`, and each load prints a warning to stderr. | `keys.rs` |
| Refuses group or other access, symlinks, wrong lengths and an all-zero key. | `crates/sss-native/tests/dev_key_file.rs`, mutation checks |

Limits of these guards: Cargo features unify, so one dependency enabling the feature
enables it for a whole debug build. A profile that sets `debug-assertions = true` in
release also passes the release check. Both need deliberate configuration, but they
are guards against accidents, not against a determined developer. The file check and
the open are separate steps, so a process running as the same user could race them.
The file format is Unix-only.

The conductor tests and `social-recovery` do not use `DevKeyFile`. They generate a
random master key per agent and hold it in memory for the life of the process.

The store provides authenticated encryption per row, bound to the row's identity;
WAL with `synchronous=FULL`; transactional updates in which a message's replay slot
and effects commit together; refusal of epochs below a durable floor; and files
created with mode 0600.

**Rollback is not detected.** Restoring the *entire* store from a backup undoes the
epoch floor and the replay ledger, and SQLite cannot notice. This could resurrect a
replaced share or allow a request to be answered twice. Detecting it needs a
monotonic counter outside the file, such as a TPM. The sealed master key's rotation
and backup are also unaddressed.

**Erasure is not guaranteed.** Deleting a row or a replaced share does not erase its
bytes from disk: SQLite pages, WAL and the file system retain them until overwritten.
They are ciphertext, so this matters only if the master key is also compromised.

## Memory handling

Keys and shares use `Zeroizing`, are neither `Clone` nor `Serialize`, and have
redacted `Debug` output. No log statement handles them. Limits:

- `vsss_rs::Gf256::split_bytes` **does not wipe its polynomial**, whose coefficients
  stay in freed heap memory after a split. Fixing that needs an upstream change.
- `Vec` reallocation can leave copies. Buffers here are presized for this reason,
  but libraries may copy internally.
- `Zeroizing` cannot reach CPU registers, swap, core dumps or hibernation images.
  Run with swap disabled or encrypted, and core dumps off.
- A process able to read this one's memory can read everything. This is a software
  mitigation, not a boundary.

## Dependency advisories

`cargo audit` reports 12 vulnerabilities and 18 warnings against this lockfile, none
of them in `sss-core`, `sss-protocol`, `sss-native`, `sss-holochain` or either zome.
All come through the Holochain 0.7.1 stack, which only `sss-integration` and
`social-recovery` link here, but which any deployment runs. The ones that matter are
remote denial-of-service issues in `quinn-proto`, pinned to exactly 0.11.14 by
`holochain_p2p`. See `ADVISORIES.md` for each finding, its reach and any fix.

## Unexplained crash

Once in about 1,344 conductor test processes, a process aborted with a glibc
heap-corruption error during shutdown, after its test had passed. It has not recurred in
1,152 later processes, but it has not been reproduced or explained either, so it is not
fixed. See "Verification record" in `ROADMAP.md`. Heap corruption can be a security
issue, so treat this as open.

## Production blockers

1. Independent security review of this code and of `vsss-rs`. No audit report for
   the latter could be located.
2. A real `MasterKeySource`, with key backup and rotation. `DevKeyFile` is not one.
3. Anti-rollback for the store.
4. Forward secrecy for delivery channels, or a policy on chain retention.
5. Guardian-facing approval UX with out-of-band confirmation.
6. Transport-level denial-of-service resistance.
7. A sidecar deployment model, with a defined trust relationship to the conductor.
8. Upstream polynomial zeroization in `vsss-rs`.
9. A Holochain release free of the advisories in `ADVISORIES.md`.
10. An explanation for the heap-corruption abort above.

## Test coverage of these claims

`scripts/mutation-check.sh` disables 80 individual checks in `sss-core`,
`sss-native` and `SssNode`'s report, one at a time, and confirms a test fails each
time. An early run left
nine alive, which is how several of the tests named above came to exist. Checks in
the zomes and the rest of `SssNode` are exercised by the conductor tests but have
not been mutation tested, apart from the single manual run noted in `ROADMAP.md`. Passing tests are not a proof of
security.

## Reporting

No vulnerability-handling process exists yet, as this is an experimental prototype.
Report suspected vulnerabilities privately to the repository owner, not in a public
issue. Do not treat this as a response commitment.
