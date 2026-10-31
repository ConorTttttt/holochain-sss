# Architecture

`holochain-sss` lets a Holochain application split a key among guardian agents and
recover it from any threshold of them. It has one governing rule: **plaintext stays
in the native process.** Zomes move ciphertext and publish only what strangers
need.

```
 Application
     │  SssNode: create_recovery_plan, distribute_shares, request_recovery, ...
┌────▼──────────────────────────────┐
│ adapters/holochain (sss-holochain) │  Drives the engine through zome calls.
└────┬───────────────────────┬──────┘  All network access lives here.
     │ sans-IO               │ ZomeCaller
┌────▼───────────────┐  ┌────▼──────────────────────┐
│ crates/sss-native  │  │ dnas/sss coordinator zome │  Mailbox, key bindings,
│  engine  channel   │  │  (WASM, on the conductor) │  plan commitments.
│  store   keys      │  ├───────────────────────────┤
└────┬───────────────┘  │ dnas/sss integrity zome   │  Validation of public
     │                  └────┬──────────────────────┘  records.
┌────▼─────────┐             │
│ crates/      │        ┌────▼──────────────┐
│  sss-core    │        │ crates/           │  Wire types. No RNG, no secrets.
│ (vsss-rs)    │        │  sss-protocol     │  Compiles to WASM.
└──────────────┘        └───────────────────┘
 Trusted native side        Used by both sides
```

| Crate | Depends on Holochain | Compiles to WASM | Sees plaintext |
|---|---|---|---|
| `sss-core` | No | Not needed | Yes |
| `sss-protocol` | No | Yes | No: borrowed slices only |
| `sss-native` | No | No | Yes |
| `sss-holochain` | No: any `ZomeCaller` | No | Only by passing a secret through to the engine |
| `sss`, `sss_integrity` | Yes | Yes | **Never** |

This differs from the suggested layout in one way: `sss-protocol` is split from
`sss-native`, because zomes need the wire types but must not link an RNG or SQLite.

## Why the engine is sans-IO

`Engine` holds all protocol decisions and performs no I/O. Each operation runs in
one store transaction, and anything to send is written to an encrypted outbox in
that same transaction. This has three effects:

- A crash cannot separate a state change from the message announcing it.
- A share that cannot be delivered now waits, as ciphertext, for a later attempt.
- The same code runs over a simulated network in `crates/sss-native/tests` and over
  conductors in `tests/`. The simulation is a way to test hostile inputs, not a
  substitute for the conductor tests.

## Data model

### Public entries

| Entry | Contents | Why public | Validation |
|---|---|---|---|
| `EncryptionKeyBinding` | X25519 public key, version, predecessor | A sender needs a recipient's key before any channel exists | Nonzero key; rotations by the same author, one version up, to a new key |
| `PlanCommitment` | Plan digest, epoch, predecessor | Lets a holder of a plan confirm the owner vouches for it | Nonzero digest; epochs advance by one, by the same author |

Links `AgentToKeyBindings` and `AgentToPlanCommitments` run from an agent to its own
records. Validators require that the base is the author and the target has the
right type and author.

### Private entries

| Entry | Contents | Purpose |
|---|---|---|
| `InboxMessage` | Sealed packet and conductor-authenticated sender | A mailbox on the recipient's chain |
| `PrivatePlan` | Manifest and plan | The owner's copy, for restoring after native data loss |

Private entries are not gossiped, but their actions are, so an observer can see that
a commit happened and when.

No entry can be updated or deleted, and links are append-only. The only permitted
deletion is revoking a capability grant.

### What validators cannot know

A valid record is an author's signed claim. Validators cannot tell whether a secret
was shared correctly, whether a guardian stored a share, or whether a binding's
author holds the private key. Nothing in the design relies on them for this.

## Identity

An agent's identity is its `AgentPubKey`. Trust flows as follows:

1. The conductor authenticates the caller of `receive_sealed`. The recipient's zome
   stores that value as `sender`, so a sender cannot name itself.
2. A packet opens only under a key with an `EncryptionKeyBinding` **authored by that
   sender**. The packet's own `sender_key` selects a candidate and is never trusted.
3. Roster members must additionally use exactly the key pinned in the manifest.
4. The decrypted context must name the same sender, this recipient, and a plan,
   epoch and message kind that make sense here.

The `PlanManifest` pins each guardian's agent, key, and the action that published
the key. Share indices are assigned by ascending agent key, so the mapping is
deterministic: anyone with the roster can check it, and the owner cannot choose
which guardian gets which index.

## Lifecycle

### Enrolment

```
Owner                                    Guardian
  │ resolve keys from the DHT               │
  │── Invite(manifest) ────────────────────▶│ human accepts
  │◀── Accept(manifest digest) ─────────────│
  │ required_acceptances reached            │
  │ split key; commit digest on the DHT     │
  │── ShareDelivery(manifest, plan, share) ▶│ verify against the plan; persist
  │◀── ShareAck(plan digest) ───────────────│
```

The enrolment policy defaults to every guardian, since an invited guardian who
never accepted is one less than planned. The `required_acceptances` field can lower
this, down to the threshold. Shares for non-accepting guardians are erased.

The owner keeps no shares. The key is only needed for the single split, so an
application should drop it when the call returns.

### Recovery

```
Requester                                Guardian (any of them)
  │ check plan digest against the DHT       │
  │ fresh request id, fresh X25519 key      │
  │── RecoveryRequest(destination, plan) ──▶│ check requester, plan, epoch, expiry
  │                                         │ human approves
  │◀── RecoveryResponse(share) ─────────────│ sealed to the destination key
  │ verify share against its commitment     │
  │ at threshold: interpolate               │
  │ verify the key against the verifier     │
```

Requests go to all guardians, and those unreachable keep a queued copy until the
request expires. Nothing waits for them: recovery finishes as soon as `threshold`
valid shares arrive. **No step of recovery involves a quorum, a round of agreement,
or the absent guardians.** This is the sharp difference from the FROST DKG in
`holochain-mpc-core`, which needs every participant.

A response is accepted only under the session's destination key, only from the
roster member assigned that index, using the pinned key, for this request, plan and
epoch. A share that fails its commitment is recorded against that guardian, and
recovery continues.

The destination key and collected shares are in memory only. A crash abandons the
recovery, and a new request gets a new channel. That costs guardians a second
approval, and is the conservative choice: nothing that can decrypt a share is ever
written down.

### Epochs

Replacing shares or changing guardians is a new epoch of the same plan, enrolled in
the same way. A guardian's new share atomically replaces its old one and raises a
durable floor, so an older epoch is then refused. An old share stays valid for its
old polynomial. If a guardian is removed because it can no longer be trusted, change
the secret too, because `threshold` old shares still reconstruct the old key.

## Transport

`send_sealed` makes a `call_remote` to the recipient's `receive_sealed`. Both agents
must be online for that moment, and the sender's outbox retries until the message
expires. `receive_sealed` checks for duplicates and quotas and then writes under
strict ordering, so concurrent deliveries cannot pass those checks together. One
that loses the race stores nothing, and `send_sealed` repeats the whole call, up to
8 times, before leaving the packet to the outbox. Holochain offers no store-and-forward for remote calls. Publishing
ciphertext to the DHT would provide it, at the cost of exposing ciphertext and
metadata permanently. This release keeps it off the DHT. See `ROADMAP.md`.

Holochain is eventually consistent, and nothing here assumes otherwise. A key
binding that has not arrived defers a message rather than failing it. There is no
"latest" key across forks: a guardian with conflicting bindings is an error for a
human to resolve. Commitments are checked for presence, never for global finality.

## Reuse of `holochain-mpc-core`

The project is independent of that repository. Nothing is linked from it, and it
has not been modified. Its code was read at
`holochain-mpc-core-v0.3.3-dkg-source/holochain-mpc-core`, whose history has moved
on to v0.4.0 work.

| Component | Decision | Why |
|---|---|---|
| `mpc-security::sealed` | **Same primitive, new code** | `seal` requires a FROST `Ceremony` and `ChannelHeader`, and is capped at 3 KiB. The `crypto_box` construction, and binding context inside the ciphertext, are kept. |
| `mpc-runtime` store | **Same rules, new schema** | Linked to `mpc-core`, with write-once rows. WAL, `synchronous=FULL`, `BEGIN IMMEDIATE`, the AAD pattern and master-key injection are kept. Shares here are replaced by epoch. |
| `apply_received` replay ledger | **Adapted** | The same slot-plus-digest design, keyed by plan, sender, recipient, kind and sequence. |
| Private inbox | **Adapted** | The same `receive` pattern, but with a strict chain top: relaxed ordering let concurrent deliveries pass the duplicate and quota checks together. |
| `validate_grant_revocation` | **Reused in substance** | Its treatment of both revocation ops was hard won, and applies unchanged. |
| Author-signed key bindings, pinned by action | **Reused as a concept** | Simplified: bindings are per agent, not per session. |
| Provenance-based authentication | **Reused as a concept** | `call_info().provenance` as the identity root. |
| Assigned capability grants | **Not reused** | They need a secret exchanged before first contact. Replaced by a narrow unrestricted grant, with its cost documented in `SECURITY.md`. |
| `SessionProposal`, `SessionAcceptance` | **Not reused** | Public records of membership. The roster here stays private. |
| `EchoBroadcast`, `GroupActivation`, unanimous attestations | **Excluded** | They need all N participants, the opposite of what threshold recovery needs. |
| FROST DKG, signing, nonce registry | **Excluded** | Key generation and signing, not sharing an existing secret. |
