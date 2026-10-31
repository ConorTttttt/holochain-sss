# API reference

Status: experimental. These APIs may change.

## `sss-core`: sharing and reconstruction

No Holochain dependency. Usable on its own.

```rust
use sss_core::{generate_key, generate_plan_id, reconstruct_secret, split_secret, PlanParams};

let key = generate_key();
let output = split_secret(
    key.as_slice(),
    &PlanParams {
        plan_id: generate_plan_id(),
        epoch: 1,
        threshold: 3,
        share_count: 5,
        context: [0; 32], // Commit here to whatever else defines this plan.
    },
)?;

// Any three shares. The plan must arrive by an authenticated path.
let recovered = reconstruct_secret(&output.plan, &output.shares[1..4])?;
assert_eq!(recovered.as_slice(), key.as_slice());
```

| Item | Purpose |
|---|---|
| `generate_key() -> Zeroizing<[u8; 32]>` | A key from the OS CSPRNG. Panics if the OS has no entropy. |
| `generate_plan_id() -> [u8; 32]` | A random plan identifier. |
| `split_secret(secret, &PlanParams) -> Result<SplitOutput>` | Shares a key. Accepts only a nonzero 32-byte key. |
| `reconstruct_secret(&plan, shares) -> Result<Zeroizing<Vec<u8>>>` | Validates shares, interpolates, authenticates the key. |
| `RecoveryPlan` | `to_bytes`, `from_bytes`, `digest`, `verify_share`, `verify_key`, accessors. |
| `SecretShare` | `to_bytes`, `from_bytes`, accessors. Not `Clone`; `Debug` is redacted. |

`reconstruct_secret` takes any iterator of `&SecretShare`, so a subset needs no
copies. The signatures differ from the design target in two ways, both deliberate:
`split_secret` takes a `PlanParams` because a plan cannot exist without an identifier
and epoch, and it returns the plan beside the shares because the verifier must be
sealed with the key.

### Errors

`SssError` has the variants `InvalidThreshold`, `InvalidShareCount`, `InvalidSecret`,
`InvalidPlan`, `InsufficientShares { have, need }`, `DuplicateShare { share_index }`,
`MalformedShare`, `IncorrectRecoveryPlan`, `IncorrectEpoch`, `UnsupportedVersion`,
`ShareAuthenticationFailed { share_index }`, `AuthenticationFailed` and
`ReconstructionFailed`. None carries secret material.

### Byte formats

All integers are big-endian. Decoders reject unknown versions, bad lengths and
trailing bytes.

| Share field | Size |
|---|---|
| Magic `HSSSSHAR` | 8 |
| Version (1) | 2 |
| Algorithm (1: GF(256)) | 1 |
| Plan id | 32 |
| Epoch | 8 |
| Index, 1 to 255 | 2 |
| Length (32) | 2 |
| Value | 32 |

| Plan field | Size |
|---|---|
| Magic `HSSSPLAN` | 8 |
| Version (1) | 2 |
| Algorithm | 1 |
| Plan id | 32 |
| Epoch | 8 |
| Threshold | 2 |
| Share count | 2 |
| Context | 32 |
| Commitments | 32 × share count |
| Verifier nonce | 24 |
| Verifier ciphertext | 48 |

## `sss-holochain`: the high-level interface

```rust
use sss_holochain::SssNode;
use sss_holochain::sss_native::{generate_key, keys::{MasterKey, MasterKeySource}, store::SecureStore};

// Any ZomeCaller. See below for connecting to a conductor.
// `key_source` is your MasterKeySource, over a real key service.
let store = SecureStore::open(&path, key_source.load()?)?;
let mut node = SssNode::open(caller, store).await?;
node.ensure_key_registered().await?;
```

### As an owner

```rust
let key = generate_key();
let plan = node.create_recovery_plan(&guardians, 3, None, None).await?;
node.invite_guardians(plan).await?;

// Poll until node.get_recovery_plan_status(plan)?.accepted is complete.
node.poll().await?;

let digest = node.distribute_shares(plan, key.as_slice()).await?;
// Forget the key. Poll until `acknowledged` is complete.
```

| Method | Purpose |
|---|---|
| `create_recovery_plan(guardians, threshold, required, requesters)` | Resolves keys, builds the manifest. Touches no secret. `required` defaults to all guardians; `requesters` to this agent. |
| `create_next_epoch(plan_id, guardians, threshold)` | The next epoch, to replace shares or guardians. |
| `invite_guardians(plan)` | Sends invitations. |
| `distribute_shares(plan, secret)` | Enforces the enrolment policy, splits, seals, commits, sends. Once per epoch. |
| `commit_plan(plan)` | Idempotent. Publishes the commitment, for retrying after a failure. |
| `get_recovery_plan_status(plan)` | Acceptances and acknowledgements. |

### As a guardian

```rust
for event in node.poll().await?.events {
    if let Event::GuardianInvited { plan, owner } = event {
        // Show a human. Then:
        node.accept_guardian_role(plan).await?;
    }
}

for pending in node.pending_approvals()? {
    // Show `pending.requester` and `pending.requester_key_changed` to a human,
    // who should confirm out of band. Then:
    node.approve_recovery_request(pending.request_id).await?;
}
```

| Method | Purpose |
|---|---|
| `accept_guardian_role(plan)`, `decline_guardian_role(plan)` | Answers an invitation. |
| `pending_approvals()` | Unexpired requests awaiting a decision. |
| `approve_recovery_request(id)` | Releases the share to the request's destination key. |
| `decline_recovery_request(id)` | Refuses. |

### As a requester

```rust
let request_id = node.request_recovery(plan.plan_id, ttl_ms).await?;
loop {
    node.poll().await?;
    if node.get_recovery_status(&request_id)?.ready() { break; }
}
let key = node.complete_recovery(&request_id)?; // Zeroizing<Vec<u8>>
```

| Method | Purpose |
|---|---|
| `request_recovery(plan_id, ttl_ms)` | Checks the owner's commitment, and asks all guardians. |
| `get_recovery_status(id)` | Shares collected, plus guardians who declined or were rejected. |
| `complete_recovery(id)` | Reconstructs and authenticates, ending the session. |
| `restore_plans()` | Reloads plans from the private chain, verified against commitments. |
| `import_plan(owner, manifest, plan)` | Takes a plan from elsewhere, if `owner` committed to it. |

### Everyone

`poll()` sends queued packets, handles the inbox, and returns a `PollReport`:
`events`, `rejected` messages with reasons, the number of `deferred` messages,
`abandoned` messages, `stalled` if the inbox could not be finished, the number of
packets `sent`, the number left `unsent` in the outbox when the poll ended, and
`deliveries`, recording how long each attempt took and why it failed. A packet that
fails twice in a poll is two `deliveries` and one `unsent`.

Delivery is sequential, and a request lost in transit fails only at the network
timeout (`request_timeout_s`, 60 seconds by default), so one `poll` can take that
long. The packet stays in the encrypted outbox and the next `poll` retries it.

A sender forgets a packet once the recipient's conductor has stored it, so `poll`
finishes with a message only when that is safe:

| What happened | Treatment | Reported as |
|---|---|---|
| The message is invalid: authentication, sender binding, plan, epoch, format or authorization | Finished, never retried | `rejected` |
| This node failed: storage, a full outbox, unreadable local state | The poll stops there and resumes from that message next time, because a later message might depend on it | `stalled` |
| The sender's key binding has not arrived | Held and retried, while later messages proceed | `deferred` |
| It refers to a plan or state that a held message may create | Held with that message. Rejected if none is held | `deferred` or `rejected` |
| Held for 7 days and 64 polls, whichever is later | Given up, so that no agent can keep messages here for ever by sealing them under a key it never publishes | `abandoned` |

`stalled` needs attention if it persists. A full outbox clears as packets are
delivered or expire. Retried messages are safe to repeat: a message's effects and
its slot in the replay ledger commit together, so a share is stored once.

### `NodeError`

`Native(Error)`, `Call(CallError)`, `NoKeyBinding`, `GuardianKeyUnavailable(agent)`,
`AmbiguousGuardianKey(agent)` and `PlanNotCommitted`. The second-to-last means an
agent has conflicting key bindings: choosing one is a human decision. The last can
be DHT lag or an inauthentic plan, and is never treated as success.

### Connecting to a conductor

`SssNode` is generic over `ZomeCaller`, which calls one function of the `sss` zome:

```rust
pub trait ZomeCaller {
    fn call<I, O>(&self, function: &'static str, input: I)
        -> impl Future<Output = Result<O, CallError>>;
}
```

`sss_integration::SweetCaller` implements it over a Sweettest conductor. With the
`websocket` feature, `sss_holochain::websocket::AppWsCaller` implements it over
`holochain_client`'s `AppWebsocket`.

## `sss-native`

For direct use of the state machines, for instance from a transport of your own.
`Engine` mirrors `SssNode`, with explicit time and no I/O:

```rust
engine.invite_guardians(plan, now_ms)?;
for outbound in engine.pending_outbound(now_ms)? {
    my_transport.send(&outbound.recipient, &outbound.packet)?;
    engine.mark_delivered(outbound.id)?;
}
let mut pass = engine.begin_inbox()?;
for (position, inbound) in my_inbox_after(pass.cursor()) {
    if pass.is_settled(position) {
        continue;
    }
    match engine.process_inbox(&mut pass, position, inbound, now_ms)? {
        InboxOutcome::Stopped(error) => break,
        outcome => report(outcome),
    }
}
engine.finish_inbox(pass)?;
```

`process_inbox` applies the policy under `poll()` above. `position` must rise with
each message. `handle_inbound` handles one message and leaves its failures to you.
`Error::disposition` classifies them. Do not skip a message on any error but
`Disposition::Reject`: the sender has already let go of it.

`sender` must come from an authenticated source, and `sender_binding` from a
record that `sender` signed. `Engine` has no other way to tell who it talks to.

Other modules: `channel::ChannelKey` (seal and open), `store::SecureStore`
(transactional encrypted storage), `keys::{MasterKey, MasterKeySource}`, and
`vault::{encrypt, decrypt}`. `keys::DevKeyFile` exists only with the
`insecure-dev-keyfile` feature; see `SECURITY.md`.

## Coordinator zome `sss`

All functions take and return `sss_protocol::api` types, with raw 39-byte identifiers.

| Function | Input | Output | Access |
|---|---|---|---|
| `whoami` | `()` | `AgentId` | Local |
| `register_encryption_key` | `RegisterKeyInput` | `KeyBindingRecord` | Local |
| `get_encryption_keys` | `AgentId` | `Vec<KeyBindingRecord>` | Local |
| `get_key_binding` | `ActionId` | `Option<KeyBindingRecord>` | Local |
| `publish_plan_commitment` | `PublishCommitmentInput` | `PlanCommitmentRecord` | Local |
| `get_plan_commitments` | `AgentId` | `Vec<PlanCommitmentRecord>` | Local |
| `store_private_plan` | `PrivatePlanInput` | `ActionId` | Local |
| `get_private_plans` | `()` | `Vec<PrivatePlanInput>` | Local |
| `send_sealed` | `SendSealedInput` | `DeliveryStatus` | Local |
| `get_inbox` | `InboxQuery` | `Vec<InboxItem>` | Local |
| `receive_sealed` | `SealedPacket` | `DeliveryStatus` | **Any agent** |

Other zomes can call these locally, but no secret should enter WASM to do so. Keep
`SssNode` in a native process.
