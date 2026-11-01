# Integration guide

How to add threshold key recovery to a hApp without copying this project's code.

## Choose a shape

**Add the DNA as a role (recommended).** The `sss` DNA is self-contained. Add it to
your hApp alongside your own DNAs and call it through its role name. Guardians then
need only this DNA, not your application's. Pin the DNA hash: integrity changes
produce a new network.

```yaml
# happ.yaml
roles:
- name: sss
  provisioning: { strategy: create, deferred: false }
  dna:
    path: <path to sss.dna>
    modifiers: { network_seed: null, properties: null }
    clone_limit: 0
```

**Embed the zomes in your DNA.** Depend on `sss_integrity` and `sss`, and add them to
your `dna.yaml`. Your agents already share a DHT, but any later change to
`sss_integrity` changes your DNA hash, and so forks your network.

A `network_seed` scopes who shares the DHT. Use a private one per community if the
existence of key bindings is itself sensitive.

## Run the native side

Plaintext must stay out of zomes, so recovery needs a native process alongside the
conductor: a sidecar, or the native half of a desktop app. Mobile needs a native
library in the same role. A browser UI cannot host this safely.

```toml
[dependencies]
sss-holochain = { path = "...", features = ["websocket"] }
```

Connect with an app authentication token issued by your conductor, and a signer
authorized for the `sss` zome. Keep the interface on loopback: an app token
authenticates the client to the conductor, not the conductor to the client.

```rust
let caller = AppWsCaller::new(app_websocket, cell_id);
let store = SecureStore::open(&path, master_key_source.load()?)?;
let mut node = SssNode::open(caller, store).await?;
node.ensure_key_registered().await?;
```

Provision the master key from a real key service, by implementing `MasterKeySource`.
None ships yet. `DevKeyFile` is for development only and exists only with the
`insecure-dev-keyfile` feature; see `SECURITY.md`.

Call `poll()` on a timer, or whenever your UI opens. It is the only thing that moves
messages, so an agent that never polls never sees requests and never retries sends.
This applies to the sender as much as the receiver: a share queued for an offline
guardian goes out only when the *owner* polls after that guardian returns, and an
approval made just after a restart may stay queued until the guardian's next poll.

## Decide the policy

| Question | Advice |
|---|---|
| How many guardians? | Enough that `threshold` remain reachable years from now. 3-of-5 is a common start. |
| Threshold? | High enough that a colluding group is implausible, low enough that absences are survivable. |
| Who may request? | By default only the owner's agent. A second device's agent can be added to `requesters`. Each one added is another identity whose theft is enough to ask. |
| Enrolment policy? | Keep the default of all guardians, unless you truly expect some to never respond. |
| Request lifetime? | Long enough for humans to answer. The maximum is seven days. |

## Build the approval UI

`approve_recovery_request` is the only thing between a persuasive attacker and a
guardian's share. Show the requester, and if `requester_key_changed` is set, make it
impossible to miss: this is what a stolen agent key looks like, as well as what a new
device looks like. Tell guardians to confirm by a channel other than this application.

Never auto-approve in production. The demo does so because it has no humans.

## Use the key

Use a recovered key as a key-encrypting key, not directly: derive subkeys with HKDF,
as `sss_native::vault` does. If the key was exposed, or recovery was illegitimate,
rotate whatever it protects. If a guardian is removed for cause, share a *new* key.

## Handle failure

| Situation | Response |
|---|---|
| `PlanNotCommitted` | Wait for the DHT and retry. If it persists, do not trust the plan. |
| `GuardianKeyUnavailable` | Wait for the DHT and retry. |
| `AmbiguousGuardianKey` | The agent has conflicting key bindings. Resolve out of band. |
| `distribute_shares` failed after the split | Do not call it again. Call `commit_plan`, then `poll`. |
| Too few guardians respond | Keep polling until the request expires, then ask again. |
| `rejected` lists a guardian | Its share failed verification. It counts as absent, so replace it in a new epoch. |
| `deferred` stays above zero | `quarantine()` says what each message waits for. A key binding may be slow, or may never come. |
| `overflowed` is not empty | Quarantine is full. `discard_quarantined` clears what should not be there. Nothing is lost meanwhile. |
| Requester restarted mid-recovery | The session is gone by design. Start a new request. |

## Test against the real thing

`sss-integration` is a harness you can reuse. `Network::start(n, name)` runs `n`
agents on `n` conductors, and `take_offline`, `restart` and `lose_native_state`
produce the failures that matter. Simulated networks cannot show you what eventual
consistency will do. Run it inside `with_conductors`, which owns every conductor from
creation, stops them however the work ended, and releases their directories only
after their SQLite workers have finished. If they do not finish, it fails and leaves
the directories on disk, saying where. `Network::try_start` injects startup failures.

## Building

```sh
scripts/build-happ.sh          # WASM, DNA and hApp
cargo test                     # Native tests only
scripts/test-conductors.sh     # Real conductors
scripts/test-conductors-isolated.sh   # The same, one process per test
scripts/mutation-check.sh      # Confirms tests detect disabled security checks
```

The conductor tests compile a vendored OpenSSL, whose build fails if the path
contains an apostrophe. `scripts/test-conductors.sh` therefore uses a target directory
outside the checkout, by default `~/.cache/holochain-sss/target`, and `SSS_NATIVE_TARGET`
overrides it. Allow about 12 GB.
