# holochain-sss

Threshold key recovery for Holochain applications. An owner splits a 256-bit key into
shares held by guardian agents. Any `threshold` of them can restore it, fewer cannot,
and the rest can be offline.

> **Experimental prototype.** Not audited, not production-ready, and not to be trusted
> with anything valuable yet. See [docs/SECURITY.md](docs/SECURITY.md).

```text
Owner creates a plan ──▶ five guardians accept ──▶ five sealed shares delivered
                                                            │
                              the owner loses the key       │
                                                            ▼
Vault decrypted ◀── key authenticated ◀── any three guardians approve and respond
```

## Why it exists

Applications on Holochain have no password-reset server to fall back on. If a user
loses a key, it is gone. Social recovery replaces the central custodian with people
the user trusts, and needs a primitive that any hApp can reuse.

This is deliberately not a distributed key generation. It shares an **existing**
secret, and **recovery needs only the threshold**: no step involves every guardian,
a quorum round, or global agreement. Holochain has no global consensus, and this does
not pretend otherwise.

## What it does

- **Splits** with [`vsss-rs`](https://github.com/mikelodder7/vsss-rs) GF(256). No field
  arithmetic is implemented here.
- **Rejects wrong results.** Each share is checked against a commitment, and the
  reconstructed key against an AEAD verifier, before it is returned.
- **Keeps plaintext native.** Zomes carry ciphertext only. Nothing secret, and no
  guardian list, is published to the DHT.
- **Authenticates everything.** Messages are sealed to keys that agents signed, and
  bound to plan, epoch, sender, recipient, sequence and request.
- **Persists safely.** Encrypted transactional storage, replay protection across
  restarts, an encrypted outbox for unreachable guardians.
- **Requires human approval.** A guardian's share moves only on explicit release.

## What it does not do

- Protect passwords. Only random keys are accepted, as anything guessable would be
  exposed to offline search through the plan's verifier.
- Stop `threshold` guardians from colluding. That is what the threshold means.
- Verify the dealer. The owner is trusted to share honestly. Verifiable secret
  sharing is future work, see [docs/ROADMAP.md](docs/ROADMAP.md).
- Recover from malicious shares without spares. A bad share is identified, but counts
  as a missing guardian. Exactly `threshold` responses with one bad share cannot
  recover.
- Recover Holochain agent keys or source chains.

## Layout

```text
crates/sss-core        Sharing, reconstruction, formats. No Holochain.
crates/sss-protocol    Wire types. Compiles to WASM. No RNG, no secrets.
crates/sss-native      Sealed channels, encrypted store, state machines.
adapters/holochain     SssNode: the engine driven through zome calls.
dnas/sss               Integrity and coordinator zomes.
examples/social-recovery   The demonstration.
tests                  Conductor harness and multi-agent tests.
docs                   Architecture, security, API, integration, roadmap.
```

## Building

Requires Rust with the `wasm32-unknown-unknown` target, and the Holochain `hc` CLI
0.7. `flake.nix` pins a Holonix shell for this. The conductor suite was run with
Rust 1.99 outside Nix. Inside the flake's shell (Rust 1.95), the native tests and
the WASM build were run, but the conductor suite was not.

```sh
cargo test                   # Native tests. No conductor needed.
scripts/build-happ.sh        # Zomes to WASM, then pack the DNA and hApp.
scripts/test-conductors.sh   # Real multi-agent tests.
scripts/mutation-check.sh    # Confirms tests detect disabled security checks.
```

Paths containing an apostrophe need care. The conductor build compiles a vendored
OpenSSL that fails on such a path, so the scripts use
`~/.cache/holochain-sss/target`, about 12 GB. If you run `cargo` directly on those
crates, set `CARGO_TARGET_DIR` accordingly. `nix develop` also fails if started from
such a directory, so start it elsewhere and `cd` inside the shell. Nix sees only
files tracked by git, so `flake.nix` must be added to the index first.

## Running the demo

Six conductors start in one process, each agent with its own encrypted store. Real
`call_remote` traffic passes between them, and guardians are really shut down.

```sh
scripts/build-happ.sh
source scripts/env.sh
CARGO_TARGET_DIR="$SSS_NATIVE_TARGET" cargo run -p social-recovery -- \
  --guardians 5 --threshold 3 --offline 2
```

Approvals are automatic because the demo has no humans. With `--offline 3` the same
command shows recovery refusing to complete.

## Using it

```rust
let mut node = SssNode::open(caller, store).await?;
node.ensure_key_registered().await?;

// Owner
let plan = node.create_recovery_plan(&guardians, 3, None, None).await?;
node.invite_guardians(plan).await?;
// ...poll until the guardians accept...
node.distribute_shares(plan, key.as_slice()).await?;

// Guardian
node.accept_guardian_role(plan).await?;
node.approve_recovery_request(request_id).await?;

// Requester, later
let request_id = node.request_recovery(plan.plan_id, ttl_ms).await?;
// ...poll until get_recovery_status(&request_id)?.ready()...
let key = node.complete_recovery(&request_id)?;
```

Add the DNA to your hApp and run `SssNode` in a native process alongside it. See
[docs/INTEGRATION.md](docs/INTEGRATION.md) and [docs/API.md](docs/API.md).

## Documentation

- [Architecture](docs/ARCHITECTURE.md): layers, data model, protocol, reuse decisions
- [Security](docs/SECURITY.md): threat model, assumptions, limitations, blockers
- [Library selection](docs/CRYPTO_LIBRARY_SELECTION.md): why `vsss-rs`, with evidence
- [API](docs/API.md) and [Integration](docs/INTEGRATION.md)
- [Roadmap](docs/ROADMAP.md): open issues, VSS, guardian lifecycle

## License

Apache-2.0. See [LICENSE](LICENSE). Holochain's own crates are under CAL-1.0.
