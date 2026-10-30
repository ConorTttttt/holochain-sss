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

## v0.1.0 at a glance

| | |
|---|---|
| Status | Experimental developer release. Unaudited. |
| Supported | Holochain 0.7.1 (`hdk` 0.7.1, `hdi` 0.8.1, `holochain_client` 0.9.1), through the Holonix `main-0.7` pin in `flake.lock`, on Linux x86-64 |
| Formats | Share format 1, plan format 1, packet format 1, protocol 1. These version the bytes, not the package, and may still change before 1.0 |
| Experimental | Every API. Expect breaking changes, including to the DNA and its hash |

**Do not use it** to protect real keys, funds, credentials or personal data, as a
production backup, or anywhere a failed recovery would hurt. Do not use it with
`DevKeyFile` for anything but development. See [docs/SECURITY.md](docs/SECURITY.md) for
what is unfinished, and [CHANGELOG.md](CHANGELOG.md) for what this release contains.

## Building

Enter the pinned toolchain, then build and test. This needs Nix with flakes enabled.
The `holochain-ci` Cachix substituter saves a long Holonix build.

```sh
git clone https://github.com/ConorTttttt/holochain-sss
cd holochain-sss
nix develop

cargo test --locked                 # Native tests. No conductor needed.
scripts/build-happ.sh               # Zomes to WASM, then pack the DNA and hApp.
scripts/test-conductors-isolated.sh # Real multi-agent tests. About 12 GB of disk.
scripts/demo.sh --check             # Both demonstration cases.
scripts/test-all.sh                 # All of the above, plus lints.
scripts/mutation-check.sh           # Confirms tests detect disabled security checks.
```

`scripts/build-happ.sh` prints the DNA hash. Source paths are remapped, so the hash
does not depend on the build directory or home directory.

**A checkout path containing an apostrophe** breaks two tools. OpenSSL's `Configure`,
vendored by Holochain's SQLCipher build, cannot handle one in its build path, and
`nix develop` cannot start from one. Neither can be fixed here. The scripts handle
it: they move the conductor target directory to `~/.cache/holochain-sss/target`
(`SSS_NATIVE_TARGET` overrides this). Use `scripts/nix-shell.sh` instead of `nix
develop`, and the scripts instead of bare `cargo` for anything touching the conductor
crates. A path with no apostrophe needs none of this.

## Running the demo

Six conductors start in one process, each agent with its own encrypted store. Real
`call_remote` traffic passes between them, and guardians are really shut down.

```sh
scripts/demo.sh --guardians 5 --threshold 3 --offline 2   # Recovers, exit 0.
scripts/demo.sh --guardians 5 --threshold 3 --offline 3   # Refused, exit 1.
```

Approvals are automatic because the demo has no humans. With three offline, the demo
still attempts recovery, and the refusal comes from the engine.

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

Add the DNA to your hApp and run `SssNode` in a native process alongside it. `store`
needs a master key from your own `MasterKeySource`: none ships with this release. For
development only, the `insecure-dev-keyfile` feature provides a file-backed one, which
is off by default and refused in release builds. See
[docs/INTEGRATION.md](docs/INTEGRATION.md) and [docs/API.md](docs/API.md).

## Documentation

- [Architecture](docs/ARCHITECTURE.md): layers, data model, protocol, reuse decisions
- [Security](docs/SECURITY.md): threat model, assumptions, limitations, blockers
- [Library selection](docs/CRYPTO_LIBRARY_SELECTION.md): why `vsss-rs`, with evidence
- [API](docs/API.md) and [Integration](docs/INTEGRATION.md)
- [Roadmap](docs/ROADMAP.md): open issues, VSS, guardian lifecycle, verification record
- [Advisories](docs/ADVISORIES.md): every `cargo audit` finding, reviewed
- [Release checklist](docs/RELEASE_CHECKLIST.md): gates and tagging steps

## License

Apache-2.0. See [LICENSE](LICENSE). Holochain's own crates are under CAL-1.0.
