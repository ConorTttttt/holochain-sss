# Cryptographic library selection

Evaluated 2026-10-30 on Rust 1.99.0, `x86_64-unknown-linux-gnu`.

## Decision

**`vsss-rs` 6.0.1**, pinned exactly, with `default-features = false` and the
features `std` and `zeroize`. The field arithmetic is entirely this library's:
`holochain-sss` contains no polynomial or field code.

## Candidates

| | vsss-rs 6.0.1 | sharks 0.5.0 | blahaj 0.7.0 | frost-ed25519 |
|---|---|---|---|---|
| Purpose | Shamir, Feldman, Pedersen; GF(256) bytes | Shamir, GF(256) bytes | Fork of sharks | Threshold signatures |
| Last release | 2026-07-31 | 2021-03-14 | 2026-10-14 | n/a |
| License | Apache-2.0 OR MIT | MIT OR Apache-2.0 | MIT | MIT OR Apache-2.0 |
| Advisories (`cargo audit`, OSV) | none | **RUSTSEC-2024-0398, unpatched** | none | not assessed |
| Verifiable path | Feldman and Pedersen, in prime fields | none | none | built-in, for its own keys |
| Built and tested here | yes | yes, audit fails | yes, compile only | already in the DKG project |

Crates.io showed 2.06M total and 428K recent downloads for `vsss-rs`. The
repository was last pushed on 2026-07-31, is not archived, and had three open
issues. Those are signals of use and maintenance, not of correctness.

## Build results

Probes were standalone crates, outside any Holochain workspace.

| Probe | Result |
|---|---|
| `vsss-rs` 3-of-5, all 10 subsets, 32-byte secret, `getrandom::SysRng` | Pass |
| Share format | 33 bytes: identifier then value; identifiers 1 to 5 |
| `combine_bytes` with 2 of 3-of-5 shares | **Returns `Ok` with a wrong value** |
| Dependency tree with `std,zeroize` | 28 lines, no duplicate versions |
| `sharks` split and recover | Pass |
| `cargo audit` on `sharks` | **Fails**: RUSTSEC-2024-0398, no fixed upgrade |
| `vsss-rs` inside this workspace alongside `holochain 0.7.1` | Pass |

The third row shaped the design. Shamir interpolation cannot know how many
shares were intended, so `combine_bytes` cannot refuse. `sss_core::reconstruct_secret`
therefore takes the threshold from a trusted plan, and an insufficient set never
reaches the library.

## Criteria and findings

Read from the 6.0.1 source, not from its README.

**Field and mode.** `Gf256` is byte-wise Shamir over GF(2⁸) with the AES polynomial
0x11B. It suits arbitrary bytes but offers 255 identifiers, a limit enforced at
`limit > 255`.

**Coefficient distribution.** `Polynomial::fill` draws from `random_coefficient`,
uniform over the whole field including zero. The source cites this as audit finding
#2, and has regression tests. This is the exact class of defect in the `sharks`
advisory, where coefficients were drawn from [1, 255].

**Timing.** `gf256_mul` is branch-free, and `gf256_pow` uses `subtle`'s conditional
assignment. Share combination is not claimed to be constant time as a whole, and no
timing measurement was made here.

**Randomness.** The API takes `rand_core` 0.10's `CryptoRng`. The DKG project's
`crypto_box` and FROST stack use `rand_core` 0.6, and Holochain carries 0.6 and 0.9.
These coexist as separate crate versions, and nothing passes an RNG between them:
`sss-core` feeds `vsss-rs` from `rand_core::UnwrapErr(getrandom::SysRng)`, which is
OS-backed and panics rather than continuing if the OS has no entropy, while
`crypto_box` uses its own `OsRng`.

**Rust version.** The crate uses edition 2024 and declares no `rust-version`, so
Rust 1.85 or later is required. Confirmed building on 1.99.0.

**`no_std`.** Supported by the crate. Not used here: `Gf256::split_bytes` needs
`alloc`, and this project keeps `sss-core` out of WASM anyway.

**Serialization.** `split_bytes` returns `Vec<Vec<u8>>`. No `serde` feature is
enabled. `sss-core` defines its own versioned encoding around the raw bytes.

**Zeroization.** The `zeroize` feature provides traits on the field types.
`split_bytes` does **not** wipe its local polynomial `Vec`, which holds the secret
coefficients, when it returns. This cannot be fixed from outside the crate and is
recorded in `docs/SECURITY.md`. Everything `sss-core` itself holds is wiped.

**Audit status.** The README thanks LIT Protocol and Turnkey "for funding security
audits", and the source numbers audit findings. **No published audit report could
be located**, so this project does not describe the library as audited. A review of
this dependency, and of this project, remains a production blocker.

## Rejected alternatives

**sharks.** Unmaintained since 2021, with an unpatched advisory. Cure53 estimated
that a secret split many times can be reconstructed from the bias, and that secrets
shared once are unaffected. Epoch replacement here re-shares the same secret, which
is the affected pattern. Rejected outright.

**blahaj.** The advisory's named replacement, and clean on `cargo audit`. It compiled,
but it was not otherwise reviewed. It offers no route to verifiable sharing, and was
not needed as a fallback since `vsss-rs` showed no compatibility problem.

**frost-ed25519.** Its secret shares are scalars for its signing keys, produced by a
DKG that needs every participant. Sharing an arbitrary application key through it
would mean forcing that key into a signing model. Not used.

**A new implementation.** Unnecessary, and excluded by the project's rules.

## Supporting primitives

| Crate | Version | Used for |
|---|---|---|
| `crypto_box` | 0.9.1 | X25519 + XSalsa20Poly1305 sealed messages, as in the DKG project |
| `chacha20poly1305` | 0.10.1 | XChaCha20Poly1305 for the key verifier and storage |
| `hkdf`, `sha2` | 0.12.4, 0.10.9 | Verification-key derivation, digests, commitments |
| `curve25519-dalek` | 4.1.3 | Low-order public key rejection |
| `subtle` | 2.6.1 | Constant-time comparison of commitments |
| `zeroize` | 1.9.1 | Wiping. Pinned to the version Holochain 0.7.1 resolves to |
| `rusqlite` | 0.37.0 | Local storage. Same version as Holochain's graph, as required by `links` |

`holochain_client` 0.9.0 does not compile against Holochain 0.7.1, because the
capability types changed between them. The `websocket` feature pins **0.9.1**.

## Security assumptions

- The operating system's CSPRNG is sound.
- `vsss-rs` implements Shamir's scheme correctly. Tests here show correct behaviour
  on finite cases. They are not a proof.
- X25519, XSalsa20Poly1305, XChaCha20Poly1305, HKDF-SHA-256 and SHA-256 meet their
  usual security definitions. X25519 is not post-quantum: a recorded ciphertext is
  exposed to a future quantum adversary.

## Sources

- [RUSTSEC-2024-0398](https://rustsec.org/advisories/RUSTSEC-2024-0398) and
  [GHSA-jp37-5qhw-mffw](https://advisories.gitlab.com/pkg/cargo/sharks/GHSA-jp37-5qhw-mffw/)
- [vsss-rs repository](https://github.com/mikelodder7/vsss-rs)
- OSV queries for `vsss-rs`, `blahaj`, `crypto_box` and `chacha20poly1305` on
  2026-10-30 returned no advisories. Those for `rusqlite` concern versions below 0.37.
