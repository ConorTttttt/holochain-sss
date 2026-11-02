# Dependency advisories

Review of `cargo audit` against `Cargo.lock`, for v0.1.0. `scripts/check-advisories.sh`
fails on any finding not listed here and on any listed here that no longer applies,
so a new advisory cannot pass unreviewed. Listing one here does not suppress it.

**Summary.** 13 vulnerabilities and 18 warnings, none in `sss-core`, `sss-protocol`,
`sss-native`, `sss-holochain` or either zome. All are inherited from the Holochain
0.7.1 stack. No fix is available from this workspace without changing that target.
None blocks an **experimental** release. Several would matter to a real deployment.

"Conductor" below means the code linked by `sss-integration`, `social-recovery` and
any real Holochain deployment. This repository ships no conductor binary, so a
deployment's exposure comes from the `holochain` it runs, and must be checked there.

## Vulnerabilities

| Advisory | Crate | Summary | Fixed in | Reaches | Exposure on Linux |
|---|---|---|---|---|---|
| RUSTSEC-2026-0185 | `quinn-proto` 0.11.14 | Remote memory exhaustion from unbounded stream reassembly | 0.11.15 | Conductor | Remote denial of service, if the QUIC transport is reachable |
| RUSTSEC-2026-0339 | `quinn-proto` 0.11.14 | Unbounded connection ID retirements | 0.11.17 | Conductor | As above |
| RUSTSEC-2026-0342 | `quinn-proto` 0.11.14 | Zero-length DATAGRAM frames bypass the receive limit | 0.11.17 | Conductor | As above |
| RUSTSEC-2026-0338 | `quinn-proto` 0.11.14 | Remote panic on zero-length STREAM frames | 0.11.18 | Conductor | As above |
| RUSTSEC-2026-0340 | `quinn-proto` 0.11.14 | Panic through peer minimum ACK delay | 0.11.18 | Conductor | Needs ACK_FREQUENCY transmission enabled |
| RUSTSEC-2026-0344 | `ruzstd` 0.8.3 | Decompression bomb | 0.9.1 | Conductor, via `object` and `wasmer-compiler` | Needs a crafted compressed object section reaching `object`'s decompression. Whether wasmer does this has not been established |
| RUSTSEC-2026-0367 | `zip` 8.6.0 | SUID/SGID bits preserved on extraction | 9.0.0 | Build dependency of `libsodium-sys-stable` | Not linked into Linux binaries. See below |
| RUSTSEC-2026-0368 | `zip` 8.6.0 | `extract` follows attacker-chosen symlinks | 9.0.0 | As above | As above |
| RUSTSEC-2026-0369 | `zip` 8.6.0 | Permissions applied through symlinks | 9.0.0 | As above | As above |
| RUSTSEC-2026-0429 | `zip` 8.6.0 | `ZipArchive::extract` aborts the process (allocation failure, not a catchable panic) on a symlink entry with a large declared size. Denial of service only | 9.0.0 | As above | As above |
| RUSTSEC-2026-0391 | `zstd` 0.13.3 | Data from an abandoned stream leaks into the next | 0.14.3 | Through `zip` only | As above |
| RUSTSEC-2026-0398 | `zstd-safe` 7.3.0 | `Seekable::decompress` sets a length beyond capacity | 8.2.0 | Through `zip` only | As above |
| RUSTSEC-2026-0403 | `zstd-safe` 7.3.0 | Uninitialized memory on failed legacy decompression | 8.2.0 | Through `zip` only | As above |

**`quinn-proto`.** `holochain_p2p` 0.7.1 requires exactly `=0.11.14`, and `cargo
update --precise 0.11.18` is refused for that reason. A `[patch]` would put an
untested version under the conductor and only help this workspace's tests, not a
deployment. Mitigation is to move to a Holochain release that lifts the pin.

**`ruzstd`.** Needs `object` to accept 0.9, which `wasmer-compiler` 7.1.0 determines.

**`zip`, `zstd`, `zstd-safe`.** On Linux `zip` is a build dependency of
`libsodium-sys-stable`, whose build script extracts only its signature-checked
Windows archives, and `holochain_metrics` depends on it only under `cfg(windows)`.
There, `holochain_metrics` extracts a downloaded InfluxDB archive. A Windows deployment
needs its own review; this project is built and tested on Linux only.

RUSTSEC-2026-0429 is **not fixed**. It is an accepted risk for controlled private
experimentation. `ZipArchive::extract` sizes a symlink-target buffer from the declared
entry size, so one small crafted archive aborts the process. It is a denial of service
with no memory unsafety or disclosure. On Linux, `zip` is reached only as a build
dependency of `libsodium-sys-stable`, whose build script calls `extract` only for its
MSVC archive, on Windows targets, after a source build fails. The fix is in `zip`
9.0.0, which needs `libsodium-sys-stable` to move.

## Warnings

Unmaintained or unsound crates. None is called directly by this project.

| Advisory | Crate | Kind | Pulled in by |
|---|---|---|---|
| RUSTSEC-2021-0139 | `ansi_term` 0.12.1 | Unmaintained | `holochain_conductor_config` |
| RUSTSEC-2025-0141 | `bincode` 1.3.3 | Unmaintained | `event-emitter-rs` |
| RUSTSEC-2024-0436 | `paste` 1.0.15 | Unmaintained | `hdk`, `hdi` and others, at compile time. Reaches the zomes' build |
| RUSTSEC-2024-0370 | `proc-macro-error` 1.0.4 | Unmaintained | `hdk_derive`, at compile time. Reaches the zomes' build |
| RUSTSEC-2026-0173 | `proc-macro-error2` 2.0.1 | Unmaintained | `wasmer-derive`, at compile time |
| RUSTSEC-2025-0134 | `rustls-pemfile` 2.2.0 | Unmaintained | `axum-server`, `kitsune2_bootstrap_srv` |
| RUSTSEC-2026-0253 | `lru` 0.17.0 | Unsound | `iroh-relay`, `lair_keystore_api`, `n0-dns-resolver` |
| RUSTSEC-2026-0186 | `memmap2` 0.6.2 | Unsound | `shared-buffer`, `wasmer-compiler` |
| RUSTSEC-2026-0395 | `zstd-safe` 7.3.0 | Unsound | `zip` |
| RUSTSEC-2026-0396 | `zstd-safe` 7.3.0 | Unsound | `zip` |
| RUSTSEC-2026-0397 | `zstd-safe` 7.3.0 | Unsound | `zip` |
| RUSTSEC-2026-0399 | `zstd-safe` 7.3.0 | Unsound | `zip` |
| RUSTSEC-2026-0400 | `zstd-safe` 7.3.0 | Unsound | `zip` |
| RUSTSEC-2026-0401 | `zstd-safe` 7.3.0 | Unsound | `zip` |
| RUSTSEC-2026-0402 | `zstd-safe` 7.3.0 | Unsound | `zip` |
| RUSTSEC-2026-0404 | `zstd-safe` 7.3.0 | Unsound | `zip` |
| RUSTSEC-2026-0405 | `zstd-safe` 7.3.0 | Unsound | `zip` |
| RUSTSEC-2026-0406 | `zstd-safe` 7.3.0 | Unsound | `zip` |

`cargo audit` also reports `inout` 0.2.3 as yanked. It has no advisory. It comes in
through `cipher`.

## Cryptographic dependencies

`vsss-rs` has no advisory here, which is not the same as being safe: **no audit report
for it could be located, and this project has not been audited either.** See
`CRYPTO_LIBRARY_SELECTION.md`.
