//! Shamir secret sharing of 256-bit keys, with authenticated reconstruction.
//!
//! This crate has no Holochain dependency. Field arithmetic is delegated to
//! [`vsss_rs::Gf256`]; this crate adds what that API does not provide:
//!
//! - threshold enforcement from a trusted [`RecoveryPlan`]. `Gf256::combine_bytes`
//!   given too few shares returns `Ok` with a wrong value, so the threshold must
//!   never be derived from the shares themselves;
//! - a versioned share and plan format, bound to a plan identifier and epoch;
//! - a per-share hash commitment, so a corrupted share is attributed to its index
//!   before interpolation rather than producing a silently wrong key;
//! - an AEAD key verifier, so a wrong reconstruction is never returned.
//!
//! # Security boundary
//!
//! Only uniformly random keys are accepted, because the plan's verifier and
//! commitments allow *offline guessing* of a low-entropy secret. Sharing a
//! password through this crate does not give it Shamir's secrecy. Anyone holding
//! a plan has material for an exhaustive search, so confidentiality against a
//! plan holder with fewer than `threshold` shares is computational (256-bit), not
//! information-theoretic. The dealer is trusted: this is not verifiable secret
//! sharing, and a share matching its commitment does not prove that the shares
//! lie on one polynomial.

#![forbid(unsafe_code)]

mod encoding;
mod error;
mod plan;
mod share;

pub use error::SssError;
pub use plan::{KeyVerifier, PlanParams, RecoveryPlan};
pub use share::SecretShare;

use std::collections::BTreeSet;

use getrandom::SysRng;
use rand_core::{CryptoRng, TryRng, UnwrapErr};
use vsss_rs::{Gf256, IdentifierGf256};
use zeroize::Zeroizing;

/// Length in bytes of every secret this crate shares.
pub const KEY_LEN: usize = 32;
/// Smallest threshold accepted. A threshold of one is plain replication.
pub const MIN_THRESHOLD: u16 = 2;
/// GF(256) has 255 nonzero evaluation points.
pub const MAX_SHARES: u16 = 255;
/// Version of the [`SecretShare`] byte format.
pub const SHARE_FORMAT_VERSION: u16 = 1;
/// Version of the [`RecoveryPlan`] byte format.
pub const PLAN_FORMAT_VERSION: u16 = 1;

/// Plan identifier: random, 32 bytes.
pub type PlanId = [u8; 32];

/// The secret-sharing scheme used by a plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SssAlgorithm {
    /// Byte-wise Shamir over GF(2^8), via `vsss_rs::Gf256`.
    Gf256V1 = 1,
}

impl SssAlgorithm {
    pub(crate) fn from_u8(value: u8) -> Result<Self, SssError> {
        match value {
            1 => Ok(Self::Gf256V1),
            _ => Err(SssError::UnsupportedVersion),
        }
    }
}

/// Generates a 256-bit key from the operating-system CSPRNG.
///
/// # Panics
///
/// Panics if the operating system cannot supply randomness. Continuing without
/// entropy would produce a predictable key, so this fails closed.
pub fn generate_key() -> Zeroizing<[u8; KEY_LEN]> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    os_fill(key.as_mut_slice());
    key
}

/// Generates a random plan identifier from the operating-system CSPRNG.
pub fn generate_plan_id() -> PlanId {
    let mut id = [0u8; 32];
    os_fill(&mut id);
    id
}

pub(crate) fn os_fill(buffer: &mut [u8]) {
    SysRng
        .try_fill_bytes(buffer)
        .expect("operating-system CSPRNG unavailable");
}

/// The output of [`split_secret`]: the public plan and one share per guardian.
pub struct SplitOutput {
    /// Metadata required to reconstruct and verify. Contains no secret, but it
    /// must reach the recovery client over an authenticated path.
    pub plan: RecoveryPlan,
    /// Shares ordered by index, `1..=share_count`.
    pub shares: Vec<SecretShare>,
}

/// Splits a 256-bit key into `params.share_count` shares.
///
/// `secret` must be a uniformly random key, such as one from [`generate_key`].
/// An all-zero key is rejected as an unprovisioned buffer; entropy cannot be
/// measured beyond that, so honouring this requirement is the caller's duty.
pub fn split_secret(secret: &[u8], params: &PlanParams) -> Result<SplitOutput, SssError> {
    split_secret_with_rng(secret, params, UnwrapErr(SysRng))
}

fn split_secret_with_rng(
    secret: &[u8],
    params: &PlanParams,
    rng: impl CryptoRng,
) -> Result<SplitOutput, SssError> {
    params.validate()?;
    if secret.len() != KEY_LEN || secret.iter().all(|byte| *byte == 0) {
        return Err(SssError::InvalidSecret);
    }

    let threshold = usize::from(params.threshold);
    let share_count = usize::from(params.share_count);
    let identifiers = (1..=params.share_count).map(|index| {
        // `validate` bounds share_count at 255, so the narrowing cannot truncate.
        IdentifierGf256(Gf256(index as u8))
    });
    let raw = Gf256::split_bytes_with_participant_ids_iter(
        threshold,
        share_count,
        secret,
        rng,
        identifiers,
    )
    .map_err(|_| SssError::ReconstructionFailed)?;
    let raw = Zeroizing::new(raw);

    let mut shares = Vec::with_capacity(share_count);
    for (position, encoded) in raw.iter().enumerate() {
        let index = position as u16 + 1;
        // vsss-rs prefixes each share with its x-coordinate. Check rather than
        // assume, since a mismatch would silently break every later recovery.
        if encoded.len() != KEY_LEN + 1 || u16::from(encoded[0]) != index {
            return Err(SssError::ReconstructionFailed);
        }
        shares.push(SecretShare::new(
            params.plan_id,
            params.epoch,
            index,
            Zeroizing::new(encoded[1..].to_vec()),
        ));
    }

    let commitments = shares.iter().map(SecretShare::commitment).collect();
    let plan = RecoveryPlan::seal(params, commitments, secret)?;
    Ok(SplitOutput { plan, shares })
}

/// Reconstructs and authenticates a key from at least `plan.threshold()` shares.
///
/// `plan` must come from an authenticated source. Nothing in a share is trusted:
/// each is checked against the plan before interpolation, and the result is
/// checked against the plan's verifier before it is returned.
///
/// When more shares than the threshold are supplied, all are validated and the
/// lowest-indexed `threshold` are interpolated.
pub fn reconstruct_secret<'a>(
    plan: &RecoveryPlan,
    shares: impl IntoIterator<Item = &'a SecretShare>,
) -> Result<Zeroizing<Vec<u8>>, SssError> {
    let mut seen = BTreeSet::new();
    let mut accepted: Vec<&SecretShare> = Vec::new();
    for share in shares {
        plan.check_share_binding(share)?;
        if !seen.insert(share.share_index()) {
            return Err(SssError::DuplicateShare {
                share_index: share.share_index(),
            });
        }
        accepted.push(share);
    }
    if accepted.len() < usize::from(plan.threshold()) {
        return Err(SssError::InsufficientShares {
            have: accepted.len(),
            need: usize::from(plan.threshold()),
        });
    }
    for share in &accepted {
        plan.verify_share(share)?;
    }

    accepted.sort_by_key(|share| share.share_index());
    accepted.truncate(usize::from(plan.threshold()));
    let encoded: Zeroizing<Vec<Vec<u8>>> = Zeroizing::new(
        accepted
            .iter()
            .map(|share| {
                let mut bytes = Vec::with_capacity(KEY_LEN + 1);
                bytes.push(share.share_index() as u8);
                bytes.extend_from_slice(share.data());
                bytes
            })
            .collect(),
    );

    let secret = Zeroizing::new(
        Gf256::combine_bytes(encoded.as_slice()).map_err(|_| SssError::ReconstructionFailed)?,
    );
    if secret.len() != KEY_LEN {
        return Err(SssError::ReconstructionFailed);
    }
    plan.verify_key(&secret)?;
    Ok(secret)
}

#[cfg(test)]
mod tests;
