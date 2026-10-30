use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::encoding::Reader;
use crate::{
    os_fill, PlanId, SecretShare, SssAlgorithm, SssError, KEY_LEN, MAX_SHARES, MIN_THRESHOLD,
    PLAN_FORMAT_VERSION, SHARE_FORMAT_VERSION,
};

const PLAN_MAGIC: &[u8; 8] = b"HSSSPLAN";
const DIGEST_DOMAIN: &[u8] = b"holochain-sss/v1/plan-digest\0";
const VERIFIER_INFO: &[u8] = b"holochain-sss/v1/key-verifier";
/// A fixed plaintext. Besides confirming the tag, requiring these exact 32 bytes
/// makes the check key-committing: XChaCha20-Poly1305 alone is not, but a second
/// key would have to reproduce 256 bits of keystream as well as a valid tag.
const VERIFIER_PLAINTEXT: &[u8; 32] = b"holochain-sss key verifier v1\0\0\0";
const VERIFIER_NONCE_LEN: usize = 24;
const VERIFIER_SEALED_LEN: usize = 32 + 16;

/// Parameters of a sharing, chosen before any secret is touched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanParams {
    /// Random plan identifier. Stable across epochs of the same plan.
    pub plan_id: PlanId,
    /// Starts at 1. Advances whenever shares are replaced.
    pub epoch: u64,
    /// Number of shares required to reconstruct.
    pub threshold: u16,
    /// Number of shares issued.
    pub share_count: u16,
    /// Commitment to whatever the embedding application considers part of this
    /// plan, such as its guardian roster. Authenticated by the plan digest and
    /// the verifier. Opaque to this crate.
    pub context: [u8; 32],
}

impl PlanParams {
    pub(crate) fn validate(&self) -> Result<(), SssError> {
        if self.share_count < MIN_THRESHOLD || self.share_count > MAX_SHARES {
            return Err(SssError::InvalidShareCount);
        }
        if self.threshold < MIN_THRESHOLD || self.threshold > self.share_count {
            return Err(SssError::InvalidThreshold);
        }
        if self.epoch == 0 {
            return Err(SssError::InvalidPlan("epoch starts at 1"));
        }
        if self.plan_id == [0; 32] {
            return Err(SssError::InvalidPlan("plan identifier is zero"));
        }
        Ok(())
    }
}

/// AEAD-sealed constant that only the correct key opens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyVerifier {
    nonce: [u8; VERIFIER_NONCE_LEN],
    sealed: [u8; VERIFIER_SEALED_LEN],
}

/// Trusted metadata for reconstructing a secret.
///
/// Contains no secret, but it is what makes reconstruction safe: it supplies the
/// threshold, and its commitments and verifier decide what counts as correct. It
/// must therefore reach the recovery client over an authenticated path. Compare
/// [`RecoveryPlan::digest`] with an independently authenticated value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPlan {
    version: u16,
    algorithm: SssAlgorithm,
    params: PlanParams,
    verifier: KeyVerifier,
    /// `commitments[i]` commits to the share with index `i + 1`.
    commitments: Vec<[u8; 32]>,
}

impl RecoveryPlan {
    pub(crate) fn seal(
        params: &PlanParams,
        commitments: Vec<[u8; 32]>,
        secret: &[u8],
    ) -> Result<Self, SssError> {
        Self::seal_plaintext(params, commitments, secret, VERIFIER_PLAINTEXT)
    }

    fn seal_plaintext(
        params: &PlanParams,
        commitments: Vec<[u8; 32]>,
        secret: &[u8],
        plaintext: &[u8; 32],
    ) -> Result<Self, SssError> {
        let mut plan = Self {
            version: PLAN_FORMAT_VERSION,
            algorithm: SssAlgorithm::Gf256V1,
            params: params.clone(),
            verifier: KeyVerifier {
                nonce: [0; VERIFIER_NONCE_LEN],
                sealed: [0; VERIFIER_SEALED_LEN],
            },
            commitments,
        };
        let mut nonce = [0u8; VERIFIER_NONCE_LEN];
        os_fill(&mut nonce);
        let header = plan.header();
        let cipher = plan.verifier_cipher(secret)?;
        let sealed = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &header,
                },
            )
            .map_err(|_| SssError::ReconstructionFailed)?;
        plan.verifier = KeyVerifier {
            nonce,
            sealed: sealed
                .try_into()
                .map_err(|_| SssError::ReconstructionFailed)?,
        };
        Ok(plan)
    }

    /// A plan whose verifier holds the wrong constant under the right key.
    #[cfg(test)]
    pub(crate) fn with_wrong_constant(&self, secret: &[u8]) -> Self {
        Self::seal_plaintext(&self.params, self.commitments.clone(), secret, &[0x41; 32]).unwrap()
    }

    /// Plan identifier.
    pub fn plan_id(&self) -> &PlanId {
        &self.params.plan_id
    }

    /// Epoch.
    pub fn epoch(&self) -> u64 {
        self.params.epoch
    }

    /// Number of shares required to reconstruct.
    pub fn threshold(&self) -> u16 {
        self.params.threshold
    }

    /// Number of shares issued.
    pub fn share_count(&self) -> u16 {
        self.params.share_count
    }

    /// Format version.
    pub fn version(&self) -> u16 {
        self.version
    }

    /// Sharing scheme.
    pub fn algorithm(&self) -> SssAlgorithm {
        self.algorithm
    }

    /// Opaque application context supplied at split time.
    pub fn context(&self) -> &[u8; 32] {
        &self.params.context
    }

    /// Collision-resistant digest of the entire plan.
    pub fn digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(DIGEST_DOMAIN);
        hash.update(self.to_bytes());
        hash.finalize().into()
    }

    /// Checks a share's claimed identity against this plan.
    pub fn check_share_binding(&self, share: &SecretShare) -> Result<(), SssError> {
        if share.version() != SHARE_FORMAT_VERSION {
            return Err(SssError::UnsupportedVersion);
        }
        if share.plan_id() != self.plan_id() {
            return Err(SssError::IncorrectRecoveryPlan);
        }
        if share.epoch() != self.epoch() {
            return Err(SssError::IncorrectEpoch);
        }
        if share.share_index() == 0 || share.share_index() > self.share_count() {
            return Err(SssError::MalformedShare);
        }
        Ok(())
    }

    /// Checks a share against this plan: its identity, then its commitment.
    ///
    /// A guardian can run this on receipt, and a recovery client on each response
    /// so that one bad share does not waste a threshold's worth of good ones.
    pub fn verify_share(&self, share: &SecretShare) -> Result<(), SssError> {
        self.check_share_binding(share)?;
        let expected = &self.commitments[usize::from(share.share_index()) - 1];
        if bool::from(share.commitment().ct_eq(expected)) {
            Ok(())
        } else {
            Err(SssError::ShareAuthenticationFailed {
                share_index: share.share_index(),
            })
        }
    }

    /// Checks that `key` is the secret this plan was created for.
    pub fn verify_key(&self, key: &[u8]) -> Result<(), SssError> {
        let header = self.header();
        let cipher = self.verifier_cipher(key)?;
        let opened = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&self.verifier.nonce),
                    Payload {
                        msg: &self.verifier.sealed,
                        aad: &header,
                    },
                )
                .map_err(|_| SssError::AuthenticationFailed)?,
        );
        if bool::from(opened.as_slice().ct_eq(VERIFIER_PLAINTEXT.as_slice())) {
            Ok(())
        } else {
            Err(SssError::AuthenticationFailed)
        }
    }

    /// The verification key is derived, never the secret itself, so that the
    /// secret can later be used as an encryption key without key reuse.
    fn verifier_cipher(&self, key: &[u8]) -> Result<XChaCha20Poly1305, SssError> {
        if key.len() != KEY_LEN {
            return Err(SssError::AuthenticationFailed);
        }
        let hkdf = Hkdf::<Sha256>::new(Some(&self.params.plan_id), key);
        let mut derived = Zeroizing::new([0u8; 32]);
        hkdf.expand(VERIFIER_INFO, derived.as_mut_slice())
            .map_err(|_| SssError::ReconstructionFailed)?;
        Ok(XChaCha20Poly1305::new(derived.as_ref().into()))
    }

    /// Everything except the verifier: the verifier's associated data.
    fn header(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            PLAN_MAGIC.len() + 2 + 1 + 32 + 8 + 2 + 2 + 32 + self.commitments.len() * 32,
        );
        out.extend_from_slice(PLAN_MAGIC);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.push(self.algorithm as u8);
        out.extend_from_slice(&self.params.plan_id);
        out.extend_from_slice(&self.params.epoch.to_be_bytes());
        out.extend_from_slice(&self.params.threshold.to_be_bytes());
        out.extend_from_slice(&self.params.share_count.to_be_bytes());
        out.extend_from_slice(&self.params.context);
        for commitment in &self.commitments {
            out.extend_from_slice(commitment);
        }
        out
    }

    /// Canonical encoding. [`RecoveryPlan::digest`] is computed over these bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.header();
        out.extend_from_slice(&self.verifier.nonce);
        out.extend_from_slice(&self.verifier.sealed);
        out
    }

    /// Decodes and validates a plan.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SssError> {
        let malformed = SssError::InvalidPlan("malformed encoding");
        let mut reader = Reader::new(bytes, malformed);
        if reader.take(PLAN_MAGIC.len())? != PLAN_MAGIC {
            return Err(malformed);
        }
        let version = reader.u16()?;
        if version != PLAN_FORMAT_VERSION {
            return Err(SssError::UnsupportedVersion);
        }
        let algorithm = SssAlgorithm::from_u8(reader.u8()?)?;
        let plan_id = reader.array()?;
        let epoch = reader.u64()?;
        let threshold = reader.u16()?;
        let share_count = reader.u16()?;
        let context = reader.array()?;
        let params = PlanParams {
            plan_id,
            epoch,
            threshold,
            share_count,
            context,
        };
        params.validate()?;
        let mut commitments = Vec::with_capacity(usize::from(share_count));
        for _ in 0..share_count {
            commitments.push(reader.array()?);
        }
        let verifier = KeyVerifier {
            nonce: reader.array()?,
            sealed: reader.array()?,
        };
        reader.finish()?;
        Ok(Self {
            version,
            algorithm,
            params,
            verifier,
            commitments,
        })
    }
}
