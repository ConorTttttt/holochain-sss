use std::fmt;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::encoding::Reader;
use crate::{PlanId, SssAlgorithm, SssError, KEY_LEN, MAX_SHARES, SHARE_FORMAT_VERSION};

const SHARE_MAGIC: &[u8; 8] = b"HSSSSHAR";
const COMMITMENT_DOMAIN: &[u8] = b"holochain-sss/v1/share-commitment\0";

/// One Shamir share, bound to a plan and epoch.
///
/// Deliberately neither `Clone` nor `Serialize`, and its `Debug` output is
/// redacted: copies of secret material should be explicit. Metadata carried here
/// is a claim; it means nothing until checked against a trusted [`crate::RecoveryPlan`].
pub struct SecretShare {
    version: u16,
    algorithm: SssAlgorithm,
    plan_id: PlanId,
    epoch: u64,
    share_index: u16,
    data: Zeroizing<Vec<u8>>,
}

impl SecretShare {
    pub(crate) fn new(
        plan_id: PlanId,
        epoch: u64,
        share_index: u16,
        data: Zeroizing<Vec<u8>>,
    ) -> Self {
        Self {
            version: SHARE_FORMAT_VERSION,
            algorithm: SssAlgorithm::Gf256V1,
            plan_id,
            epoch,
            share_index,
            data,
        }
    }

    /// Format version.
    pub fn version(&self) -> u16 {
        self.version
    }

    /// Plan this share claims to belong to.
    pub fn plan_id(&self) -> &PlanId {
        &self.plan_id
    }

    /// Epoch this share claims to belong to.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Share index, which is also the polynomial's x-coordinate.
    pub fn share_index(&self) -> u16 {
        self.share_index
    }

    /// The secret share value.
    pub(crate) fn data(&self) -> &[u8] {
        &self.data
    }

    /// Encodes the share for encrypted transport or storage.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(
            SHARE_MAGIC.len() + 2 + 1 + 32 + 8 + 2 + 2 + self.data.len(),
        ));
        out.extend_from_slice(SHARE_MAGIC);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.push(self.algorithm as u8);
        out.extend_from_slice(&self.plan_id);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.share_index.to_be_bytes());
        out.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    /// Decodes a share. Rejects unknown versions, bad lengths, an out-of-range
    /// index and trailing bytes, so no two byte strings decode to the same share.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SssError> {
        let mut reader = Reader::new(bytes, SssError::MalformedShare);
        if reader.take(SHARE_MAGIC.len())? != SHARE_MAGIC {
            return Err(SssError::MalformedShare);
        }
        let version = reader.u16()?;
        if version != SHARE_FORMAT_VERSION {
            return Err(SssError::UnsupportedVersion);
        }
        let algorithm = SssAlgorithm::from_u8(reader.u8()?)?;
        let plan_id = reader.array()?;
        let epoch = reader.u64()?;
        let share_index = reader.u16()?;
        if share_index == 0 || share_index > MAX_SHARES {
            return Err(SssError::MalformedShare);
        }
        let length = usize::from(reader.u16()?);
        if length != KEY_LEN {
            return Err(SssError::MalformedShare);
        }
        let data = Zeroizing::new(reader.take(length)?.to_vec());
        reader.finish()?;
        Ok(Self {
            version,
            algorithm,
            plan_id,
            epoch,
            share_index,
            data,
        })
    }

    /// SHA-256 commitment binding this share's value to its plan, epoch and index.
    ///
    /// All 32 bytes are hashed at once: the value is uniformly random, so the
    /// commitment admits no search below 2^256. A per-byte hash would not have
    /// this property, because GF(256) sharing acts independently on each byte.
    pub(crate) fn commitment(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(COMMITMENT_DOMAIN);
        hash.update(self.plan_id);
        hash.update(self.epoch.to_be_bytes());
        hash.update(self.share_index.to_be_bytes());
        hash.update(self.data.as_slice());
        hash.finalize().into()
    }
}

impl fmt::Debug for SecretShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretShare")
            .field("epoch", &self.epoch)
            .field("share_index", &self.share_index)
            .field("data", &"<redacted>")
            .finish_non_exhaustive()
    }
}
