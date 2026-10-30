use sha2::{Digest, Sha256};

use crate::codec::Reader;
use crate::{
    ActionId, AgentId, ProtocolError, ID_LEN, MAX_GUARDIANS, MAX_REQUESTERS, PROTOCOL_VERSION,
};

const MANIFEST_MAGIC: &[u8; 8] = b"HSSSMNFT";
const DIGEST_DOMAIN: &[u8] = b"holochain-sss/v1/manifest-digest\0";

/// One guardian's pinned identity and share assignment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianEntry {
    /// Guardian's agent key.
    pub agent: AgentId,
    /// Assigned share. Determined by roster order, never chosen by the owner.
    pub share_index: u16,
    /// Pinned X25519 key.
    pub encryption_key: [u8; 32],
    /// The author-signed action that published `encryption_key`.
    pub key_binding: ActionId,
}

/// Who holds which share of a plan, and who may ask for recovery.
///
/// The manifest's digest is the opaque `context` of the `sss_core` plan, which
/// ties the guardians' identities to the verifier and the share commitments.
/// Nothing here is secret, but it is sensitive metadata: it is exchanged only
/// inside sealed packets and is never published to the DHT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanManifest {
    /// Plan identifier.
    pub plan_id: [u8; 32],
    /// Plan epoch.
    pub epoch: u64,
    /// Agent that created the plan.
    pub owner: AgentId,
    /// Agents whose recovery requests guardians may honour. Sorted, unique.
    pub requesters: Vec<AgentId>,
    /// Number of shares needed to reconstruct.
    pub threshold: u16,
    /// Enrolment policy: acceptances needed before any share is distributed.
    /// Has no effect on recovery, which needs only `threshold` guardians.
    pub required_acceptances: u16,
    /// Sorted by agent key. `guardians[i].share_index == i + 1`.
    pub guardians: Vec<GuardianEntry>,
}

/// A guardian before share assignment: `(agent, encryption key, key binding)`.
pub type GuardianCandidate = (AgentId, [u8; 32], ActionId);

impl PlanManifest {
    /// Builds a manifest, assigning share indices by ascending agent key.
    ///
    /// The mapping depends only on the set of guardians, so anyone can verify it
    /// and the owner cannot steer a particular index to a particular guardian.
    pub fn new(
        plan_id: [u8; 32],
        epoch: u64,
        owner: AgentId,
        mut requesters: Vec<AgentId>,
        threshold: u16,
        required_acceptances: u16,
        mut candidates: Vec<GuardianCandidate>,
    ) -> Result<Self, ProtocolError> {
        requesters.sort();
        candidates.sort_by(|a, b| a.0.cmp(&b.0));
        let guardians = candidates
            .into_iter()
            .enumerate()
            .map(
                |(position, (agent, encryption_key, key_binding))| GuardianEntry {
                    agent,
                    share_index: position as u16 + 1,
                    encryption_key,
                    key_binding,
                },
            )
            .collect();
        let manifest = Self {
            plan_id,
            epoch,
            owner,
            requesters,
            threshold,
            required_acceptances,
            guardians,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    /// Enforces every structural rule. Also applied by [`PlanManifest::from_bytes`].
    pub fn validate(&self) -> Result<(), ProtocolError> {
        let invalid = |reason| Err(ProtocolError::Invalid(reason));
        if self.plan_id == [0; 32] {
            return invalid("plan identifier is zero");
        }
        if self.epoch == 0 {
            return invalid("epoch starts at 1");
        }
        let count = self.guardians.len();
        if !(2..=MAX_GUARDIANS).contains(&count) {
            return invalid("guardian count out of range");
        }
        let threshold = usize::from(self.threshold);
        if threshold < 2 || threshold > count {
            return invalid("threshold out of range");
        }
        let required = usize::from(self.required_acceptances);
        if required < threshold || required > count {
            return invalid("required acceptances must lie between threshold and guardian count");
        }
        if self.requesters.is_empty() || self.requesters.len() > MAX_REQUESTERS {
            return invalid("requester count out of range");
        }
        if !self.requesters.windows(2).all(|pair| pair[0] < pair[1]) {
            return invalid("requesters must be sorted and unique");
        }
        if !self
            .guardians
            .windows(2)
            .all(|pair| pair[0].agent < pair[1].agent)
        {
            return invalid("guardians must be sorted and unique");
        }
        for (position, guardian) in self.guardians.iter().enumerate() {
            if usize::from(guardian.share_index) != position + 1 {
                return invalid("share indices must follow roster order");
            }
            if guardian.encryption_key == [0; 32] {
                return invalid("guardian encryption key is zero");
            }
            if guardian.agent == self.owner {
                // An owner holding a share lowers the effective threshold.
                return invalid("owner cannot be a guardian");
            }
            if self.requesters.contains(&guardian.agent) {
                return invalid("a guardian cannot be an authorized requester");
            }
        }
        Ok(())
    }

    /// The roster entry for `agent`.
    pub fn guardian(&self, agent: &AgentId) -> Option<&GuardianEntry> {
        self.guardians
            .binary_search_by(|entry| entry.agent.cmp(agent))
            .ok()
            .map(|position| &self.guardians[position])
    }

    /// Canonical encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            128 + self.requesters.len() * ID_LEN + self.guardians.len() * (2 * ID_LEN + 34),
        );
        out.extend_from_slice(MANIFEST_MAGIC);
        out.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        out.extend_from_slice(&self.plan_id);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(self.owner.as_bytes());
        out.extend_from_slice(&self.threshold.to_be_bytes());
        out.extend_from_slice(&self.required_acceptances.to_be_bytes());
        out.push(self.requesters.len() as u8);
        for requester in &self.requesters {
            out.extend_from_slice(requester.as_bytes());
        }
        out.extend_from_slice(&(self.guardians.len() as u16).to_be_bytes());
        for guardian in &self.guardians {
            out.extend_from_slice(guardian.agent.as_bytes());
            out.extend_from_slice(&guardian.share_index.to_be_bytes());
            out.extend_from_slice(&guardian.encryption_key);
            out.extend_from_slice(guardian.key_binding.as_bytes());
        }
        out
    }

    /// Decodes and validates. Counts are bounded before anything is allocated.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut reader = Reader::new(bytes);
        if reader.take(MANIFEST_MAGIC.len())? != MANIFEST_MAGIC {
            return Err(ProtocolError::Malformed("manifest magic"));
        }
        if reader.u16()? != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let plan_id = reader.array()?;
        let epoch = reader.u64()?;
        let owner = AgentId::new(reader.array()?);
        let threshold = reader.u16()?;
        let required_acceptances = reader.u16()?;
        let requester_count = usize::from(reader.u8()?);
        if requester_count > MAX_REQUESTERS {
            return Err(ProtocolError::Invalid("requester count out of range"));
        }
        let mut requesters = Vec::with_capacity(requester_count);
        for _ in 0..requester_count {
            requesters.push(AgentId::new(reader.array()?));
        }
        let guardian_count = usize::from(reader.u16()?);
        if guardian_count > MAX_GUARDIANS {
            return Err(ProtocolError::Invalid("guardian count out of range"));
        }
        let mut guardians = Vec::with_capacity(guardian_count);
        for _ in 0..guardian_count {
            guardians.push(GuardianEntry {
                agent: AgentId::new(reader.array()?),
                share_index: reader.u16()?,
                encryption_key: reader.array()?,
                key_binding: ActionId::new(reader.array()?),
            });
        }
        reader.finish()?;
        let manifest = Self {
            plan_id,
            epoch,
            owner,
            requesters,
            threshold,
            required_acceptances,
            guardians,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    /// Collision-resistant digest of the canonical encoding.
    pub fn digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(DIGEST_DOMAIN);
        hash.update(self.to_bytes());
        hash.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(byte: u8) -> AgentId {
        AgentId::new([byte; ID_LEN])
    }

    fn candidate(byte: u8) -> GuardianCandidate {
        (agent(byte), [byte; 32], ActionId::new([byte; ID_LEN]))
    }

    fn manifest() -> PlanManifest {
        PlanManifest::new(
            [1; 32],
            1,
            agent(200),
            vec![agent(200)],
            3,
            5,
            vec![
                candidate(5),
                candidate(3),
                candidate(4),
                candidate(1),
                candidate(2),
            ],
        )
        .unwrap()
    }

    #[test]
    fn share_indices_follow_sorted_agent_keys_regardless_of_input_order() {
        let forward = manifest();
        let reversed = PlanManifest::new(
            [1; 32],
            1,
            agent(200),
            vec![agent(200)],
            3,
            5,
            vec![
                candidate(1),
                candidate(2),
                candidate(3),
                candidate(4),
                candidate(5),
            ],
        )
        .unwrap();
        assert_eq!(forward, reversed);
        assert_eq!(forward.digest(), reversed.digest());
        for (position, guardian) in forward.guardians.iter().enumerate() {
            assert_eq!(guardian.agent, agent(position as u8 + 1));
            assert_eq!(usize::from(guardian.share_index), position + 1);
        }
        assert_eq!(forward.guardian(&agent(4)).unwrap().share_index, 4);
        assert!(forward.guardian(&agent(9)).is_none());
    }

    #[test]
    fn encoding_round_trips() {
        let original = manifest();
        assert_eq!(
            PlanManifest::from_bytes(&original.to_bytes()).unwrap(),
            original
        );
    }

    #[test]
    fn truncation_and_trailing_bytes_are_rejected() {
        let bytes = manifest().to_bytes();
        for cut in 0..bytes.len() {
            assert!(PlanManifest::from_bytes(&bytes[..cut]).is_err());
        }
        let mut extended = bytes;
        extended.push(0);
        assert!(PlanManifest::from_bytes(&extended).is_err());
    }

    #[test]
    fn a_reordered_index_assignment_is_rejected_on_decode() {
        let mut steered = manifest();
        steered.guardians[0].share_index = 2;
        steered.guardians[1].share_index = 1;
        assert!(PlanManifest::from_bytes(&steered.to_bytes()).is_err());
    }

    #[test]
    fn structural_rules_are_enforced() {
        let build = |owner, requesters, threshold, required, guardians| {
            PlanManifest::new(
                [1; 32], 1, owner, requesters, threshold, required, guardians,
            )
        };
        let two = vec![candidate(1), candidate(2)];
        assert!(build(agent(9), vec![agent(9)], 2, 2, two.clone()).is_ok());
        assert!(build(agent(9), vec![agent(9)], 1, 2, two.clone()).is_err());
        assert!(build(agent(9), vec![agent(9)], 3, 3, two.clone()).is_err());
        assert!(build(agent(9), vec![], 2, 2, two.clone()).is_err());
        assert!(
            build(agent(1), vec![agent(9)], 2, 2, two.clone()).is_err(),
            "owner as guardian"
        );
        assert!(
            build(agent(9), vec![agent(1)], 2, 2, two.clone()).is_err(),
            "guardian as requester"
        );
        assert!(
            build(agent(9), vec![agent(9), agent(9)], 2, 2, two).is_err(),
            "duplicate requester"
        );
        assert!(
            build(
                agent(9),
                vec![agent(9)],
                2,
                2,
                vec![candidate(1), candidate(1)]
            )
            .is_err(),
            "duplicate guardian"
        );
        let three = vec![candidate(1), candidate(2), candidate(3)];
        assert!(
            build(agent(9), vec![agent(9)], 3, 2, three).is_err(),
            "acceptances below threshold"
        );
    }
}
