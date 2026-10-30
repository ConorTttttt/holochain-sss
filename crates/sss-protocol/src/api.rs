//! Inputs and outputs of the coordinator zome.
//!
//! Identifiers are raw bytes here so that native code can call the zome without
//! linking the HDK. The zome converts at its boundary.

use serde::{Deserialize, Serialize};

use crate::{ActionId, AgentId, SealedPacket};

/// Input to `register_encryption_key`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterKeyInput {
    /// X25519 public key. The secret half stays in the native process.
    pub public_key: [u8; 32],
    /// The binding this one rotates, if any.
    pub previous: Option<ActionId>,
}

/// A validated key binding, with its author taken from the action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyBindingRecord {
    /// The binding's action.
    pub action: ActionId,
    /// Agent that signed it.
    pub author: AgentId,
    /// Bound X25519 public key.
    pub public_key: [u8; 32],
    /// Starts at 1, and rises by 1 on each rotation.
    pub key_version: u32,
}

/// Input to `publish_plan_commitment`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishCommitmentInput {
    /// `RecoveryPlan::digest`.
    pub plan_digest: [u8; 32],
    /// Plan epoch.
    pub epoch: u64,
    /// The commitment of the previous epoch, if any.
    pub previous: Option<ActionId>,
}

/// A published plan commitment, with its author taken from the action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanCommitmentRecord {
    /// The commitment's action.
    pub action: ActionId,
    /// Agent that signed it.
    pub author: AgentId,
    /// `RecoveryPlan::digest`.
    pub plan_digest: [u8; 32],
    /// Plan epoch.
    pub epoch: u64,
}

/// Input to `send_sealed`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendSealedInput {
    /// Receiving agent.
    pub recipient: AgentId,
    /// Sealed payload.
    pub packet: SealedPacket,
}

/// Outcome of a delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryStatus {
    /// Committed to the recipient's private chain.
    Stored,
    /// An identical packet was already stored.
    AlreadyStored,
}

/// Input to `get_inbox`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxQuery {
    /// Return messages with a chain sequence above this.
    pub after_seq: u32,
    /// Largest number of messages to return.
    pub limit: u32,
}

/// One received message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxItem {
    /// Position on the recipient's chain.
    pub action_seq: u32,
    /// Caller provenance recorded by the recipient's zome. Authenticated by the
    /// recipient's conductor, not supplied by the sender.
    pub sender: AgentId,
    /// Sealed payload.
    pub packet: SealedPacket,
}

/// Input to `store_private_plan`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivatePlanInput {
    /// `RecoveryPlan::digest`.
    pub plan_digest: [u8; 32],
    /// Encoded manifest.
    #[serde(with = "serde_bytes")]
    pub manifest: Vec<u8>,
    /// Encoded `RecoveryPlan`.
    #[serde(with = "serde_bytes")]
    pub plan: Vec<u8>,
}
