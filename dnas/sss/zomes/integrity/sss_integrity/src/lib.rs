//! Public validation rules.
//!
//! Validators see structure and authorship only. Nothing here can show that a
//! secret was shared correctly, that a guardian holds a share, or that a key's
//! owner holds its private half: a valid record is an author's signed claim.
//!
//! No secret, and no guardian identity, is ever written to a public entry.

use hdi::prelude::*;
use sss_protocol::{SealedPacket, PROTOCOL_VERSION};

const MAX_PRIVATE_PLAN_BYTES: usize = 64 * 1024;

/// Binds an X25519 public key to the authoring agent.
///
/// Public, because a sender must find a recipient's key before any channel
/// exists. Reveals only that the agent uses this DNA. Does not prove possession
/// of the private key: consumers rely on the signature for attribution only.
#[derive(Clone, PartialEq)]
#[hdk_entry_helper]
pub struct EncryptionKeyBinding {
    pub protocol_version: u16,
    pub public_key: [u8; 32],
    /// 1 for the first binding, then +1 per rotation.
    pub key_version: u32,
    /// The binding this one rotates.
    pub previous: Option<ActionHash>,
}

/// An owner's signed commitment to one epoch of a recovery plan.
///
/// A bare digest: it reveals that a plan exists and how often it has changed, and
/// neither the guardians, the threshold nor the secret. It lets a requester
/// holding a plan obtained elsewhere check that the owner vouches for it.
#[derive(Clone, PartialEq)]
#[hdk_entry_helper]
pub struct PlanCommitment {
    pub protocol_version: u16,
    pub plan_digest: [u8; 32],
    pub epoch: u64,
    /// The commitment of the previous epoch.
    pub previous: Option<ActionHash>,
}

/// A sealed message on the recipient's chain. Private: never gossiped.
#[derive(Clone, PartialEq)]
#[hdk_entry_helper]
pub struct InboxMessage {
    /// Caller provenance recorded by the recipient's own zome.
    pub sender: AgentPubKey,
    pub packet: SealedPacket,
}

/// The owner's copy of a plan. Private, and contains no secret. It lets a client
/// that lost its native state, but not its chain, resume.
#[derive(Clone, PartialEq)]
#[hdk_entry_helper]
pub struct PrivatePlan {
    pub plan_digest: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub manifest: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub plan: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[hdk_entry_types]
#[unit_enum(UnitEntryTypes)]
pub enum EntryTypes {
    EncryptionKeyBinding(EncryptionKeyBinding),
    PlanCommitment(PlanCommitment),
    #[entry_type(visibility = "private")]
    InboxMessage(InboxMessage),
    #[entry_type(visibility = "private")]
    PrivatePlan(PrivatePlan),
}

#[derive(Serialize, Deserialize)]
#[hdk_link_types]
pub enum LinkTypes {
    AgentToKeyBindings,
    AgentToPlanCommitments,
}

fn invalid(message: &str) -> ExternResult<ValidateCallbackResult> {
    Ok(ValidateCallbackResult::Invalid(message.into()))
}

/// Decodes by the action's registered type, not by trying arbitrary bytes.
fn typed_entry(record: &Record) -> ExternResult<Option<EntryTypes>> {
    let (zome_index, entry_index) = match record.action().entry_type() {
        Some(EntryType::App(AppEntryDef {
            zome_index,
            entry_index,
            ..
        })) => (*zome_index, *entry_index),
        _ => return Ok(None),
    };
    let Some(entry) = record.entry().as_option() else {
        return Ok(None);
    };
    EntryTypes::deserialize_from_type(zome_index, entry_index, entry)
}

fn validate_key_binding(
    binding: &EncryptionKeyBinding,
    author: &AgentPubKey,
) -> ExternResult<ValidateCallbackResult> {
    if binding.protocol_version != PROTOCOL_VERSION {
        return invalid("Unsupported protocol version");
    }
    if binding.public_key == [0; 32] {
        return invalid("Encryption key must not be zero");
    }
    let Some(previous) = binding.previous.clone() else {
        return if binding.key_version == 1 {
            Ok(ValidateCallbackResult::Valid)
        } else {
            invalid("A binding with no predecessor must be version 1")
        };
    };
    let record = must_get_valid_record(previous)?;
    if record.action().author() != author {
        return invalid("Only the original author can rotate a key binding");
    }
    match typed_entry(&record)? {
        Some(EntryTypes::EncryptionKeyBinding(old))
            if old.key_version.checked_add(1) == Some(binding.key_version)
                && old.public_key != binding.public_key =>
        {
            Ok(ValidateCallbackResult::Valid)
        }
        _ => invalid("Rotation must advance one version of a key binding to a new key"),
    }
}

fn validate_plan_commitment(
    commitment: &PlanCommitment,
    author: &AgentPubKey,
) -> ExternResult<ValidateCallbackResult> {
    if commitment.protocol_version != PROTOCOL_VERSION {
        return invalid("Unsupported protocol version");
    }
    if commitment.plan_digest == [0; 32] {
        return invalid("Plan digest must not be zero");
    }
    let Some(previous) = commitment.previous.clone() else {
        return if commitment.epoch == 1 {
            Ok(ValidateCallbackResult::Valid)
        } else {
            invalid("A commitment with no predecessor must be epoch 1")
        };
    };
    let record = must_get_valid_record(previous)?;
    if record.action().author() != author {
        return invalid("Only the plan owner can advance a plan commitment");
    }
    match typed_entry(&record)? {
        Some(EntryTypes::PlanCommitment(old))
            if old.epoch.checked_add(1) == Some(commitment.epoch) =>
        {
            Ok(ValidateCallbackResult::Valid)
        }
        _ => invalid("A commitment must advance the previous epoch by one"),
    }
}

fn validate_entry(entry: EntryTypes, author: &AgentPubKey) -> ExternResult<ValidateCallbackResult> {
    match entry {
        EntryTypes::EncryptionKeyBinding(binding) => validate_key_binding(&binding, author),
        EntryTypes::PlanCommitment(commitment) => validate_plan_commitment(&commitment, author),
        // Private entries are seen only by their author, whose own zome wrote
        // them. Peers cannot check contents, so these are local sanity limits.
        EntryTypes::InboxMessage(message) => {
            if message.packet.structurally_valid() {
                Ok(ValidateCallbackResult::Valid)
            } else {
                invalid("Inbox messages must be structurally valid sealed packets")
            }
        }
        EntryTypes::PrivatePlan(plan) => {
            if plan.manifest.len() + plan.plan.len() > MAX_PRIVATE_PLAN_BYTES {
                invalid("Private plan exceeds the size limit")
            } else {
                Ok(ValidateCallbackResult::Valid)
            }
        }
    }
}

fn validate_link(
    action: TypedAction<CreateLinkData>,
    kind: LinkTypes,
) -> ExternResult<ValidateCallbackResult> {
    let Some(base) = action.data.base_address.clone().into_agent_pub_key() else {
        return invalid("Link base must be an agent");
    };
    if &base != action.author() {
        return invalid("An agent can only index its own records");
    }
    let Some(target) = action.data.target_address.clone().into_action_hash() else {
        return invalid("Link target must be an action");
    };
    let record = must_get_valid_record(target)?;
    if record.action().author() != action.author() {
        return invalid("An agent can only index records it authored");
    }
    match (kind, typed_entry(&record)?) {
        (LinkTypes::AgentToKeyBindings, Some(EntryTypes::EncryptionKeyBinding(_)))
        | (LinkTypes::AgentToPlanCommitments, Some(EntryTypes::PlanCommitment(_))) => {
            Ok(ValidateCallbackResult::Valid)
        }
        _ => invalid("Link target has the wrong entry type"),
    }
}

// A capability revocation produces both a `CreateRecord::DeleteEntry` and a
// `Delete` op, which must share one rule. Only the action is fetched, because
// grant contents are private to the grantor.
fn validate_delete(deletion: &TypedAction<DeleteData>) -> ExternResult<ValidateCallbackResult> {
    let original = must_get_action(deletion.deletes_address.clone())?;
    let original = &original.hashed.content;
    if original.author() != deletion.author() {
        return invalid("Only the author of a capability grant can revoke it");
    }
    match &original.data {
        ActionData::Create(create) if matches!(create.entry_type, EntryType::CapGrant) => {
            Ok(ValidateCallbackResult::Valid)
        }
        _ => invalid("Only capability grants can be deleted"),
    }
}

#[hdk_extern]
pub fn validate(op: Op) -> ExternResult<ValidateCallbackResult> {
    match op.flattened::<EntryTypes, LinkTypes>()? {
        FlatOp::CreateEntry(op) => match op {
            OpEntry::CreateEntry { app_entry, action } => {
                validate_entry(app_entry, action.author())
            }
            OpEntry::UpdateEntry { .. } => invalid("Records are immutable"),
            _ => Ok(ValidateCallbackResult::Valid),
        },
        FlatOp::CreateRecord(op) => match op {
            OpRecord::CreateEntry { app_entry, action } => {
                validate_entry(app_entry, action.author())
            }
            OpRecord::UpdateEntry { .. } => invalid("Records are immutable"),
            OpRecord::DeleteEntry { action, .. } => validate_delete(&action),
            OpRecord::CreateLink { link_type, action } => validate_link(action, link_type),
            OpRecord::DeleteLink { .. } => invalid("Index links are append-only"),
            _ => Ok(ValidateCallbackResult::Valid),
        },
        FlatOp::Update(OpUpdate::Entry { .. }) => invalid("Records are immutable"),
        FlatOp::Delete(OpDelete { action }) => validate_delete(&action),
        FlatOp::Link(OpLink::CreateLink { link_type, action }) => validate_link(action, link_type),
        FlatOp::Link(OpLink::DeleteLink { .. }) => invalid("Index links are append-only"),
        _ => Ok(ValidateCallbackResult::Valid),
    }
}
