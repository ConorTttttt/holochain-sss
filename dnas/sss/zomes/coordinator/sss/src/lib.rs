//! Encrypted transport and non-secret coordination.
//!
//! This zome never sees a plaintext share or key. It carries sealed packets
//! between agents, publishes key bindings and plan commitments, and reports what
//! is on the chain. All protocol decisions belong to the native client, which
//! treats the zome as an untrusted mailbox for confidentiality and as a trusted
//! source only of caller provenance on its own conductor.

use std::collections::HashSet;

use hdk::prelude::*;
use sss_integrity::*;
use sss_protocol::api::{
    DeliveryStatus, InboxItem, InboxQuery, KeyBindingRecord, PlanCommitmentRecord,
    PrivatePlanInput, PublishCommitmentInput, RegisterKeyInput, SendSealedInput,
};
use sss_protocol::{ActionId, AgentId, SealedPacket, PROTOCOL_VERSION};

/// Largest number of messages one sender may leave in an inbox. The unrestricted
/// inbound grant means any agent on the network can call `receive_sealed`.
const MAX_INBOX_PER_SENDER: usize = 512;
/// Largest inbox, across all senders.
const MAX_INBOX: usize = 16_384;
const INBOX_GRANT_TAG: &str = "sss-inbox";
/// How many times one `send_sealed` offers a packet to a recipient whose chain
/// keeps moving. Each conflict means another delivery succeeded, so this many
/// senders can arrive together. Beyond that the sender's outbox tries again later.
const MAX_DELIVERY_ATTEMPTS: usize = 8;
/// How a recipient's `HeadMoved` reads by the time it reaches the sender. If this
/// wording ever changes the only loss is a slower retry, through the outbox.
const HEAD_MOVED: &str = "SourceChainError(HeadMoved(";

fn guest(message: impl Into<String>) -> WasmError {
    wasm_error!(WasmErrorInner::Guest(message.into()))
}

fn local_agent() -> ExternResult<AgentPubKey> {
    Ok(agent_info()?.agent_initial_pubkey)
}

fn agent_id(agent: &AgentPubKey) -> ExternResult<AgentId> {
    AgentId::from_slice(agent.get_raw_39()).map_err(|error| guest(error.to_string()))
}

fn action_id(hash: &ActionHash) -> ExternResult<ActionId> {
    ActionId::from_slice(hash.get_raw_39()).map_err(|error| guest(error.to_string()))
}

fn agent_pub_key(id: &AgentId) -> ExternResult<AgentPubKey> {
    AgentPubKey::try_from_raw_39(id.as_bytes().to_vec()).map_err(|error| guest(error.to_string()))
}

fn action_hash(id: &ActionId) -> ExternResult<ActionHash> {
    ActionHash::try_from_raw_39(id.as_bytes().to_vec()).map_err(|error| guest(error.to_string()))
}

/// Opens the one function that remote agents may call.
///
/// The grant is unrestricted so that a first invitation can reach a guardian who
/// has never exchanged a capability secret with the owner. It is safe to expose
/// because `receive_sealed` only stores bounded ciphertext for the native client,
/// which authenticates every message itself.
#[hdk_extern]
pub fn init() -> ExternResult<InitCallbackResult> {
    let functions: HashSet<(ZomeName, FunctionName)> =
        [(zome_info()?.name, "receive_sealed".into())]
            .into_iter()
            .collect();
    create_cap_grant(CapGrant::new_zome_call_grant(
        INBOX_GRANT_TAG.to_string(),
        GrantConstraint::Unrestricted,
        GrantedFunctions::Listed(functions),
    ))?;
    Ok(InitCallbackResult::Pass)
}

#[hdk_extern]
pub fn whoami() -> ExternResult<AgentId> {
    agent_id(&local_agent()?)
}

// ---- Key bindings ----

fn key_binding_record(record: &Record) -> ExternResult<Option<KeyBindingRecord>> {
    let Some(binding) = record
        .entry()
        .to_app_option::<EncryptionKeyBinding>()
        .map_err(|error| guest(error.to_string()))?
    else {
        return Ok(None);
    };
    Ok(Some(KeyBindingRecord {
        action: action_id(record.action_address())?,
        author: agent_id(record.action().author())?,
        public_key: binding.public_key,
        key_version: binding.key_version,
    }))
}

/// Publishes the caller's X25519 public key under its agent signature.
#[hdk_extern]
pub fn register_encryption_key(input: RegisterKeyInput) -> ExternResult<KeyBindingRecord> {
    let previous = input.previous.as_ref().map(action_hash).transpose()?;
    let key_version = match &previous {
        None => 1,
        Some(hash) => {
            let record = get(hash.clone(), GetOptions::default())?
                .ok_or_else(|| guest("Previous key binding is unavailable"))?;
            let old = key_binding_record(&record)?
                .ok_or_else(|| guest("Previous action is not a key binding"))?;
            old.key_version + 1
        }
    };
    let binding = EncryptionKeyBinding {
        protocol_version: PROTOCOL_VERSION,
        public_key: input.public_key,
        key_version,
        previous,
    };
    let action = create_entry(&EntryTypes::EncryptionKeyBinding(binding))?;
    let agent = local_agent()?;
    create_link(
        agent.clone(),
        action.clone(),
        LinkTypes::AgentToKeyBindings,
        (),
    )?;
    Ok(KeyBindingRecord {
        action: action_id(&action)?,
        author: agent_id(&agent)?,
        public_key: input.public_key,
        key_version,
    })
}

/// Lists an agent's key bindings. Authorship is taken from each validated action,
/// and there is deliberately no "latest key" selection: the DHT has no global
/// order, so the caller decides, and pins what it decided.
#[hdk_extern]
pub fn get_encryption_keys(agent: AgentId) -> ExternResult<Vec<KeyBindingRecord>> {
    let base = agent_pub_key(&agent)?;
    let links = get_links(
        LinkQuery::try_new(base.clone(), LinkTypes::AgentToKeyBindings)?,
        GetStrategy::default(),
    )?;
    let mut bindings = Vec::new();
    for link in links {
        let Some(hash) = link.target.into_action_hash() else {
            continue;
        };
        let Some(record) = get(hash, GetOptions::default())? else {
            continue;
        };
        if record.action().author() != &base {
            continue;
        }
        if let Some(binding) = key_binding_record(&record)? {
            bindings.push(binding);
        }
    }
    bindings.sort_by_key(|binding| binding.key_version);
    Ok(bindings)
}

/// Fetches one binding by its pinned action.
#[hdk_extern]
pub fn get_key_binding(action: ActionId) -> ExternResult<Option<KeyBindingRecord>> {
    match get(action_hash(&action)?, GetOptions::default())? {
        Some(record) => key_binding_record(&record),
        None => Ok(None),
    }
}

// ---- Plan commitments ----

fn plan_commitment_record(record: &Record) -> ExternResult<Option<PlanCommitmentRecord>> {
    let Some(commitment) = record
        .entry()
        .to_app_option::<PlanCommitment>()
        .map_err(|error| guest(error.to_string()))?
    else {
        return Ok(None);
    };
    Ok(Some(PlanCommitmentRecord {
        action: action_id(record.action_address())?,
        author: agent_id(record.action().author())?,
        plan_digest: commitment.plan_digest,
        epoch: commitment.epoch,
    }))
}

/// Publishes a signed digest of a plan. Reveals no plan contents.
#[hdk_extern]
pub fn publish_plan_commitment(
    input: PublishCommitmentInput,
) -> ExternResult<PlanCommitmentRecord> {
    let commitment = PlanCommitment {
        protocol_version: PROTOCOL_VERSION,
        plan_digest: input.plan_digest,
        epoch: input.epoch,
        previous: input.previous.as_ref().map(action_hash).transpose()?,
    };
    let action = create_entry(&EntryTypes::PlanCommitment(commitment))?;
    let agent = local_agent()?;
    create_link(
        agent.clone(),
        action.clone(),
        LinkTypes::AgentToPlanCommitments,
        (),
    )?;
    Ok(PlanCommitmentRecord {
        action: action_id(&action)?,
        author: agent_id(&agent)?,
        plan_digest: input.plan_digest,
        epoch: input.epoch,
    })
}

/// Lists an agent's plan commitments.
#[hdk_extern]
pub fn get_plan_commitments(agent: AgentId) -> ExternResult<Vec<PlanCommitmentRecord>> {
    let base = agent_pub_key(&agent)?;
    let links = get_links(
        LinkQuery::try_new(base.clone(), LinkTypes::AgentToPlanCommitments)?,
        GetStrategy::default(),
    )?;
    let mut commitments = Vec::new();
    for link in links {
        let Some(hash) = link.target.into_action_hash() else {
            continue;
        };
        let Some(record) = get(hash, GetOptions::default())? else {
            continue;
        };
        if record.action().author() != &base {
            continue;
        }
        if let Some(commitment) = plan_commitment_record(&record)? {
            commitments.push(commitment);
        }
    }
    commitments.sort_by_key(|commitment| commitment.epoch);
    Ok(commitments)
}

// ---- Private plan backup ----

/// Saves a plan to this agent's private chain.
#[hdk_extern]
pub fn store_private_plan(input: PrivatePlanInput) -> ExternResult<ActionId> {
    let action = create_entry(&EntryTypes::PrivatePlan(PrivatePlan {
        plan_digest: input.plan_digest,
        manifest: input.manifest,
        plan: input.plan,
    }))?;
    action_id(&action)
}

/// Reads plans back from this agent's private chain.
#[hdk_extern]
pub fn get_private_plans() -> ExternResult<Vec<PrivatePlanInput>> {
    let records = query(
        ChainQueryFilter::new()
            .entry_type(EntryType::App(UnitEntryTypes::PrivatePlan.try_into()?))
            .include_entries(true),
    )?;
    let mut plans = Vec::with_capacity(records.len());
    for record in records {
        let Some(plan) = record
            .entry()
            .to_app_option::<PrivatePlan>()
            .map_err(|error| guest(error.to_string()))?
        else {
            continue;
        };
        plans.push(PrivatePlanInput {
            plan_digest: plan.plan_digest,
            manifest: plan.manifest,
            plan: plan.plan,
        });
    }
    Ok(plans)
}

// ---- Sealed transport ----

fn inbox_records() -> ExternResult<Vec<(u32, InboxMessage)>> {
    let records = query(
        ChainQueryFilter::new()
            .entry_type(EntryType::App(UnitEntryTypes::InboxMessage.try_into()?))
            .include_entries(true),
    )?;
    let mut messages = Vec::with_capacity(records.len());
    for record in records {
        let sequence = record.action().action_seq();
        if let Some(message) = record
            .entry()
            .to_app_option::<InboxMessage>()
            .map_err(|error| guest(error.to_string()))?
        {
            messages.push((sequence, message));
        }
    }
    Ok(messages)
}

/// Sends a sealed packet directly to `recipient`, who must be online.
#[hdk_extern]
pub fn send_sealed(input: SendSealedInput) -> ExternResult<DeliveryStatus> {
    if !input.packet.structurally_valid() {
        return Err(guest("Refusing to send a structurally invalid packet"));
    }
    let recipient = agent_pub_key(&input.recipient)?;
    for _ in 0..MAX_DELIVERY_ATTEMPTS {
        let response = call_remote(
            recipient.clone(),
            zome_info()?.name,
            "receive_sealed".into(),
            None,
            input.packet.clone(),
        )?;
        return match response {
            ZomeCallResponse::Ok(io) => io.decode().map_err(|error| guest(error.to_string())),
            // Nothing was stored. See `receive_sealed`.
            ZomeCallResponse::NetworkError(error) if error.contains(HEAD_MOVED) => continue,
            // Avoid `Debug` on the whole response: some variants can carry a cap secret.
            ZomeCallResponse::Unauthorized(..) => {
                Err(guest("Delivery refused: capability rejected"))
            }
            ZomeCallResponse::AuthenticationFailed(..) => {
                Err(guest("Delivery refused: call signature not authenticated"))
            }
            ZomeCallResponse::NetworkError(error) => Err(guest(format!(
                "Delivery failed: {}",
                error.chars().take(300).collect::<String>()
            ))),
            ZomeCallResponse::CountersigningSession(_) => {
                Err(guest("Delivery failed: countersigning session in progress"))
            }
        };
    }
    Err(guest("Delivery failed: the recipient's chain kept moving"))
}

/// Stores a sealed packet from a remote agent on this agent's private chain.
///
/// The sender is `call_info().provenance`, which the conductor authenticated. It
/// is recorded here, by the recipient, so the sender cannot claim another name.
#[hdk_extern]
pub fn receive_sealed(packet: SealedPacket) -> ExternResult<DeliveryStatus> {
    let sender = call_info()?.provenance;
    if sender == local_agent()? {
        return Err(guest("An agent cannot send to itself"));
    }
    if !packet.structurally_valid() {
        return Err(guest("Not a structurally valid sealed packet"));
    }
    let inbox = inbox_records()?;
    if inbox.iter().any(|(_, message)| message.packet == packet) {
        return Ok(DeliveryStatus::AlreadyStored);
    }
    if inbox.len() >= MAX_INBOX {
        return Err(guest("Inbox is full"));
    }
    let from_sender = inbox
        .iter()
        .filter(|(_, message)| message.sender == sender)
        .count();
    if from_sender >= MAX_INBOX_PER_SENDER {
        return Err(guest("Sender has reached its inbox quota"));
    }
    // Strict ordering: the checks above read the chain as it stood when this call
    // began, and the write commits only if the chain has not moved since, so two
    // calls cannot both pass on the same state. Relaxed ordering would rebase the
    // write onto a chain these checks never saw. The loser stores nothing and its
    // conductor returns `HeadMoved`, too late to retry here: same-cell calls share
    // this call's workspace, so `send_sealed` repeats the whole call instead.
    let entry = EntryTypes::InboxMessage(InboxMessage { sender, packet });
    let ScopedEntryDefIndex {
        zome_index,
        zome_type,
    } = (&entry).try_into()?;
    create(CreateInput::new(
        EntryDefLocation::app(zome_index, zome_type),
        EntryVisibility::from(&entry),
        entry.try_into()?,
        ChainTopOrdering::Strict,
    ))?;
    Ok(DeliveryStatus::Stored)
}

/// Returns received messages after a chain position, oldest first.
#[hdk_extern]
pub fn get_inbox(input: InboxQuery) -> ExternResult<Vec<InboxItem>> {
    let mut messages = inbox_records()?;
    messages.retain(|(sequence, _)| *sequence > input.after_seq);
    messages.sort_by_key(|(sequence, _)| *sequence);
    messages
        .into_iter()
        .take(input.limit as usize)
        .map(|(action_seq, message)| {
            Ok(InboxItem {
                action_seq,
                sender: agent_id(&message.sender)?,
                packet: message.packet,
            })
        })
        .collect()
}
