//! The owner, guardian and requester state machines.
//!
//! An [`Engine`] performs no I/O. Each operation commits its state change in one
//! store transaction, and anything to be sent goes into an encrypted outbox in
//! that same transaction, so a crash cannot leave a message half-sent or a state
//! change unrecorded. A driver sends [`Engine::pending_outbound`] and feeds
//! received messages to [`Engine::handle_inbound`].
//!
//! # Enrolment and recovery are deliberately asymmetric
//!
//! Enrolment waits for the manifest's `required_acceptances`, since a share is
//! worthless to a guardian who never agreed to hold it. Recovery waits for
//! nothing but `threshold` valid shares: no step of it involves all guardians.
//!
//! # Trust in a received message
//!
//! A packet is opened only under a key with an author-signed binding from the
//! sender, as authenticated by the conductor. Roster members must additionally
//! use exactly the key pinned in the manifest. The decrypted context must then
//! agree with the delivery. Every other field is untrusted.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sss_core::{split_secret, PlanParams, RecoveryPlan, SecretShare, SssError};
use sss_protocol::api::KeyBindingRecord;
use sss_protocol::{
    decode_digest, ActionId, AgentId, GuardianCandidate, MessageContext, MessageKind, PlanManifest,
    RecoveryRequestBody, SealedPacket, ShareDeliveryBody, MAX_CLOCK_SKEW_MS, MAX_REQUEST_TTL_MS,
    PROTOCOL_VERSION,
};
use zeroize::Zeroizing;

use crate::channel::{validate_public_key, ChannelKey};
use crate::error::Disposition;
use crate::store::{MessageSlot, SecureStore, Tx};
use crate::{Error, Result};

const IDENTITY: &str = "identity";
const OWNER_PLANS: &str = "owner-plans";
const GUARDIAN_PLANS: &str = "guardian-plans";
const KNOWN_PLANS: &str = "known-plans";
const REQUESTS: &str = "requests";
const OUTBOX: &str = "outbox";
const INBOX_CURSOR: &str = "inbox-cursor";
const INBOX_SETTLED: &str = "inbox-settled";
const INBOX_HELD: &str = "inbox-held";
const OUTBOX_COUNTER: &str = "outbox-counter";
const REQUEST_ID_NONE: [u8; 32] = [0; 32];
/// Sealed packets awaiting delivery are retained for this long by default.
const DEFAULT_OUTBOX_TTL_MS: u64 = MAX_REQUEST_TTL_MS;
/// Bound on queued packets, so a stalled network cannot grow the store forever.
const DEFAULT_MAX_OUTBOX: usize = 4096;
/// A held message is given up only after this long and [`MAX_HOLD_ATTEMPTS`]
/// retries, whichever comes later, so that a node left switched off for a week
/// does not discard what is waiting for it. Without a limit, any agent could hold
/// its messages here for good by sealing them under a key it never publishes.
const MAX_HOLD_MS: u64 = MAX_REQUEST_TTL_MS;
const MAX_HOLD_ATTEMPTS: u32 = 64;

/// A plan and epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PlanRef {
    /// Plan identifier.
    pub plan_id: [u8; 32],
    /// Epoch.
    pub epoch: u64,
}

/// Parameters for [`Engine::create_recovery_plan`].
pub struct PlanOptions {
    /// Guardians, with keys resolved from author-signed bindings.
    pub guardians: Vec<GuardianCandidate>,
    /// Number of shares needed to reconstruct.
    pub threshold: u16,
    /// Acceptances needed before distribution. Defaults to every guardian.
    pub required_acceptances: Option<u16>,
    /// Agents allowed to request recovery. Defaults to the owner alone.
    pub requesters: Option<Vec<AgentId>>,
}

/// Enrolment progress of a plan, as seen by its owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanStatus {
    /// The plan.
    pub plan: PlanRef,
    /// Shares needed to reconstruct.
    pub threshold: u16,
    /// Guardians on the roster.
    pub guardian_count: u16,
    /// The enrolment policy.
    pub required_acceptances: u16,
    /// Guardians who accepted.
    pub accepted: Vec<AgentId>,
    /// Guardians who declined.
    pub declined: Vec<AgentId>,
    /// Guardians who confirmed persisting their share.
    pub acknowledged: Vec<AgentId>,
    /// Digest of the sealed plan, once shares have been generated.
    pub plan_digest: Option<[u8; 32]>,
}

/// A recovery request awaiting a guardian's decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingApproval {
    /// Request identifier.
    pub request_id: [u8; 32],
    /// The plan.
    pub plan: PlanRef,
    /// Agent asking for the share.
    pub requester: AgentId,
    /// When the request lapses.
    pub expires_at_ms: u64,
    /// True if the requester's key differs from the key seen at enrolment.
    /// Legitimate after a device change, but a human should look twice: it is
    /// also what an attacker with a stolen agent key would produce.
    pub requester_key_changed: bool,
}

/// Progress of a recovery in this process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryStatus {
    /// Request identifier.
    pub request_id: [u8; 32],
    /// Valid shares collected.
    pub collected: u16,
    /// Shares required.
    pub threshold: u16,
    /// Guardians who refused.
    pub declined: Vec<AgentId>,
    /// Guardians whose responses failed verification.
    pub rejected: Vec<AgentId>,
}

impl RecoveryStatus {
    /// True once [`Engine::complete_recovery`] can succeed.
    pub fn ready(&self) -> bool {
        self.collected >= self.threshold
    }
}

/// A sealed packet awaiting delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outbound {
    /// Queue position, passed to [`Engine::mark_delivered`].
    pub id: u64,
    /// Receiving agent.
    pub recipient: AgentId,
    /// Sealed payload.
    pub packet: SealedPacket,
}

/// A received packet with its authenticated delivery metadata.
pub struct Inbound {
    /// Sender as authenticated by the conductor.
    pub sender: AgentId,
    /// The packet.
    pub packet: SealedPacket,
    /// A binding fetched for `(sender, packet.sender_key)`, or `None` if the DHT
    /// has not yielded one yet.
    pub sender_binding: Option<KeyBindingRecord>,
}

/// Progress through the inbox, from [`Engine::begin_inbox`].
///
/// Inbox messages have chain positions. Every position up to the cursor is
/// finished, and the cursor never passes a message that is not: one still held
/// keeps it back, while later messages are recorded as settled one by one so that
/// they are not handled twice. A process that dies mid-pass redoes at most the
/// message it was on, which the replay ledger makes harmless.
pub struct InboxPass {
    cursor: u64,
    settled: BTreeSet<u64>,
    held: BTreeMap<u64, HeldMessage>,
}

impl InboxPass {
    /// The position after which the inbox must be read.
    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    /// True if the message at `sequence` needs no further handling.
    pub fn is_settled(&self, sequence: u64) -> bool {
        sequence <= self.cursor || self.settled.contains(&sequence)
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct HeldMessage {
    first_held_ms: u64,
    attempts: u32,
}

/// The outcome of [`Engine::process_inbox`].
#[derive(Debug)]
pub enum InboxOutcome {
    /// The message took effect, durably, and is finished.
    Applied(Event),
    /// The message is invalid and is finished.
    Rejected(Error),
    /// The message is kept for a later pass. Later messages may proceed.
    Held(Error),
    /// The message was held for as long as the policy allows and is finished,
    /// without having taken effect. See [`MAX_HOLD_MS`].
    Abandoned(Error),
    /// This node cannot process messages at present. The message is untouched.
    /// End the pass: a later message might depend on this one.
    Stopped(Error),
}

/// What a received message caused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// This agent was invited to guard a plan.
    GuardianInvited {
        /// The plan.
        plan: PlanRef,
        /// Inviting owner.
        owner: AgentId,
    },
    /// A guardian accepted.
    GuardianAccepted {
        /// The plan.
        plan: PlanRef,
        /// The guardian.
        guardian: AgentId,
    },
    /// A guardian declined.
    GuardianDeclined {
        /// The plan.
        plan: PlanRef,
        /// The guardian.
        guardian: AgentId,
    },
    /// This guardian persisted its share.
    ShareStored {
        /// The plan.
        plan: PlanRef,
        /// The assigned index.
        share_index: u16,
    },
    /// A guardian confirmed persisting its share.
    ShareAcknowledged {
        /// The plan.
        plan: PlanRef,
        /// The guardian.
        guardian: AgentId,
    },
    /// A recovery request needs this guardian's decision.
    RecoveryRequested(PendingApproval),
    /// A guardian's share was verified and collected.
    RecoveryShareAccepted {
        /// Request identifier.
        request_id: [u8; 32],
        /// The guardian.
        guardian: AgentId,
        /// Shares collected so far.
        collected: u16,
    },
    /// A guardian's response failed verification. Nothing was collected.
    RecoveryShareRejected {
        /// Request identifier.
        request_id: [u8; 32],
        /// The guardian.
        guardian: AgentId,
        /// Why.
        reason: SssError,
    },
    /// A guardian refused the request.
    RecoveryDeclined {
        /// Request identifier.
        request_id: [u8; 32],
        /// The guardian.
        guardian: AgentId,
    },
    /// The message was an exact redelivery. Nothing happened.
    Duplicate,
}

#[derive(Serialize, Deserialize)]
struct OwnerPlan {
    manifest: Vec<u8>,
    plan: Option<Vec<u8>>,
    invited: bool,
    accepted: BTreeSet<AgentId>,
    declined: BTreeSet<AgentId>,
    acknowledged: BTreeSet<AgentId>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum GuardianStatus {
    Invited,
    Accepted,
    Declined,
    Holding,
}

#[derive(Serialize, Deserialize)]
struct GuardianPlan {
    manifest: Vec<u8>,
    owner_key: [u8; 32],
    status: GuardianStatus,
    plan_digest: Option<[u8; 32]>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum RequestStatus {
    Pending,
    Approved,
    Declined,
}

#[derive(Serialize, Deserialize)]
struct StoredRequest {
    plan_id: [u8; 32],
    epoch: u64,
    requester: AgentId,
    body: Vec<u8>,
    requester_key_changed: bool,
    status: RequestStatus,
}

#[derive(Serialize, Deserialize)]
struct KnownPlan {
    manifest: Vec<u8>,
    plan: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct QueuedPacket {
    recipient: AgentId,
    packet: SealedPacket,
    expires_at_ms: u64,
}

/// A recovery in progress.
///
/// Held only in memory: the destination key is deliberately not persisted, so a
/// crash abandons the recovery and a new request gets a fresh channel. Shares
/// collected here are zeroized when the session is dropped.
struct RecoverySession {
    request_id: [u8; 32],
    plan: RecoveryPlan,
    manifest: PlanManifest,
    destination: ChannelKey,
    expires_at_ms: u64,
    shares: BTreeMap<u16, SecretShare>,
    declined: BTreeSet<AgentId>,
    rejected: BTreeSet<AgentId>,
}

/// See the module documentation.
pub struct Engine {
    store: SecureStore,
    agent: AgentId,
    channel: ChannelKey,
    sessions: HashMap<[u8; 32], RecoverySession>,
    max_outbox: usize,
}

fn plan_key(plan_id: &[u8; 32], epoch: u64) -> [u8; 40] {
    let mut key = [0u8; 40];
    key[..32].copy_from_slice(plan_id);
    key[32..].copy_from_slice(&epoch.to_be_bytes());
    key
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| Error::StateEncoding)
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|_| Error::StateEncoding)
}

fn get<T: DeserializeOwned>(tx: &Tx<'_>, namespace: &str, id: &[u8]) -> Result<Option<T>> {
    tx.get_record(namespace, id)?
        .map(|bytes| decode(&bytes))
        .transpose()
}

fn put<T: Serialize>(tx: &Tx<'_>, namespace: &str, id: &[u8], value: &T) -> Result<()> {
    tx.put_record(namespace, id, &encode(value)?)
}

/// The record with the highest epoch for a plan.
fn latest<T: DeserializeOwned>(
    tx: &Tx<'_>,
    namespace: &str,
    plan_id: &[u8; 32],
) -> Result<Option<(u64, T)>> {
    let mut best = None;
    for (id, value) in tx.list_records(namespace)? {
        if id.len() == 40 && id[..32] == plan_id[..] {
            let mut epoch = [0u8; 8];
            epoch.copy_from_slice(&id[32..]);
            let epoch = u64::from_be_bytes(epoch);
            if best.as_ref().is_none_or(|(known, _)| epoch > *known) {
                best = Some((epoch, decode(&value)?));
            }
        }
    }
    Ok(best)
}

fn packet_digest(packet: &SealedPacket) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"holochain-sss/v1/packet-digest\0");
    hash.update(packet.nonce);
    hash.update(&packet.ciphertext);
    hash.finalize().into()
}

fn inbox_sequence(id: &[u8]) -> Result<u64> {
    id.try_into()
        .map(u64::from_be_bytes)
        .map_err(|_| Error::StoreCorrupted)
}

fn random_id() -> [u8; 32] {
    sss_core::generate_plan_id()
}

/// Everything needed to seal one message.
struct Seal<'a> {
    agent: &'a AgentId,
    channel: &'a ChannelKey,
    kind: MessageKind,
    plan: PlanRef,
    request_id: [u8; 32],
    recipient: &'a AgentId,
    recipient_key: &'a [u8; 32],
    expires_at_ms: u64,
    max_outbox: usize,
}

impl Seal<'_> {
    /// Seals `payload` and queues it. `next_sequence` runs in the caller's
    /// transaction, so a rolled-back message does not consume a sequence number.
    fn queue(&self, tx: &Tx<'_>, payload: &[u8]) -> Result<()> {
        let context = MessageContext {
            protocol_version: PROTOCOL_VERSION,
            kind: self.kind,
            plan_id: self.plan.plan_id,
            epoch: self.plan.epoch,
            sequence: tx.next_sequence(&self.plan.plan_id, self.recipient)?,
            request_id: self.request_id,
            sender: self.agent.clone(),
            recipient: self.recipient.clone(),
        };
        let packet = self.channel.seal(&context, payload, self.recipient_key)?;
        if tx.list_records(OUTBOX)?.len() >= self.max_outbox {
            return Err(Error::OutboxFull);
        }
        let id = tx.counter(OUTBOX_COUNTER)? + 1;
        tx.set_counter(OUTBOX_COUNTER, id)?;
        put(
            tx,
            OUTBOX,
            &id.to_be_bytes(),
            &QueuedPacket {
                recipient: self.recipient.clone(),
                packet,
                expires_at_ms: self.expires_at_ms,
            },
        )
    }
}

impl Engine {
    /// Opens the engine for `agent`, creating its channel key on first use.
    ///
    /// The channel key is stored encrypted under the store's master key and never
    /// leaves this process.
    ///
    /// A store belongs to one agent: opening it for another is refused, because
    /// its replay ledger and shares would then be applied to the wrong identity.
    pub fn open(mut store: SecureStore, agent: AgentId) -> Result<Self> {
        let channel = store.transaction(|tx| {
            match tx.get_record(IDENTITY, b"agent")? {
                Some(owner) if owner.as_slice() != agent.as_bytes() => {
                    return Err(Error::WrongState("store belongs to a different agent"));
                }
                Some(_) => {}
                None => tx.put_record(IDENTITY, b"agent", agent.as_bytes())?,
            }
            match tx.get_record(IDENTITY, b"channel-key")? {
                Some(bytes) => {
                    let secret: &[u8; 32] = bytes
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::StoreCorrupted)?;
                    ChannelKey::from_secret_bytes(secret)
                }
                None => {
                    let key = ChannelKey::generate();
                    tx.put_record(IDENTITY, b"channel-key", key.to_secret_bytes().as_slice())?;
                    Ok(key)
                }
            }
        })?;
        Ok(Self {
            store,
            agent,
            channel,
            sessions: HashMap::new(),
            max_outbox: DEFAULT_MAX_OUTBOX,
        })
    }

    /// Bounds the packets awaiting delivery. Queueing beyond this fails with
    /// [`Error::OutboxFull`], so a stalled network cannot grow the store forever.
    pub fn set_outbox_limit(&mut self, limit: usize) {
        self.max_outbox = limit;
    }

    /// This agent's identity.
    pub fn agent(&self) -> &AgentId {
        &self.agent
    }

    /// The X25519 public key to publish in a key binding.
    pub fn encryption_key(&self) -> [u8; 32] {
        self.channel.public_key()
    }

    /// Records the action that published this agent's key.
    pub fn set_key_binding(&mut self, binding: &ActionId) -> Result<()> {
        self.store
            .transaction(|tx| tx.put_record(IDENTITY, b"key-binding", binding.as_bytes()))
    }

    /// The action that published this agent's key, if any.
    pub fn key_binding(&mut self) -> Result<Option<ActionId>> {
        self.store.transaction(|tx| {
            tx.get_record(IDENTITY, b"key-binding")?
                .map(|bytes| ActionId::from_slice(&bytes).map_err(Error::from))
                .transpose()
        })
    }

    /// The chain position up to which the inbox has been handled.
    pub fn inbox_cursor(&mut self) -> Result<u64> {
        self.store.transaction(|tx| tx.counter(INBOX_CURSOR))
    }

    /// Moves the inbox cursor, for instance back to have messages read again.
    pub fn set_inbox_cursor(&mut self, cursor: u64) -> Result<()> {
        self.store
            .transaction(|tx| tx.set_counter(INBOX_CURSOR, cursor))
    }

    /// Starts a pass over the inbox. Read messages after [`InboxPass::cursor`],
    /// oldest first, give each one not yet settled to [`Engine::process_inbox`],
    /// and end with [`Engine::finish_inbox`].
    pub fn begin_inbox(&mut self) -> Result<InboxPass> {
        self.store.transaction(|tx| {
            let mut settled = BTreeSet::new();
            for (id, _) in tx.list_records(INBOX_SETTLED)? {
                settled.insert(inbox_sequence(&id)?);
            }
            let mut held = BTreeMap::new();
            for (id, value) in tx.list_records(INBOX_HELD)? {
                held.insert(inbox_sequence(&id)?, decode(&value)?);
            }
            Ok(InboxPass {
                cursor: tx.counter(INBOX_CURSOR)?,
                settled,
                held,
            })
        })
    }

    /// Handles the inbox message at chain position `sequence`, and records what
    /// became of it. See [`Error::disposition`] for how failures are treated.
    pub fn process_inbox(
        &mut self,
        pass: &mut InboxPass,
        sequence: u64,
        inbound: Inbound,
        now_ms: u64,
    ) -> Result<InboxOutcome> {
        let error = match self.handle_inbound(inbound, now_ms) {
            Ok(event) => {
                self.settle_inbox(pass, sequence)?;
                return Ok(InboxOutcome::Applied(event));
            }
            Err(error) => error,
        };
        let hold = match error.disposition() {
            Disposition::Stop => return Ok(InboxOutcome::Stopped(error)),
            Disposition::Reject => false,
            Disposition::Reorder => pass.held.range(..sequence).next().is_some(),
            Disposition::Hold => true,
        };
        if !hold {
            self.settle_inbox(pass, sequence)?;
            return Ok(InboxOutcome::Rejected(error));
        }
        let mut held = pass.held.get(&sequence).copied().unwrap_or(HeldMessage {
            first_held_ms: now_ms,
            attempts: 0,
        });
        held.attempts = held.attempts.saturating_add(1);
        if held.attempts >= MAX_HOLD_ATTEMPTS
            && now_ms.saturating_sub(held.first_held_ms) >= MAX_HOLD_MS
        {
            self.settle_inbox(pass, sequence)?;
            return Ok(InboxOutcome::Abandoned(error));
        }
        self.store
            .transaction(|tx| put(tx, INBOX_HELD, &sequence.to_be_bytes(), &held))?;
        pass.held.insert(sequence, held);
        Ok(InboxOutcome::Held(error))
    }

    fn settle_inbox(&mut self, pass: &mut InboxPass, sequence: u64) -> Result<()> {
        let id = sequence.to_be_bytes();
        self.store.transaction(|tx| {
            tx.delete_record(INBOX_HELD, &id)?;
            tx.put_record(INBOX_SETTLED, &id, &[])
        })?;
        pass.held.remove(&sequence);
        pass.settled.insert(sequence);
        Ok(())
    }

    /// Moves the cursor up to the first message not finished.
    pub fn finish_inbox(&mut self, pass: InboxPass) -> Result<()> {
        let highest = pass.settled.last().copied().unwrap_or(pass.cursor);
        let cursor = pass
            .held
            .keys()
            .next()
            .map_or(highest, |first| first.saturating_sub(1))
            .max(pass.cursor);
        self.store.transaction(|tx| {
            for sequence in pass.settled.range(..=cursor) {
                tx.delete_record(INBOX_SETTLED, &sequence.to_be_bytes())?;
            }
            tx.set_counter(INBOX_CURSOR, cursor)
        })
    }

    /// Queued packets in send order. Expired packets are discarded first.
    pub fn pending_outbound(&mut self, now_ms: u64) -> Result<Vec<Outbound>> {
        self.store.transaction(|tx| {
            let mut pending = Vec::new();
            for (id, value) in tx.list_records(OUTBOX)? {
                let queued: QueuedPacket = decode(&value)?;
                if queued.expires_at_ms <= now_ms {
                    tx.delete_record(OUTBOX, &id)?;
                    continue;
                }
                let position: [u8; 8] = id
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::StoreCorrupted)?;
                pending.push(Outbound {
                    id: u64::from_be_bytes(position),
                    recipient: queued.recipient,
                    packet: queued.packet,
                });
            }
            Ok(pending)
        })
    }

    /// Removes a packet that the recipient's conductor has acknowledged.
    pub fn mark_delivered(&mut self, id: u64) -> Result<()> {
        self.store
            .transaction(|tx| tx.delete_record(OUTBOX, &id.to_be_bytes()))
    }

    // ---- Owner ----

    /// Creates a plan at epoch 1. Touches no secret: shares are generated later,
    /// once enrolment has succeeded.
    pub fn create_recovery_plan(&mut self, options: PlanOptions) -> Result<PlanRef> {
        self.create_epoch(random_id(), 1, options)
    }

    /// Creates the next epoch of an existing plan, for share replacement or a
    /// roster change. Run the same enrolment and distribution as for a new plan.
    ///
    /// Old shares stay valid for the old polynomial, so replacing a compromised
    /// guardian's share without changing the secret revokes nothing: distribute
    /// a new secret, or re-encrypt what it protects, if that matters.
    pub fn create_next_epoch(
        &mut self,
        plan_id: [u8; 32],
        options: PlanOptions,
    ) -> Result<PlanRef> {
        let epoch = self.store.transaction(|tx| {
            latest::<OwnerPlan>(tx, OWNER_PLANS, &plan_id)?
                .map(|(epoch, _)| epoch + 1)
                .ok_or(Error::UnknownPlan)
        })?;
        self.create_epoch(plan_id, epoch, options)
    }

    fn create_epoch(
        &mut self,
        plan_id: [u8; 32],
        epoch: u64,
        options: PlanOptions,
    ) -> Result<PlanRef> {
        for (_, key, _) in &options.guardians {
            validate_public_key(key)?;
        }
        let required = options
            .required_acceptances
            .unwrap_or(options.guardians.len() as u16);
        let requesters = options
            .requesters
            .unwrap_or_else(|| vec![self.agent.clone()]);
        let manifest = PlanManifest::new(
            plan_id,
            epoch,
            self.agent.clone(),
            requesters,
            options.threshold,
            required,
            options.guardians,
        )?;
        let state = OwnerPlan {
            manifest: manifest.to_bytes(),
            plan: None,
            invited: false,
            accepted: BTreeSet::new(),
            declined: BTreeSet::new(),
            acknowledged: BTreeSet::new(),
        };
        self.store
            .transaction(|tx| put(tx, OWNER_PLANS, &plan_key(&plan_id, epoch), &state))?;
        Ok(PlanRef { plan_id, epoch })
    }

    /// Queues an invitation to every guardian.
    pub fn invite_guardians(&mut self, plan: PlanRef, now_ms: u64) -> Result<()> {
        let Self {
            store,
            agent,
            channel,
            max_outbox,
            ..
        } = self;
        store.transaction(|tx| {
            let key = plan_key(&plan.plan_id, plan.epoch);
            let mut state: OwnerPlan = get(tx, OWNER_PLANS, &key)?.ok_or(Error::UnknownPlan)?;
            if state.invited {
                return Err(Error::WrongState("guardians were already invited"));
            }
            let manifest = PlanManifest::from_bytes(&state.manifest)?;
            for guardian in &manifest.guardians {
                Seal {
                    agent,
                    channel,
                    kind: MessageKind::Invite,
                    plan,
                    request_id: REQUEST_ID_NONE,
                    recipient: &guardian.agent,
                    recipient_key: &guardian.encryption_key,
                    expires_at_ms: now_ms + DEFAULT_OUTBOX_TTL_MS,
                    max_outbox: *max_outbox,
                }
                .queue(tx, &state.manifest)?;
            }
            state.invited = true;
            put(tx, OWNER_PLANS, &key, &state)
        })
    }

    /// Enrolment progress.
    pub fn get_recovery_plan_status(&mut self, plan: PlanRef) -> Result<PlanStatus> {
        self.store.transaction(|tx| {
            let state: OwnerPlan = get(tx, OWNER_PLANS, &plan_key(&plan.plan_id, plan.epoch))?
                .ok_or(Error::UnknownPlan)?;
            let manifest = PlanManifest::from_bytes(&state.manifest)?;
            let plan_digest = state
                .plan
                .as_deref()
                .map(RecoveryPlan::from_bytes)
                .transpose()?
                .map(|sealed| sealed.digest());
            Ok(PlanStatus {
                plan,
                threshold: manifest.threshold,
                guardian_count: manifest.guardians.len() as u16,
                required_acceptances: manifest.required_acceptances,
                accepted: state.accepted.into_iter().collect(),
                declined: state.declined.into_iter().collect(),
                acknowledged: state.acknowledged.into_iter().collect(),
                plan_digest,
            })
        })
    }

    /// Splits `secret` and queues a sealed share to each accepting guardian.
    ///
    /// Fails unless the enrolment policy is met. Shares are not retained: those
    /// for guardians who did not accept are erased here, and each delivered
    /// share survives only as ciphertext in the outbox. Returns the plan digest,
    /// which the driver must publish as a commitment: recovery refuses a plan
    /// without one.
    pub fn distribute_shares(
        &mut self,
        plan: PlanRef,
        secret: &[u8],
        now_ms: u64,
    ) -> Result<[u8; 32]> {
        let Self {
            store,
            agent,
            channel,
            max_outbox,
            ..
        } = self;
        store.transaction(|tx| {
            let key = plan_key(&plan.plan_id, plan.epoch);
            let mut state: OwnerPlan = get(tx, OWNER_PLANS, &key)?.ok_or(Error::UnknownPlan)?;
            if state.plan.is_some() {
                return Err(Error::WrongState("shares were already distributed"));
            }
            let manifest = PlanManifest::from_bytes(&state.manifest)?;
            let required = usize::from(manifest.required_acceptances);
            if state.accepted.len() < required {
                return Err(Error::EnrolmentIncomplete {
                    accepted: state.accepted.len(),
                    required,
                });
            }
            let output = split_secret(
                secret,
                &PlanParams {
                    plan_id: plan.plan_id,
                    epoch: plan.epoch,
                    threshold: manifest.threshold,
                    share_count: manifest.guardians.len() as u16,
                    context: manifest.digest(),
                },
            )?;
            let plan_bytes = output.plan.to_bytes();
            for (guardian, share) in manifest.guardians.iter().zip(&output.shares) {
                if !state.accepted.contains(&guardian.agent) {
                    continue;
                }
                let share_bytes = share.to_bytes();
                let body = ShareDeliveryBody {
                    manifest: &state.manifest,
                    plan: &plan_bytes,
                    share: &share_bytes,
                };
                let mut payload = Zeroizing::new(Vec::with_capacity(body.encoded_len()));
                body.encode_into(&mut payload);
                Seal {
                    agent,
                    channel,
                    kind: MessageKind::ShareDelivery,
                    plan,
                    request_id: REQUEST_ID_NONE,
                    recipient: &guardian.agent,
                    recipient_key: &guardian.encryption_key,
                    expires_at_ms: now_ms + DEFAULT_OUTBOX_TTL_MS,
                    max_outbox: *max_outbox,
                }
                .queue(tx, &payload)?;
            }
            put(
                tx,
                KNOWN_PLANS,
                &key,
                &KnownPlan {
                    manifest: state.manifest.clone(),
                    plan: plan_bytes.clone(),
                },
            )?;
            state.plan = Some(plan_bytes);
            put(tx, OWNER_PLANS, &key, &state)?;
            Ok(output.plan.digest())
        })
    }

    /// The manifest and sealed plan, for backup through a private channel.
    pub fn export_plan(&mut self, plan: PlanRef) -> Result<(Vec<u8>, Vec<u8>)> {
        self.store.transaction(|tx| {
            let known: KnownPlan = get(tx, KNOWN_PLANS, &plan_key(&plan.plan_id, plan.epoch))?
                .ok_or(Error::UnknownPlan)?;
            Ok((known.manifest, known.plan))
        })
    }

    // ---- Guardian ----

    /// Accepts an invitation. Call only on a human's decision.
    pub fn accept_guardian_role(&mut self, plan: PlanRef, now_ms: u64) -> Result<()> {
        self.answer_invitation(plan, now_ms, GuardianStatus::Accepted, MessageKind::Accept)
    }

    /// Declines an invitation.
    pub fn decline_guardian_role(&mut self, plan: PlanRef, now_ms: u64) -> Result<()> {
        self.answer_invitation(plan, now_ms, GuardianStatus::Declined, MessageKind::Decline)
    }

    fn answer_invitation(
        &mut self,
        plan: PlanRef,
        now_ms: u64,
        status: GuardianStatus,
        kind: MessageKind,
    ) -> Result<()> {
        let Self {
            store,
            agent,
            channel,
            max_outbox,
            ..
        } = self;
        store.transaction(|tx| {
            let key = plan_key(&plan.plan_id, plan.epoch);
            let mut state: GuardianPlan =
                get(tx, GUARDIAN_PLANS, &key)?.ok_or(Error::UnknownPlan)?;
            if state.status != GuardianStatus::Invited {
                return Err(Error::WrongState("invitation was already answered"));
            }
            let manifest = PlanManifest::from_bytes(&state.manifest)?;
            Seal {
                agent,
                channel,
                kind,
                plan,
                request_id: REQUEST_ID_NONE,
                recipient: &manifest.owner,
                recipient_key: &state.owner_key,
                expires_at_ms: now_ms + DEFAULT_OUTBOX_TTL_MS,
                max_outbox: *max_outbox,
            }
            .queue(tx, &manifest.digest())?;
            state.status = status;
            put(tx, GUARDIAN_PLANS, &key, &state)
        })
    }

    /// Requests awaiting this guardian's decision. Expired requests are omitted.
    pub fn pending_approvals(&mut self, now_ms: u64) -> Result<Vec<PendingApproval>> {
        self.store.transaction(|tx| {
            let mut pending = Vec::new();
            for (id, value) in tx.list_records(REQUESTS)? {
                let request: StoredRequest = decode(&value)?;
                let body = RecoveryRequestBody::from_bytes(&request.body)?;
                if request.status == RequestStatus::Pending && body.expires_at_ms > now_ms {
                    let request_id = id
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::StoreCorrupted)?;
                    pending.push(approval_view(request_id, &request, &body));
                }
            }
            Ok(pending)
        })
    }

    /// Releases this guardian's share to the request's destination key.
    ///
    /// This is the human decision point: the mathematics cannot tell a legitimate
    /// request from a persuasive one. Each request is answered at most once.
    pub fn approve_recovery_request(&mut self, request_id: [u8; 32], now_ms: u64) -> Result<()> {
        let Self {
            store,
            agent,
            channel,
            max_outbox,
            ..
        } = self;
        store.transaction(|tx| {
            let mut request: StoredRequest =
                get(tx, REQUESTS, &request_id)?.ok_or(Error::UnknownRequest)?;
            if request.status != RequestStatus::Pending {
                return Err(Error::AlreadyAnswered);
            }
            let body = RecoveryRequestBody::from_bytes(&request.body)?;
            if body.expires_at_ms <= now_ms {
                return Err(Error::RequestExpired);
            }
            let share = tx
                .get_share(&request.plan_id, request.epoch, agent)?
                .ok_or(Error::Sss(SssError::IncorrectEpoch))?;
            Seal {
                agent,
                channel,
                kind: MessageKind::RecoveryResponse,
                plan: PlanRef {
                    plan_id: request.plan_id,
                    epoch: request.epoch,
                },
                request_id,
                recipient: &request.requester,
                recipient_key: &body.destination_key,
                expires_at_ms: body.expires_at_ms,
                max_outbox: *max_outbox,
            }
            .queue(tx, &share.to_bytes())?;
            request.status = RequestStatus::Approved;
            put(tx, REQUESTS, &request_id, &request)
        })
    }

    /// Refuses a request.
    pub fn decline_recovery_request(&mut self, request_id: [u8; 32]) -> Result<()> {
        let Self {
            store,
            agent,
            channel,
            max_outbox,
            ..
        } = self;
        store.transaction(|tx| {
            let mut request: StoredRequest =
                get(tx, REQUESTS, &request_id)?.ok_or(Error::UnknownRequest)?;
            if request.status != RequestStatus::Pending {
                return Err(Error::AlreadyAnswered);
            }
            let body = RecoveryRequestBody::from_bytes(&request.body)?;
            Seal {
                agent,
                channel,
                kind: MessageKind::RecoveryDecline,
                plan: PlanRef {
                    plan_id: request.plan_id,
                    epoch: request.epoch,
                },
                request_id,
                recipient: &request.requester,
                recipient_key: &body.destination_key,
                expires_at_ms: body.expires_at_ms,
                max_outbox: *max_outbox,
            }
            .queue(tx, &body.plan_digest)?;
            request.status = RequestStatus::Declined;
            put(tx, REQUESTS, &request_id, &request)
        })
    }

    // ---- Requester ----

    /// Imports a plan, for a requester that did not create it.
    ///
    /// Check the returned digest against an authenticated commitment from the
    /// plan's owner before relying on the plan. The plan is what decides how many
    /// shares are needed and which key is correct.
    pub fn import_plan(&mut self, manifest: &[u8], plan: &[u8]) -> Result<[u8; 32]> {
        let parsed_manifest = PlanManifest::from_bytes(manifest)?;
        let parsed_plan = RecoveryPlan::from_bytes(plan)?;
        check_plan_matches_manifest(&parsed_plan, &parsed_manifest)?;
        let key = plan_key(parsed_plan.plan_id(), parsed_plan.epoch());
        self.store.transaction(|tx| {
            put(
                tx,
                KNOWN_PLANS,
                &key,
                &KnownPlan {
                    manifest: manifest.to_vec(),
                    plan: plan.to_vec(),
                },
            )
        })?;
        Ok(parsed_plan.digest())
    }

    /// The owner and digest of the latest known epoch of a plan.
    pub fn known_plan(&mut self, plan_id: [u8; 32]) -> Result<(AgentId, [u8; 32])> {
        self.store.transaction(|tx| {
            let (_, known) =
                latest::<KnownPlan>(tx, KNOWN_PLANS, &plan_id)?.ok_or(Error::UnknownPlan)?;
            let manifest = PlanManifest::from_bytes(&known.manifest)?;
            Ok((manifest.owner, plan_digest(&known.plan)?))
        })
    }

    /// Starts a recovery of the latest known epoch of a plan.
    ///
    /// Generates a fresh request identifier and destination key and queues a
    /// request to every guardian, reachable or not. Returns the request id and
    /// the digest of the plan in use.
    pub fn request_recovery(
        &mut self,
        plan_id: [u8; 32],
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<([u8; 32], [u8; 32])> {
        if ttl_ms == 0 || ttl_ms > MAX_REQUEST_TTL_MS {
            return Err(Error::RequestExpired);
        }
        let Self {
            store,
            agent,
            channel,
            sessions,
            max_outbox,
        } = self;
        let request_id = random_id();
        let destination = ChannelKey::generate();
        let expires_at_ms = now_ms + ttl_ms;
        let session = store.transaction(|tx| {
            let (epoch, known) =
                latest::<KnownPlan>(tx, KNOWN_PLANS, &plan_id)?.ok_or(Error::UnknownPlan)?;
            let manifest = PlanManifest::from_bytes(&known.manifest)?;
            let plan = RecoveryPlan::from_bytes(&known.plan)?;
            check_plan_matches_manifest(&plan, &manifest)?;
            if !manifest.requesters.contains(agent) {
                return Err(Error::NotAuthorized);
            }
            let binding = tx
                .get_record(IDENTITY, b"key-binding")?
                .ok_or(Error::WrongState("no key binding registered"))?;
            let body = RecoveryRequestBody {
                destination_key: destination.public_key(),
                plan_digest: plan.digest(),
                requester_binding: ActionId::from_slice(&binding)?,
                issued_at_ms: now_ms,
                expires_at_ms,
            }
            .to_bytes();
            for guardian in &manifest.guardians {
                Seal {
                    agent,
                    channel,
                    kind: MessageKind::RecoveryRequest,
                    plan: PlanRef { plan_id, epoch },
                    request_id,
                    recipient: &guardian.agent,
                    recipient_key: &guardian.encryption_key,
                    expires_at_ms,
                    max_outbox: *max_outbox,
                }
                .queue(tx, &body)?;
            }
            Ok((plan, manifest))
        })?;
        let (plan, manifest) = session;
        let digest = plan.digest();
        sessions.insert(
            request_id,
            RecoverySession {
                request_id,
                plan,
                manifest,
                destination,
                expires_at_ms,
                shares: BTreeMap::new(),
                declined: BTreeSet::new(),
                rejected: BTreeSet::new(),
            },
        );
        Ok((request_id, digest))
    }

    /// Progress of a recovery in this process.
    pub fn get_recovery_status(&self, request_id: &[u8; 32]) -> Result<RecoveryStatus> {
        let session = self.sessions.get(request_id).ok_or(Error::UnknownRequest)?;
        Ok(RecoveryStatus {
            request_id: *request_id,
            collected: session.shares.len() as u16,
            threshold: session.plan.threshold(),
            declined: session.declined.iter().cloned().collect(),
            rejected: session.rejected.iter().cloned().collect(),
        })
    }

    /// Reconstructs and authenticates the key, and ends the session.
    ///
    /// On failure the session stays open so that further shares can arrive.
    pub fn complete_recovery(&mut self, request_id: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
        let session = self.sessions.get(request_id).ok_or(Error::UnknownRequest)?;
        let key = sss_core::reconstruct_secret(&session.plan, session.shares.values())?;
        self.sessions.remove(request_id);
        Ok(key)
    }

    /// Drops a recovery, erasing any shares collected.
    pub fn abandon_recovery(&mut self, request_id: &[u8; 32]) {
        self.sessions.remove(request_id);
    }

    // ---- Inbound ----

    /// Authenticates and applies one received packet.
    ///
    /// The replay slot and the message's effects commit together: an error leaves
    /// no trace, and a redelivery yields [`Event::Duplicate`] even after a restart.
    pub fn handle_inbound(&mut self, inbound: Inbound, now_ms: u64) -> Result<Event> {
        let Inbound {
            sender,
            packet,
            sender_binding,
        } = inbound;
        let binding = sender_binding.ok_or(Error::SenderKeyUnavailable)?;
        // `open` below requires the packet's sender key to equal this binding's.
        if binding.author != sender {
            return Err(Error::UntrustedSenderKey);
        }

        let via_static_key = packet.recipient_key == self.channel.public_key();
        let session_id = self
            .sessions
            .values()
            .find(|session| session.destination.public_key() == packet.recipient_key)
            .map(|session| session.request_id);
        let (context, payload) = if via_static_key {
            self.channel.open(&binding.public_key, &packet)?
        } else {
            let id = session_id.ok_or(Error::WrongRecipient)?;
            self.sessions[&id]
                .destination
                .open(&binding.public_key, &packet)?
        };

        if context.sender != sender {
            return Err(Error::ContextMismatch("sender"));
        }
        if context.recipient != self.agent {
            return Err(Error::ContextMismatch("recipient"));
        }
        // Shares must only ever arrive under a request's single-use key, and
        // nothing else may use one.
        let session_kind = matches!(
            context.kind,
            MessageKind::RecoveryResponse | MessageKind::RecoveryDecline
        );
        if session_kind == via_static_key {
            return Err(Error::ContextMismatch("message kind and channel disagree"));
        }

        let digest = packet_digest(&packet);
        let Self {
            store,
            agent,
            channel,
            sessions,
            max_outbox,
        } = self;
        let max_outbox = *max_outbox;
        store.transaction(|tx| {
            if tx.record_message(&context, &digest)? == MessageSlot::Duplicate {
                return Ok(Event::Duplicate);
            }
            let plan = PlanRef {
                plan_id: context.plan_id,
                epoch: context.epoch,
            };
            match context.kind {
                MessageKind::Invite => {
                    on_invite(tx, agent, channel, &context, &binding, &payload, plan)
                }
                MessageKind::Accept => on_answer(tx, &context, &packet, &payload, plan, true),
                MessageKind::Decline => on_answer(tx, &context, &packet, &payload, plan, false),
                MessageKind::ShareDelivery => on_share_delivery(
                    tx, agent, channel, &context, &packet, &payload, plan, now_ms, max_outbox,
                ),
                MessageKind::ShareAck => on_share_ack(tx, &context, &packet, &payload, plan),
                MessageKind::RecoveryRequest => {
                    on_recovery_request(tx, agent, &context, &binding, &payload, plan, now_ms)
                }
                MessageKind::RecoveryResponse | MessageKind::RecoveryDecline => {
                    let id = session_id.ok_or(Error::WrongRecipient)?;
                    let session = sessions.get_mut(&id).ok_or(Error::UnknownRequest)?;
                    on_session_message(session, &context, &packet, &payload, now_ms)
                }
            }
        })
    }
}

/// The digest of an encoded plan.
pub fn plan_digest(plan: &[u8]) -> Result<[u8; 32]> {
    Ok(RecoveryPlan::from_bytes(plan)?.digest())
}

fn approval_view(
    request_id: [u8; 32],
    request: &StoredRequest,
    body: &RecoveryRequestBody,
) -> PendingApproval {
    PendingApproval {
        request_id,
        plan: PlanRef {
            plan_id: request.plan_id,
            epoch: request.epoch,
        },
        requester: request.requester.clone(),
        expires_at_ms: body.expires_at_ms,
        requester_key_changed: request.requester_key_changed,
    }
}

fn check_plan_matches_manifest(plan: &RecoveryPlan, manifest: &PlanManifest) -> Result<()> {
    if plan.plan_id() != &manifest.plan_id
        || plan.epoch() != manifest.epoch
        || plan.threshold() != manifest.threshold
        || usize::from(plan.share_count()) != manifest.guardians.len()
        || plan.context() != &manifest.digest()
    {
        return Err(Error::Sss(SssError::IncorrectRecoveryPlan));
    }
    Ok(())
}

/// The sender's roster entry, requiring the packet to use exactly the pinned key.
fn pinned_guardian<'a>(
    manifest: &'a PlanManifest,
    context: &MessageContext,
    packet: &SealedPacket,
) -> Result<&'a sss_protocol::GuardianEntry> {
    let guardian = manifest
        .guardian(&context.sender)
        .ok_or(Error::NotAuthorized)?;
    if guardian.encryption_key != packet.sender_key {
        return Err(Error::UntrustedSenderKey);
    }
    Ok(guardian)
}

fn on_invite(
    tx: &Tx<'_>,
    agent: &AgentId,
    channel: &ChannelKey,
    context: &MessageContext,
    binding: &KeyBindingRecord,
    payload: &[u8],
    plan: PlanRef,
) -> Result<Event> {
    let manifest = PlanManifest::from_bytes(payload)?;
    if manifest.plan_id != plan.plan_id || manifest.epoch != plan.epoch {
        return Err(Error::ContextMismatch("manifest plan"));
    }
    if manifest.owner != context.sender {
        return Err(Error::ContextMismatch("manifest owner"));
    }
    let own_entry = manifest.guardian(agent).ok_or(Error::NotAuthorized)?;
    if own_entry.encryption_key != channel.public_key() {
        return Err(Error::ContextMismatch(
            "manifest pins a different key for this guardian",
        ));
    }
    if tx
        .epoch_floor(&plan.plan_id)?
        .is_some_and(|floor| plan.epoch < floor)
    {
        return Err(Error::StaleEpoch);
    }
    let key = plan_key(&plan.plan_id, plan.epoch);
    if let Some(existing) = get::<GuardianPlan>(tx, GUARDIAN_PLANS, &key)? {
        if existing.manifest != payload {
            return Err(Error::WrongState(
                "a different manifest exists for this epoch",
            ));
        }
        return Ok(Event::Duplicate);
    }
    put(
        tx,
        GUARDIAN_PLANS,
        &key,
        &GuardianPlan {
            manifest: payload.to_vec(),
            owner_key: binding.public_key,
            status: GuardianStatus::Invited,
            plan_digest: None,
        },
    )?;
    Ok(Event::GuardianInvited {
        plan,
        owner: context.sender.clone(),
    })
}

fn on_answer(
    tx: &Tx<'_>,
    context: &MessageContext,
    packet: &SealedPacket,
    payload: &[u8],
    plan: PlanRef,
    accepted: bool,
) -> Result<Event> {
    let key = plan_key(&plan.plan_id, plan.epoch);
    let mut state: OwnerPlan = get(tx, OWNER_PLANS, &key)?.ok_or(Error::UnknownPlan)?;
    let manifest = PlanManifest::from_bytes(&state.manifest)?;
    pinned_guardian(&manifest, context, packet)?;
    if decode_digest(payload)? != manifest.digest() {
        return Err(Error::ContextMismatch(
            "answer refers to a different manifest",
        ));
    }
    let guardian = context.sender.clone();
    if accepted {
        state.declined.remove(&guardian);
        state.accepted.insert(guardian.clone());
    } else {
        state.accepted.remove(&guardian);
        state.declined.insert(guardian.clone());
    }
    put(tx, OWNER_PLANS, &key, &state)?;
    Ok(if accepted {
        Event::GuardianAccepted { plan, guardian }
    } else {
        Event::GuardianDeclined { plan, guardian }
    })
}

#[allow(clippy::too_many_arguments)]
fn on_share_delivery(
    tx: &Tx<'_>,
    agent: &AgentId,
    channel: &ChannelKey,
    context: &MessageContext,
    packet: &SealedPacket,
    payload: &[u8],
    plan: PlanRef,
    now_ms: u64,
    max_outbox: usize,
) -> Result<Event> {
    let key = plan_key(&plan.plan_id, plan.epoch);
    let mut state: GuardianPlan = get(tx, GUARDIAN_PLANS, &key)?.ok_or(Error::UnknownPlan)?;
    if state.status != GuardianStatus::Accepted {
        return Err(Error::WrongState(
            "share delivered to a guardian that has not accepted",
        ));
    }
    let manifest = PlanManifest::from_bytes(&state.manifest)?;
    if context.sender != manifest.owner || packet.sender_key != state.owner_key {
        return Err(Error::UntrustedSenderKey);
    }
    let body = ShareDeliveryBody::decode(payload)?;
    if body.manifest != state.manifest {
        return Err(Error::ContextMismatch(
            "delivery refers to a different manifest",
        ));
    }
    let sealed_plan = RecoveryPlan::from_bytes(body.plan)?;
    check_plan_matches_manifest(&sealed_plan, &manifest)?;
    let share = SecretShare::from_bytes(body.share)?;
    let own_entry = manifest.guardian(agent).ok_or(Error::NotAuthorized)?;
    if share.share_index() != own_entry.share_index {
        return Err(Error::ContextMismatch(
            "share index does not follow the roster",
        ));
    }
    sealed_plan.verify_share(&share)?;
    let digest = sealed_plan.digest();
    tx.put_share(agent, &digest, &share)?;
    // Epochs below this one are unusable now that the share has been replaced.
    for (id, _) in tx.list_records(GUARDIAN_PLANS)? {
        if id.len() == 40 && id[..32] == plan.plan_id[..] && id[32..] < key[32..] {
            tx.delete_record(GUARDIAN_PLANS, &id)?;
        }
    }
    state.status = GuardianStatus::Holding;
    state.plan_digest = Some(digest);
    put(tx, GUARDIAN_PLANS, &key, &state)?;
    Seal {
        agent,
        channel,
        kind: MessageKind::ShareAck,
        plan,
        request_id: REQUEST_ID_NONE,
        recipient: &manifest.owner,
        recipient_key: &state.owner_key,
        expires_at_ms: now_ms + DEFAULT_OUTBOX_TTL_MS,
        max_outbox,
    }
    .queue(tx, &digest)?;
    Ok(Event::ShareStored {
        plan,
        share_index: share.share_index(),
    })
}

fn on_share_ack(
    tx: &Tx<'_>,
    context: &MessageContext,
    packet: &SealedPacket,
    payload: &[u8],
    plan: PlanRef,
) -> Result<Event> {
    let key = plan_key(&plan.plan_id, plan.epoch);
    let mut state: OwnerPlan = get(tx, OWNER_PLANS, &key)?.ok_or(Error::UnknownPlan)?;
    let manifest = PlanManifest::from_bytes(&state.manifest)?;
    pinned_guardian(&manifest, context, packet)?;
    let sealed_plan = state
        .plan
        .as_deref()
        .ok_or(Error::WrongState("no shares were distributed"))?;
    if decode_digest(payload)? != RecoveryPlan::from_bytes(sealed_plan)?.digest() {
        return Err(Error::ContextMismatch(
            "acknowledgement refers to a different plan",
        ));
    }
    state.acknowledged.insert(context.sender.clone());
    put(tx, OWNER_PLANS, &key, &state)?;
    Ok(Event::ShareAcknowledged {
        plan,
        guardian: context.sender.clone(),
    })
}

fn on_recovery_request(
    tx: &Tx<'_>,
    agent: &AgentId,
    context: &MessageContext,
    binding: &KeyBindingRecord,
    payload: &[u8],
    plan: PlanRef,
    now_ms: u64,
) -> Result<Event> {
    let key = plan_key(&plan.plan_id, plan.epoch);
    let Some(state) = get::<GuardianPlan>(tx, GUARDIAN_PLANS, &key)? else {
        return Err(match tx.epoch_floor(&plan.plan_id)? {
            Some(_) => Error::Sss(SssError::IncorrectEpoch),
            None => Error::UnknownPlan,
        });
    };
    if state.status != GuardianStatus::Holding {
        return Err(Error::WrongState(
            "this guardian holds no share for that epoch",
        ));
    }
    if tx.get_share(&plan.plan_id, plan.epoch, agent)?.is_none() {
        return Err(Error::Sss(SssError::IncorrectEpoch));
    }
    let manifest = PlanManifest::from_bytes(&state.manifest)?;
    if !manifest.requesters.contains(&context.sender) {
        return Err(Error::NotAuthorized);
    }
    let body = RecoveryRequestBody::from_bytes(payload)?;
    if Some(body.plan_digest) != state.plan_digest {
        return Err(Error::Sss(SssError::IncorrectRecoveryPlan));
    }
    if body.requester_binding != binding.action {
        return Err(Error::UntrustedSenderKey);
    }
    validate_public_key(&body.destination_key)?;
    let lifetime = body.expires_at_ms.saturating_sub(body.issued_at_ms);
    if lifetime == 0
        || lifetime > MAX_REQUEST_TTL_MS
        || body.expires_at_ms <= now_ms
        || body.issued_at_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS)
    {
        return Err(Error::RequestExpired);
    }
    if get::<StoredRequest>(tx, REQUESTS, &context.request_id)?.is_some() {
        return Err(Error::AlreadyAnswered);
    }
    let request = StoredRequest {
        plan_id: plan.plan_id,
        epoch: plan.epoch,
        requester: context.sender.clone(),
        body: payload.to_vec(),
        // Only the owner's enrolment key is known to this guardian.
        requester_key_changed: context.sender == manifest.owner
            && binding.public_key != state.owner_key,
        status: RequestStatus::Pending,
    };
    put(tx, REQUESTS, &context.request_id, &request)?;
    Ok(Event::RecoveryRequested(approval_view(
        context.request_id,
        &request,
        &body,
    )))
}

fn on_session_message(
    session: &mut RecoverySession,
    context: &MessageContext,
    packet: &SealedPacket,
    payload: &[u8],
    now_ms: u64,
) -> Result<Event> {
    if context.request_id != session.request_id {
        return Err(Error::ContextMismatch("request id"));
    }
    if context.plan_id != *session.plan.plan_id() {
        return Err(Error::Sss(SssError::IncorrectRecoveryPlan));
    }
    if context.epoch != session.plan.epoch() {
        return Err(Error::Sss(SssError::IncorrectEpoch));
    }
    if session.expires_at_ms <= now_ms {
        return Err(Error::RequestExpired);
    }
    let guardian = pinned_guardian(&session.manifest, context, packet)?;
    let sender = context.sender.clone();
    let request_id = session.request_id;
    if context.kind == MessageKind::RecoveryDecline {
        session.declined.insert(sender.clone());
        return Ok(Event::RecoveryDeclined {
            request_id,
            guardian: sender,
        });
    }
    if session.shares.contains_key(&guardian.share_index) {
        return Ok(Event::Duplicate);
    }
    let verified = SecretShare::from_bytes(payload).and_then(|share| {
        if share.share_index() != guardian.share_index {
            return Err(SssError::ShareAuthenticationFailed {
                share_index: share.share_index(),
            });
        }
        session.plan.verify_share(&share)?;
        Ok(share)
    });
    match verified {
        Ok(share) => {
            session.shares.insert(guardian.share_index, share);
            session.rejected.remove(&sender);
            Ok(Event::RecoveryShareAccepted {
                request_id,
                guardian: sender,
                collected: session.shares.len() as u16,
            })
        }
        Err(reason) => {
            session.rejected.insert(sender.clone());
            Ok(Event::RecoveryShareRejected {
                request_id,
                guardian: sender,
                reason,
            })
        }
    }
}
