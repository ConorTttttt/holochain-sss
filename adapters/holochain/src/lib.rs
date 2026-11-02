//! The high-level interface to `holochain-sss`.
//!
//! [`SssNode`] joins the native [`Engine`] to the coordinator zome through any
//! [`ZomeCaller`]. All network access is here; all decisions are in the engine.
//! An application can therefore run recovery from a sidecar process, without
//! linking the HDK, and without a plaintext share ever crossing into a zome.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{de::DeserializeOwned, Serialize};
use sss_native::engine::{
    Engine, Event, Inbound, InboxOutcome, PendingApproval, PlanOptions, PlanRef, PlanStatus,
    Quarantined, RecoveryStatus,
};
use sss_native::protocol::api::{
    DeliveryStatus, InboxItem, InboxQuery, KeyBindingRecord, PlanCommitmentRecord,
    PrivatePlanInput, PublishCommitmentInput, RegisterKeyInput, SendSealedInput,
};
use sss_native::protocol::{AgentId, GuardianCandidate, SealedPacket};
use sss_native::store::SecureStore;
use sss_native::{Error, Wait, Zeroizing};

pub use sss_native;

#[cfg(feature = "websocket")]
pub mod websocket;

const INBOX_PAGE: u32 = 256;
/// Bound on quarantined messages one poll tries, so that a large quarantine cannot
/// make polls slow. What is left is still due at the next poll.
const RETRIES_PER_POLL: usize = 64;

/// Failure of a zome call. The message comes from the conductor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallError(pub String);

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Calls functions of the `sss` coordinator zome on the local agent's cell.
pub trait ZomeCaller {
    /// Calls `function` with `input`.
    fn call<I, O>(
        &self,
        function: &'static str,
        input: I,
    ) -> impl Future<Output = Result<O, CallError>>
    where
        I: Serialize + fmt::Debug + Send + Sync + 'static,
        O: DeserializeOwned + fmt::Debug + 'static;
}

/// Errors from [`SssNode`].
#[derive(Debug)]
pub enum NodeError {
    /// The native layer refused.
    Native(Error),
    /// A zome call failed.
    Call(CallError),
    /// The agent has not published an encryption key.
    NoKeyBinding,
    /// An agent has no key binding visible yet. Retrying may succeed: the DHT is
    /// eventually consistent.
    GuardianKeyUnavailable(AgentId),
    /// Conflicting bindings exist. The caller must resolve this out of band,
    /// because no "latest" exists on an eventually consistent DHT.
    AmbiguousGuardianKey(AgentId),
    /// No commitment by the plan's owner matches the plan. This may be DHT lag or
    /// an inauthentic plan, so it is never treated as success.
    PlanNotCommitted,
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Native(error) => write!(f, "{error}"),
            Self::Call(error) => write!(f, "zome call failed: {error}"),
            Self::NoKeyBinding => write!(f, "no encryption key has been registered"),
            Self::GuardianKeyUnavailable(agent) => {
                write!(f, "no key binding visible for {agent:?}")
            }
            Self::AmbiguousGuardianKey(agent) => {
                write!(f, "conflicting key bindings for {agent:?}")
            }
            Self::PlanNotCommitted => write!(f, "no owner commitment matches this plan"),
        }
    }
}

impl std::error::Error for NodeError {}

impl From<Error> for NodeError {
    fn from(error: Error) -> Self {
        Self::Native(error)
    }
}

impl From<CallError> for NodeError {
    fn from(error: CallError) -> Self {
        Self::Call(error)
    }
}

/// What one [`SssNode::poll`] did.
#[derive(Debug, Default)]
pub struct PollReport {
    /// Effects of messages that were accepted.
    pub events: Vec<Event>,
    /// Messages refused, with the claimed sender and reason.
    pub rejected: Vec<(AgentId, Error)>,
    /// Messages in quarantine when this poll finished, awaiting a key binding or
    /// something else they depend on. See [`Engine::quarantine`].
    pub deferred: usize,
    /// Messages that belong in quarantine but do not fit, with the sender and what
    /// they wait for. They stay on the chain, unread, and are not lost: each poll
    /// reads them again.
    pub overflowed: Vec<(AgentId, Error)>,
    /// Why this poll stopped reading the inbox early, if it did. The fault is this
    /// node's, such as a full outbox or a failing store. No message is lost: the
    /// next poll resumes from the same one.
    pub stalled: Option<Error>,
    /// Packets delivered to recipients.
    pub sent: usize,
    /// Packets left in the outbox when this poll finished.
    pub unsent: usize,
    /// Every delivery tried by this poll, for diagnosing a slow network.
    pub deliveries: Vec<DeliveryAttempt>,
}

impl PollReport {
    /// Files one message's outcome. Returns false if the pass must end.
    fn record(&mut self, sender: AgentId, outcome: InboxOutcome) -> bool {
        match outcome {
            InboxOutcome::Applied(event) => self.events.push(event),
            InboxOutcome::Rejected(error) => self.rejected.push((sender, error)),
            InboxOutcome::Held(_) => {}
            InboxOutcome::Overflowed(error) => self.overflowed.push((sender, error)),
            InboxOutcome::Stopped(error) => {
                self.stalled = Some(error);
                return false;
            }
        }
        true
    }
}

/// One attempt to deliver a packet.
#[derive(Clone, Debug)]
pub struct DeliveryAttempt {
    /// Who the packet was for.
    pub recipient: AgentId,
    /// How long the attempt took.
    pub elapsed: Duration,
    /// Why it failed, if it did. The packet then stays in the outbox.
    pub error: Option<String>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before the Unix epoch")
        .as_millis() as u64
}

/// See the crate documentation.
pub struct SssNode<C> {
    caller: C,
    engine: Engine,
    /// Every binding seen for each agent. Bindings are never deleted, so what has
    /// been seen stays valid, and nothing seen is dropped by a later lookup.
    binding_cache: BTreeMap<AgentId, Vec<KeyBindingRecord>>,
    /// Agents with a message just held for a binding it cites, which the cache does
    /// not hold. Looked up once at the start of the next poll, if the message still
    /// waits. Each retry that holds it again adds the agent again.
    stale_bindings: BTreeSet<AgentId>,
}

impl<C: ZomeCaller> SssNode<C> {
    /// Opens a node on `store` for the agent behind `caller`.
    pub async fn open(caller: C, store: SecureStore) -> Result<Self, NodeError> {
        let agent: AgentId = caller.call("whoami", ()).await?;
        Ok(Self {
            caller,
            engine: Engine::open(store, agent)?,
            binding_cache: BTreeMap::new(),
            stale_bindings: BTreeSet::new(),
        })
    }

    /// This agent.
    pub fn agent(&self) -> &AgentId {
        self.engine.agent()
    }

    /// The zome caller.
    pub fn caller(&self) -> &C {
        &self.caller
    }

    /// The underlying engine.
    pub fn engine(&mut self) -> &mut Engine {
        &mut self.engine
    }

    /// Publishes this node's encryption key if it has not been published yet.
    pub async fn ensure_key_registered(&mut self) -> Result<KeyBindingRecord, NodeError> {
        let public_key = self.engine.encryption_key();
        let published: Vec<KeyBindingRecord> = self
            .caller
            .call("get_encryption_keys", self.agent().clone())
            .await?;
        if let Some(existing) = published
            .iter()
            .find(|binding| binding.public_key == public_key)
        {
            self.engine.set_key_binding(&existing.action)?;
            return Ok(existing.clone());
        }
        // A key from a previous installation is rotated rather than duplicated.
        let previous = published.last().map(|binding| binding.action.clone());
        let binding: KeyBindingRecord = self
            .caller
            .call(
                "register_encryption_key",
                RegisterKeyInput {
                    public_key,
                    previous,
                },
            )
            .await?;
        self.engine.set_key_binding(&binding.action)?;
        Ok(binding)
    }

    /// Resolves an agent's current key from its author-signed bindings.
    pub async fn resolve_guardian(&self, agent: &AgentId) -> Result<GuardianCandidate, NodeError> {
        let bindings: Vec<KeyBindingRecord> = self
            .caller
            .call("get_encryption_keys", agent.clone())
            .await?;
        let highest = bindings
            .iter()
            .map(|binding| binding.key_version)
            .max()
            .ok_or_else(|| NodeError::GuardianKeyUnavailable(agent.clone()))?;
        let mut current = bindings
            .iter()
            .filter(|binding| binding.key_version == highest);
        let binding = current.next().expect("the maximum came from this list");
        if current.next().is_some() {
            return Err(NodeError::AmbiguousGuardianKey(agent.clone()));
        }
        Ok((agent.clone(), binding.public_key, binding.action.clone()))
    }

    /// Resolves the guardians' keys and creates a plan. Touches no secret.
    ///
    /// `threshold` shares will reconstruct. By default every guardian must accept
    /// before distribution, and only this agent may request recovery.
    pub async fn create_recovery_plan(
        &mut self,
        guardians: &[AgentId],
        threshold: u16,
        required_acceptances: Option<u16>,
        requesters: Option<Vec<AgentId>>,
    ) -> Result<PlanRef, NodeError> {
        let options = self
            .plan_options(guardians, threshold, required_acceptances, requesters)
            .await?;
        Ok(self.engine.create_recovery_plan(options)?)
    }

    /// Creates the next epoch of a plan, for replacing shares or guardians.
    pub async fn create_next_epoch(
        &mut self,
        plan_id: [u8; 32],
        guardians: &[AgentId],
        threshold: u16,
    ) -> Result<PlanRef, NodeError> {
        let options = self.plan_options(guardians, threshold, None, None).await?;
        Ok(self.engine.create_next_epoch(plan_id, options)?)
    }

    async fn plan_options(
        &self,
        guardians: &[AgentId],
        threshold: u16,
        required_acceptances: Option<u16>,
        requesters: Option<Vec<AgentId>>,
    ) -> Result<PlanOptions, NodeError> {
        let mut candidates = Vec::with_capacity(guardians.len());
        for guardian in guardians {
            candidates.push(self.resolve_guardian(guardian).await?);
        }
        Ok(PlanOptions {
            guardians: candidates,
            threshold,
            required_acceptances,
            requesters,
        })
    }

    /// Invites the plan's guardians.
    pub async fn invite_guardians(&mut self, plan: PlanRef) -> Result<(usize, usize), NodeError> {
        self.engine.invite_guardians(plan, now_ms())?;
        self.flush(&mut Vec::new()).await
    }

    /// Accepts an invitation. Call only on a human's decision.
    pub async fn accept_guardian_role(
        &mut self,
        plan: PlanRef,
    ) -> Result<(usize, usize), NodeError> {
        self.engine.accept_guardian_role(plan, now_ms())?;
        self.flush(&mut Vec::new()).await
    }

    /// Declines an invitation.
    pub async fn decline_guardian_role(
        &mut self,
        plan: PlanRef,
    ) -> Result<(usize, usize), NodeError> {
        self.engine.decline_guardian_role(plan, now_ms())?;
        self.flush(&mut Vec::new()).await
    }

    /// Enrolment progress.
    pub fn get_recovery_plan_status(&mut self, plan: PlanRef) -> Result<PlanStatus, NodeError> {
        Ok(self.engine.get_recovery_plan_status(plan)?)
    }

    /// Splits `secret`, queues a sealed share to each accepting guardian, publishes
    /// a commitment to the plan, and sends what it can. Returns the plan digest.
    ///
    /// Shares are generated only once per epoch. If this call fails after the
    /// split, for instance because the conductor went away, the shares are safe
    /// in the outbox: do not call it again, call [`SssNode::commit_plan`] and then
    /// [`SssNode::poll`]. A share delivered before its commitment is harmless,
    /// since recovery checks for the commitment.
    pub async fn distribute_shares(
        &mut self,
        plan: PlanRef,
        secret: &[u8],
    ) -> Result<[u8; 32], NodeError> {
        let digest = self.engine.distribute_shares(plan, secret, now_ms())?;
        self.commit_plan(plan).await?;
        self.flush(&mut Vec::new()).await?;
        Ok(digest)
    }

    /// Publishes the plan's commitment and private backup, unless already done.
    pub async fn commit_plan(&mut self, plan: PlanRef) -> Result<(), NodeError> {
        let (manifest, sealed) = self.engine.export_plan(plan)?;
        let digest = sss_native::engine::plan_digest(&sealed)?;
        let commitments: Vec<PlanCommitmentRecord> = self
            .caller
            .call("get_plan_commitments", self.agent().clone())
            .await?;
        if commitments
            .iter()
            .any(|commitment| commitment.plan_digest == digest)
        {
            return Ok(());
        }
        let previous = commitments
            .into_iter()
            .find(|commitment| commitment.epoch + 1 == plan.epoch)
            .map(|commitment| commitment.action);
        let _: PlanCommitmentRecord = self
            .caller
            .call(
                "publish_plan_commitment",
                PublishCommitmentInput {
                    plan_digest: digest,
                    epoch: plan.epoch,
                    previous,
                },
            )
            .await?;
        let _: sss_native::protocol::ActionId = self
            .caller
            .call(
                "store_private_plan",
                PrivatePlanInput {
                    plan_digest: digest,
                    manifest,
                    plan: sealed,
                },
            )
            .await?;
        Ok(())
    }

    /// Reloads plans from this agent's private chain, verifying each against the
    /// agent's public commitments. For a client that lost its native state.
    pub async fn restore_plans(&mut self) -> Result<usize, NodeError> {
        let plans: Vec<PrivatePlanInput> = self.caller.call("get_private_plans", ()).await?;
        let commitments: Vec<PlanCommitmentRecord> = self
            .caller
            .call("get_plan_commitments", self.agent().clone())
            .await?;
        let committed: BTreeSet<[u8; 32]> = commitments
            .iter()
            .map(|commitment| commitment.plan_digest)
            .collect();
        let mut restored = 0;
        for plan in plans {
            let digest = self.engine.import_plan(&plan.manifest, &plan.plan)?;
            if digest != plan.plan_digest || !committed.contains(&digest) {
                return Err(NodeError::PlanNotCommitted);
            }
            restored += 1;
        }
        Ok(restored)
    }

    /// Imports a plan from elsewhere, accepting it only if `owner` committed to it.
    pub async fn import_plan(
        &mut self,
        owner: &AgentId,
        manifest: &[u8],
        plan: &[u8],
    ) -> Result<(), NodeError> {
        let parsed =
            sss_native::protocol::PlanManifest::from_bytes(manifest).map_err(Error::from)?;
        if parsed.owner != *owner {
            return Err(NodeError::PlanNotCommitted);
        }
        let digest = sss_native::engine::plan_digest(plan)?;
        if !self.is_committed(owner, &digest).await? {
            return Err(NodeError::PlanNotCommitted);
        }
        self.engine.import_plan(manifest, plan)?;
        Ok(())
    }

    async fn is_committed(&self, owner: &AgentId, digest: &[u8; 32]) -> Result<bool, NodeError> {
        let commitments: Vec<PlanCommitmentRecord> = self
            .caller
            .call("get_plan_commitments", owner.clone())
            .await?;
        Ok(commitments
            .iter()
            .any(|commitment| commitment.plan_digest == *digest))
    }

    /// Asks every guardian for its share. Unreachable guardians are expected:
    /// the request stays queued for them until `ttl_ms` elapses, but recovery
    /// proceeds as soon as `threshold` others have answered.
    pub async fn request_recovery(
        &mut self,
        plan_id: [u8; 32],
        ttl_ms: u64,
    ) -> Result<[u8; 32], NodeError> {
        let (owner, digest) = self.engine.known_plan(plan_id)?;
        if !self.is_committed(&owner, &digest).await? {
            return Err(NodeError::PlanNotCommitted);
        }
        let (request_id, _) = self.engine.request_recovery(plan_id, now_ms(), ttl_ms)?;
        self.flush(&mut Vec::new()).await?;
        Ok(request_id)
    }

    /// Every message in quarantine, for an operator to inspect.
    pub fn quarantine(&mut self) -> Result<Vec<(u64, Quarantined)>, NodeError> {
        Ok(self.engine.quarantine()?)
    }

    /// Discards a quarantined message for good. Call only on an operator's decision.
    pub fn discard_quarantined(&mut self, sequence: u64) -> Result<bool, NodeError> {
        Ok(self.engine.discard_quarantined(sequence)?)
    }

    /// Requests awaiting this guardian's decision.
    pub fn pending_approvals(&mut self) -> Result<Vec<PendingApproval>, NodeError> {
        Ok(self.engine.pending_approvals(now_ms())?)
    }

    /// Releases this guardian's share to the request's destination key. Call only
    /// on a human's decision.
    pub async fn approve_recovery_request(
        &mut self,
        request_id: [u8; 32],
    ) -> Result<(usize, usize), NodeError> {
        self.engine.approve_recovery_request(request_id, now_ms())?;
        self.flush(&mut Vec::new()).await
    }

    /// Refuses a recovery request.
    pub async fn decline_recovery_request(
        &mut self,
        request_id: [u8; 32],
    ) -> Result<(usize, usize), NodeError> {
        self.engine.decline_recovery_request(request_id)?;
        self.flush(&mut Vec::new()).await
    }

    /// Progress of a recovery in this process.
    pub fn get_recovery_status(&self, request_id: &[u8; 32]) -> Result<RecoveryStatus, NodeError> {
        Ok(self.engine.get_recovery_status(request_id)?)
    }

    /// Reconstructs and authenticates the key.
    pub fn complete_recovery(
        &mut self,
        request_id: &[u8; 32],
    ) -> Result<Zeroizing<Vec<u8>>, NodeError> {
        Ok(self.engine.complete_recovery(request_id)?)
    }

    /// Sends what is queued, then handles everything received.
    pub async fn poll(&mut self) -> Result<PollReport, NodeError> {
        self.poll_at(now_ms()).await
    }

    /// [`SssNode::poll`], judging messages as of `now_ms`.
    pub async fn poll_at(&mut self, now_ms: u64) -> Result<PollReport, NodeError> {
        let mut report = PollReport::default();
        report.sent += self.flush(&mut report.deliveries).await?.0;

        // Each hold asks once. A failed lookup is not repeated until a retry on the
        // quarantine's schedule holds the message again, and no one is asked for a
        // message that has lapsed or been discarded.
        let mut asked = BTreeSet::new();
        if !self.stale_bindings.is_empty() {
            let waiting: BTreeSet<AgentId> = self
                .engine
                .quarantine()?
                .into_iter()
                .filter(|(_, entry)| {
                    entry.wait == Wait::SenderKey
                        && entry.deadline_ms.is_none_or(|deadline| deadline > now_ms)
                })
                .map(|(_, entry)| entry.sender)
                .collect();
            for sender in std::mem::take(&mut self.stale_bindings) {
                if !waiting.contains(&sender) {
                    continue;
                }
                asked.insert(sender.clone());
                if self.look_up_bindings(&sender).await == Some(true) {
                    self.engine.bindings_found(&sender);
                }
            }
        }
        let mut pass = self.engine.begin_inbox()?;
        let mut after = pass.cursor();
        'inbox: loop {
            let query = InboxQuery {
                after_seq: after as u32,
                limit: INBOX_PAGE,
            };
            let items: Vec<InboxItem> = self.caller.call("get_inbox", query).await?;
            let page_size = items.len();
            for item in items {
                let sequence = u64::from(item.action_seq);
                after = sequence;
                if pass.is_settled(sequence) {
                    continue;
                }
                let inbound = self.inbound(item.sender, item.packet, &mut asked).await;
                let sender = inbound.sender.clone();
                let outcome = self
                    .engine
                    .process_inbox(&mut pass, sequence, inbound, now_ms)?;
                if !self.record(&mut report, sender, outcome) {
                    break 'inbox;
                }
            }
            if page_size < INBOX_PAGE as usize {
                break;
            }
        }
        let mut budget = if report.stalled.is_some() {
            0
        } else {
            RETRIES_PER_POLL
        };
        'retries: while budget > 0 {
            let due = self.engine.due_messages(&pass, now_ms, budget)?;
            if due.is_empty() {
                break;
            }
            budget -= due.len();
            for message in due {
                let inbound = self
                    .inbound(message.sender, message.packet, &mut asked)
                    .await;
                let sender = inbound.sender.clone();
                let outcome =
                    self.engine
                        .process_inbox(&mut pass, message.sequence, inbound, now_ms)?;
                if !self.record(&mut report, sender, outcome) {
                    break 'retries;
                }
            }
        }
        report.deferred = pass.quarantined();
        self.engine.finish_inbox(pass)?;

        report.sent += self.flush(&mut report.deliveries).await?.0;
        report.unsent = self.engine.pending_outbound(self::now_ms())?.len();
        Ok(report)
    }

    /// Files one message's outcome. Returns false if the pass must end.
    fn record(&mut self, report: &mut PollReport, sender: AgentId, outcome: InboxOutcome) -> bool {
        if let InboxOutcome::Held(Error::Awaiting {
            wait: Wait::SenderKey,
            ..
        }) = &outcome
        {
            self.stale_bindings.insert(sender.clone());
        }
        report.record(sender, outcome)
    }

    /// A message with every binding known for its sender. The sender is looked up
    /// if none of them binds the packet's key. A failed lookup means the same as an
    /// absent one: the DHT cannot say yet. One unreachable peer must not stall the whole inbox,
    /// particularly just after a restart, before the network is up. `asked` is the
    /// senders this poll has already looked up, so that many messages from one
    /// sender cost one lookup.
    async fn inbound(
        &mut self,
        sender: AgentId,
        packet: SealedPacket,
        asked: &mut BTreeSet<AgentId>,
    ) -> Inbound {
        let known = self.binding_cache.get(&sender).is_some_and(|bindings| {
            bindings
                .iter()
                .any(|binding| binding.public_key == packet.sender_key)
        });
        if !known && asked.insert(sender.clone()) {
            self.look_up_bindings(&sender).await;
        }
        Inbound {
            sender_bindings: self.binding_cache.get(&sender).cloned().unwrap_or_default(),
            sender,
            packet,
        }
    }

    /// Adds an agent's bindings to the cache. Returns whether any was new, or `None`
    /// if the lookup failed.
    async fn look_up_bindings(&mut self, sender: &AgentId) -> Option<bool> {
        let found: Vec<KeyBindingRecord> = self
            .caller
            .call("get_encryption_keys", sender.clone())
            .await
            .ok()?;
        let known = self.binding_cache.entry(sender.clone()).or_default();
        let before = known.len();
        for binding in found {
            if !known.iter().any(|seen| seen.action == binding.action) {
                known.push(binding);
            }
        }
        Some(known.len() > before)
    }

    /// Sends queued packets, stopping for a recipient at its first failure so
    /// that one unreachable guardian costs one timeout per pass.
    async fn flush(
        &mut self,
        attempts: &mut Vec<DeliveryAttempt>,
    ) -> Result<(usize, usize), NodeError> {
        let pending = self.engine.pending_outbound(now_ms())?;
        let mut unreachable = BTreeSet::new();
        let (mut sent, mut unsent) = (0, 0);
        for outbound in pending {
            if unreachable.contains(&outbound.recipient) {
                unsent += 1;
                continue;
            }
            let input = SendSealedInput {
                recipient: outbound.recipient.clone(),
                packet: outbound.packet,
            };
            let started = Instant::now();
            let delivered: Result<DeliveryStatus, CallError> =
                self.caller.call("send_sealed", input).await;
            attempts.push(DeliveryAttempt {
                recipient: outbound.recipient.clone(),
                elapsed: started.elapsed(),
                error: delivered.as_ref().err().map(|error| error.0.clone()),
            });
            match delivered {
                Ok(_) => {
                    self.engine.mark_delivered(outbound.id)?;
                    sent += 1;
                }
                Err(_) => {
                    unreachable.insert(outbound.recipient);
                    unsent += 1;
                }
            }
        }
        Ok((sent, unsent))
    }
}
