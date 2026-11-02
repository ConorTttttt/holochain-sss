//! [`SssNode::poll`] against an in-memory conductor: its cursor and its report.
//!
//! A simulation. The real zomes and network are covered by the top-level `tests`.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::rc::Rc;

use serde::{de::DeserializeOwned, Serialize};
use serde_json::{from_value, json, to_value, Value};
use sss_holochain::sss_native::engine::{Event, PlanRef};
use sss_holochain::sss_native::keys::MasterKey;
use sss_holochain::sss_native::protocol::api::{
    DeliveryStatus, InboxItem, InboxQuery, KeyBindingRecord, PlanCommitmentRecord,
    PublishCommitmentInput, RegisterKeyInput, SendSealedInput,
};
use sss_holochain::sss_native::protocol::{ActionId, AgentId, ID_LEN};
use sss_holochain::sss_native::store::SecureStore;
use sss_holochain::sss_native::{generate_key, Error};
use sss_holochain::{CallError, PollReport, SssNode, ZomeCaller};

const HOUR_MS: u64 = 60 * 60 * 1000;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[derive(Default)]
struct World {
    inboxes: BTreeMap<AgentId, Vec<InboxItem>>,
    bindings: BTreeMap<AgentId, Vec<KeyBindingRecord>>,
    commitments: BTreeMap<AgentId, Vec<PlanCommitmentRecord>>,
    /// Recipients that cannot be reached.
    down: BTreeSet<AgentId>,
    /// This many deliveries fail, whatever the recipient.
    failing_deliveries: usize,
    /// This many inbox reads fail.
    failing_reads: usize,
    /// Reads of `get_encryption_keys`, failed or not.
    key_lookups: usize,
    /// Every read of `get_encryption_keys` fails.
    failing_lookups: bool,
    actions: u8,
    sequence: u32,
}

impl World {
    fn action(&mut self) -> ActionId {
        self.actions += 1;
        ActionId::new([self.actions; ID_LEN])
    }
}

struct Host {
    agent: AgentId,
    world: Rc<RefCell<World>>,
}

impl Host {
    fn handle(&self, function: &str, input: Value) -> Result<Value, CallError> {
        let mut world = self.world.borrow_mut();
        let world = &mut *world;
        let fail = |message: &str| Err(CallError(message.into()));
        match function {
            "whoami" => Ok(to_value(&self.agent).unwrap()),
            "get_encryption_keys" => {
                world.key_lookups += 1;
                if world.failing_lookups {
                    return fail("no peer holds the agent's activity");
                }
                let agent: AgentId = from_value(input).unwrap();
                Ok(to_value(world.bindings.get(&agent).cloned().unwrap_or_default()).unwrap())
            }
            "register_encryption_key" => {
                let input: RegisterKeyInput = from_value(input).unwrap();
                let record = KeyBindingRecord {
                    action: world.action(),
                    author: self.agent.clone(),
                    public_key: input.public_key,
                    key_version: 1,
                };
                world
                    .bindings
                    .entry(self.agent.clone())
                    .or_default()
                    .push(record.clone());
                Ok(to_value(record).unwrap())
            }
            "get_plan_commitments" => {
                let agent: AgentId = from_value(input).unwrap();
                Ok(to_value(world.commitments.get(&agent).cloned().unwrap_or_default()).unwrap())
            }
            "publish_plan_commitment" => {
                let input: PublishCommitmentInput = from_value(input).unwrap();
                let record = PlanCommitmentRecord {
                    action: world.action(),
                    author: self.agent.clone(),
                    plan_digest: input.plan_digest,
                    epoch: input.epoch,
                };
                world
                    .commitments
                    .entry(self.agent.clone())
                    .or_default()
                    .push(record.clone());
                Ok(to_value(record).unwrap())
            }
            "store_private_plan" => Ok(to_value(world.action()).unwrap()),
            "send_sealed" => {
                let input: SendSealedInput = from_value(input).unwrap();
                if world.failing_deliveries > 0 {
                    world.failing_deliveries -= 1;
                    return fail("delivery failed");
                }
                if world.down.contains(&input.recipient) {
                    return fail("recipient unreachable");
                }
                // Chain positions have gaps, because other actions share the chain.
                world.sequence += 3;
                let item = InboxItem {
                    action_seq: world.sequence,
                    sender: self.agent.clone(),
                    packet: input.packet,
                };
                world.inboxes.entry(input.recipient).or_default().push(item);
                Ok(to_value(DeliveryStatus::Stored).unwrap())
            }
            "get_inbox" => {
                if world.failing_reads > 0 {
                    world.failing_reads -= 1;
                    return fail("conductor busy");
                }
                let query: InboxQuery = from_value(input).unwrap();
                let items: Vec<&InboxItem> = world
                    .inboxes
                    .get(&self.agent)
                    .into_iter()
                    .flatten()
                    .filter(|item| item.action_seq > query.after_seq)
                    .take(query.limit as usize)
                    .collect();
                Ok(to_value(items).unwrap())
            }
            other => panic!("unexpected zome call {other}"),
        }
    }
}

impl ZomeCaller for Host {
    async fn call<I, O>(&self, function: &'static str, input: I) -> Result<O, CallError>
    where
        I: Serialize + fmt::Debug + Send + Sync + 'static,
        O: DeserializeOwned + fmt::Debug + 'static,
    {
        let input = to_value(&input).unwrap_or(json!(null));
        self.handle(function, input)
            .map(|output| from_value(output).unwrap())
    }
}

struct Scene {
    world: Rc<RefCell<World>>,
    nodes: Vec<SssNode<Host>>,
    masters: Vec<[u8; 32]>,
    directory: tempfile::TempDir,
}

impl Scene {
    /// One owner, at index 0, and `guardians` guardians.
    async fn new(guardians: u8) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let world = Rc::new(RefCell::new(World::default()));
        let mut nodes = Vec::new();
        let mut masters = Vec::new();
        for byte in 0..=guardians {
            let path = directory.path().join(format!("{byte}.sqlite"));
            let master = *generate_key();
            masters.push(master);
            let key = MasterKey::from_bytes(master).unwrap();
            let host = Host {
                agent: AgentId::new([byte + 1; ID_LEN]),
                world: world.clone(),
            };
            let store = SecureStore::open(&path, key).unwrap();
            let mut node = SssNode::open(host, store).await.unwrap();
            node.ensure_key_registered().await.unwrap();
            nodes.push(node);
        }
        Self {
            world,
            nodes,
            masters,
            directory,
        }
    }

    /// Reopens a node on its store, with nothing carried over in memory.
    async fn restart(&mut self, index: usize) {
        let path = self.directory.path().join(format!("{index}.sqlite"));
        let host = Host {
            agent: AgentId::new([index as u8 + 1; ID_LEN]),
            world: self.world.clone(),
        };
        let key = MasterKey::from_bytes(self.masters[index]).unwrap();
        let store = SecureStore::open(&path, key).unwrap();
        self.nodes[index] = SssNode::open(host, store).await.unwrap();
    }

    fn guardians(&self) -> Vec<AgentId> {
        self.nodes[1..]
            .iter()
            .map(|node| node.agent().clone())
            .collect()
    }

    async fn poll_all(&mut self) {
        for node in &mut self.nodes {
            node.poll().await.unwrap();
        }
    }

    /// Runs enrolment up to the moment the shares reach the guardians' inboxes.
    async fn enrol_to_delivery(&mut self, threshold: u16, secret: &[u8]) -> PlanRef {
        self.enrol_closing_outbox(threshold, secret, None).await
    }

    /// As above, closing one guardian's outbox once it has answered.
    async fn enrol_closing_outbox(
        &mut self,
        threshold: u16,
        secret: &[u8],
        closed: Option<usize>,
    ) -> PlanRef {
        let guardians = self.guardians();
        let plan = self.nodes[0]
            .create_recovery_plan(&guardians, threshold, None, None)
            .await
            .unwrap();
        self.nodes[0].invite_guardians(plan).await.unwrap();
        for guardian in &mut self.nodes[1..] {
            guardian.poll().await.unwrap();
            guardian.accept_guardian_role(plan).await.unwrap();
        }
        if let Some(index) = closed {
            self.nodes[index].engine().set_outbox_limit(0);
        }
        self.nodes[0].poll().await.unwrap();
        self.nodes[0].distribute_shares(plan, secret).await.unwrap();
        plan
    }
}

fn shares_stored(report: &PollReport) -> usize {
    report
        .events
        .iter()
        .filter(|event| matches!(event, Event::ShareStored { .. }))
        .count()
}

#[tokio::test]
async fn a_share_meeting_a_full_outbox_survives_and_recovery_completes() {
    let mut scene = Scene::new(5).await;
    let secret = generate_key().to_vec();
    // The guardian's outbox fills while the owner's share is on its way.
    let plan = scene.enrol_closing_outbox(3, &secret, Some(1)).await;
    let inbox_before = scene.nodes[1].engine().inbox_cursor().unwrap();

    let report = scene.nodes[1].poll().await.unwrap();
    assert!(
        matches!(report.stalled, Some(Error::OutboxFull)),
        "{report:?}"
    );
    assert_eq!(shares_stored(&report), 0);
    assert!(report.rejected.is_empty(), "{:?}", report.rejected);
    assert_eq!(
        scene.nodes[1].engine().inbox_cursor().unwrap(),
        inbox_before
    );

    // Still no room: still no progress, and still nothing lost.
    let report = scene.nodes[1].poll().await.unwrap();
    assert!(matches!(report.stalled, Some(Error::OutboxFull)));

    scene.nodes[1].engine().set_outbox_limit(4096);
    let report = scene.nodes[1].poll().await.unwrap();
    assert!(report.stalled.is_none());
    assert_eq!(shares_stored(&report), 1);

    // Reading the whole inbox again stores nothing twice.
    scene.nodes[1].engine().set_inbox_cursor(0).unwrap();
    let report = scene.nodes[1].poll().await.unwrap();
    assert_eq!(shares_stored(&report), 0);
    assert!(report.events.contains(&Event::Duplicate));
    assert!(report.rejected.is_empty(), "{:?}", report.rejected);

    scene.poll_all().await;
    scene.poll_all().await;
    let status = scene.nodes[0].get_recovery_plan_status(plan).unwrap();
    assert_eq!(status.acknowledged.len(), 5);

    let request = scene.nodes[0]
        .request_recovery(plan.plan_id, HOUR_MS)
        .await
        .unwrap();
    for index in [1, 2, 3] {
        scene.nodes[index].poll().await.unwrap();
        scene.nodes[index]
            .approve_recovery_request(request)
            .await
            .unwrap();
    }
    scene.nodes[0].poll().await.unwrap();
    let recovered = scene.nodes[0].complete_recovery(&request).unwrap();
    assert_eq!(recovered.as_slice(), secret.as_slice());
}

#[tokio::test]
async fn a_failed_inbox_read_loses_nothing() {
    let mut scene = Scene::new(2).await;
    scene.enrol_to_delivery(2, &[7; 32]).await;
    let cursor = scene.nodes[1].engine().inbox_cursor().unwrap();
    scene.world.borrow_mut().failing_reads = 1;
    assert!(scene.nodes[1].poll().await.is_err());
    assert_eq!(scene.nodes[1].engine().inbox_cursor().unwrap(), cursor);
    let report = scene.nodes[1].poll().await.unwrap();
    assert_eq!(shares_stored(&report), 1);
}

/// Queues one invitation for each of the owner's guardians, undelivered.
async fn queued_invitations(guardians: u8) -> Scene {
    let mut scene = Scene::new(guardians).await;
    let ids = scene.guardians();
    let plan = scene.nodes[0]
        .create_recovery_plan(&ids, 2, None, None)
        .await
        .unwrap();
    scene.world.borrow_mut().down = ids.into_iter().collect();
    scene.nodes[0].invite_guardians(plan).await.unwrap();
    scene
}

#[tokio::test]
async fn one_packet_failing_twice_is_one_packet_left() {
    let mut scene = queued_invitations(2).await;
    let first = scene.guardians()[0].clone();
    scene
        .world
        .borrow_mut()
        .down
        .retain(|agent| *agent == first);
    scene.nodes[0].poll().await.unwrap();

    let report = scene.nodes[0].poll().await.unwrap();
    assert_eq!(report.unsent, 1, "{report:?}");
    let failures = report
        .deliveries
        .iter()
        .filter(|attempt| attempt.error.is_some())
        .count();
    assert_eq!(failures, 2, "each of the poll's two flushes tried once");
}

#[tokio::test]
async fn a_failure_followed_by_success_leaves_nothing_unsent() {
    let mut scene = queued_invitations(2).await;
    scene.world.borrow_mut().down.clear();
    scene.world.borrow_mut().failing_deliveries = 1;
    let report = scene.nodes[0].poll().await.unwrap();
    assert_eq!((report.sent, report.unsent), (2, 0), "{report:?}");
    assert_eq!(report.deliveries.len(), 3, "the failed packet is retried");
    assert!(report.deliveries[0].error.is_some());
}

#[tokio::test]
async fn several_pending_packets_are_counted_once_each() {
    let mut scene = queued_invitations(3).await;
    let report = scene.nodes[0].poll().await.unwrap();
    assert_eq!((report.sent, report.unsent), (0, 3), "{report:?}");
    assert_eq!(report.deliveries.len(), 6);
}

#[tokio::test]
async fn a_full_drain_leaves_nothing_unsent() {
    let mut scene = queued_invitations(3).await;
    scene.world.borrow_mut().down.clear();
    let report = scene.nodes[0].poll().await.unwrap();
    assert_eq!((report.sent, report.unsent), (3, 0), "{report:?}");
    assert_eq!(report.deliveries.len(), 3);
}

#[tokio::test]
async fn a_transient_error_clears_on_a_later_poll() {
    let mut scene = queued_invitations(2).await;
    let report = scene.nodes[0].poll().await.unwrap();
    assert_eq!(report.unsent, 2);
    scene.world.borrow_mut().down.clear();
    let report = scene.nodes[0].poll().await.unwrap();
    assert_eq!((report.sent, report.unsent), (2, 0), "{report:?}");
}

const DAY_MS: u64 = 24 * HOUR_MS;

/// Takes an agent's bindings off the DHT, returning them.
fn hide_bindings(scene: &Scene, index: usize) -> Vec<KeyBindingRecord> {
    let agent = AgentId::new([index as u8 + 1; ID_LEN]);
    scene
        .world
        .borrow_mut()
        .bindings
        .remove(&agent)
        .unwrap_or_default()
}

#[tokio::test]
async fn a_share_whose_sender_key_stays_missing_for_a_week_is_not_lost() {
    let mut scene = Scene::new(3).await;
    let secret = generate_key().to_vec();
    let plan = scene.enrol_to_delivery(2, &secret).await;
    // Delivered, so the owner has forgotten it, and a new process has no cached key.
    scene.restart(1).await;
    let bindings = hide_bindings(&scene, 0);
    let start = now();

    let first = scene.nodes[1].poll_at(start).await.unwrap();
    assert_eq!(first.deferred, 1, "{first:?}");
    assert_eq!(shares_stored(&first), 0);

    let mut time = start;
    while time < start + 8 * DAY_MS {
        time += HOUR_MS;
        let report = scene.nodes[1].poll_at(time).await.unwrap();
        assert_eq!(report.deferred, 1, "{report:?}");
        assert!(report.rejected.is_empty());
        assert!(report.overflowed.is_empty());
    }
    let held = scene.nodes[1].quarantine().unwrap();
    assert!(held[0].1.attempts >= 64, "{:?}", held[0].1);

    scene.restart(1).await;
    let report = scene.nodes[1].poll_at(time).await.unwrap();
    assert_eq!(report.deferred, 1);

    let owner = AgentId::new([1; ID_LEN]);
    scene.world.borrow_mut().bindings.insert(owner, bindings);
    time += HOUR_MS;
    let report = scene.nodes[1].poll_at(time).await.unwrap();
    assert_eq!(shares_stored(&report), 1, "{report:?}");
    assert_eq!(report.deferred, 0);

    scene.poll_all().await;
    scene.poll_all().await;
    let request = scene.nodes[0]
        .request_recovery(plan.plan_id, HOUR_MS)
        .await
        .unwrap();
    for index in [1, 2] {
        scene.nodes[index].poll().await.unwrap();
        scene.nodes[index]
            .approve_recovery_request(request)
            .await
            .unwrap();
    }
    scene.nodes[0].poll().await.unwrap();
    let recovered = scene.nodes[0].complete_recovery(&request).unwrap();
    assert_eq!(recovered.as_slice(), secret.as_slice());
}

#[tokio::test]
async fn a_recovery_request_read_before_the_share_becomes_actionable_in_one_poll() {
    let mut scene = Scene::new(2).await;
    let secret = generate_key().to_vec();
    let guardians = scene.guardians();
    let plan = scene.nodes[0]
        .create_recovery_plan(&guardians, 2, None, None)
        .await
        .unwrap();
    scene.nodes[0].invite_guardians(plan).await.unwrap();
    for guardian in &mut scene.nodes[1..] {
        guardian.poll().await.unwrap();
        guardian.accept_guardian_role(plan).await.unwrap();
    }
    scene.nodes[0].poll().await.unwrap();
    scene.nodes[0]
        .distribute_shares(plan, &secret)
        .await
        .unwrap();
    let request = scene.nodes[0]
        .request_recovery(plan.plan_id, HOUR_MS)
        .await
        .unwrap();
    // The conductor stored the two messages in the order that causes trouble.
    {
        let mut world = scene.world.borrow_mut();
        for guardian in &guardians {
            let inbox = world.inboxes.get_mut(guardian).unwrap();
            let (first, second) = (inbox[1].action_seq, inbox[2].action_seq);
            inbox.swap(1, 2);
            inbox[1].action_seq = first;
            inbox[2].action_seq = second;
        }
    }
    for index in [1, 2] {
        let report = scene.nodes[index].poll().await.unwrap();
        assert_eq!(shares_stored(&report), 1, "{report:?}");
        assert!(report.rejected.is_empty(), "{:?}", report.rejected);
        assert_eq!(report.deferred, 0);
        assert!(
            report
                .events
                .iter()
                .any(|event| matches!(event, Event::RecoveryRequested(_))),
            "{report:?}"
        );
        scene.nodes[index]
            .approve_recovery_request(request)
            .await
            .unwrap();
    }
    scene.nodes[0].poll().await.unwrap();
    let recovered = scene.nodes[0].complete_recovery(&request).unwrap();
    assert_eq!(recovered.as_slice(), secret.as_slice());
}

#[tokio::test]
async fn messages_that_do_not_fit_are_reported_and_cost_one_lookup_a_poll() {
    let mut scene = Scene::new(2).await;
    let owner = scene.nodes[0].agent().clone();
    let ids = scene.guardians();
    // Two plans: two messages from one sender, and room for one.
    let mut plans = Vec::new();
    for _ in 0..2 {
        plans.push(
            scene.nodes[0]
                .create_recovery_plan(&ids, 2, None, None)
                .await
                .unwrap(),
        );
    }
    hide_bindings(&scene, 0);
    scene.restart(1).await;
    scene.nodes[1].engine().set_quarantine_limits(8, 1);
    for plan in plans {
        scene.nodes[0].invite_guardians(plan).await.unwrap();
    }

    scene.world.borrow_mut().key_lookups = 0;
    let report = scene.nodes[1].poll().await.unwrap();
    assert_eq!(report.deferred, 1, "{report:?}");
    assert_eq!(report.overflowed.len(), 1, "{report:?}");
    assert_eq!(report.overflowed[0].0, owner);
    assert_eq!(scene.world.borrow().key_lookups, 1);

    // What did not fit is seen again on every poll, until an operator acts.
    let report = scene.nodes[1].poll().await.unwrap();
    assert_eq!(report.overflowed.len(), 1, "{report:?}");
    let held = scene.nodes[1].quarantine().unwrap();
    assert!(scene.nodes[1].discard_quarantined(held[0].0).unwrap());
    let report = scene.nodes[1].poll().await.unwrap();
    assert!(report.overflowed.is_empty(), "{report:?}");
    assert_eq!(report.deferred, 1);
}

/// Publishes another binding for an agent, as a reinstallation that lost track of
/// its first binding would. `key` defaults to the agent's current key.
fn bind_again(scene: &Scene, index: usize, key: Option<[u8; 32]>) -> KeyBindingRecord {
    let agent = AgentId::new([index as u8 + 1; ID_LEN]);
    let mut world = scene.world.borrow_mut();
    let first = world.bindings[&agent][0].clone();
    let again = KeyBindingRecord {
        action: world.action(),
        public_key: key.unwrap_or(first.public_key),
        ..first
    };
    world.bindings.get_mut(&agent).unwrap().push(again.clone());
    again
}

async fn enrolled(scene: &mut Scene, secret: &[u8]) -> PlanRef {
    let plan = scene.enrol_to_delivery(2, secret).await;
    scene.poll_all().await;
    scene.poll_all().await;
    plan
}

/// Sends a request citing `binding` and has guardian 1 read it.
async fn request_citing(
    scene: &mut Scene,
    plan: PlanRef,
    binding: &ActionId,
    ttl_ms: u64,
) -> ([u8; 32], PollReport) {
    scene.nodes[0].engine().set_key_binding(binding).unwrap();
    let request = scene.nodes[0]
        .request_recovery(plan.plan_id, ttl_ms)
        .await
        .unwrap();
    let report = scene.nodes[1].poll().await.unwrap();
    (request, report)
}

fn requested(report: &PollReport, request: [u8; 32]) -> bool {
    report.events.iter().any(
        |event| matches!(event, Event::RecoveryRequested(pending) if pending.request_id == request),
    )
}

#[tokio::test]
async fn a_request_citing_either_of_two_bindings_of_its_key_is_authenticated() {
    let mut scene = Scene::new(2).await;
    let secret = generate_key().to_vec();
    let plan = enrolled(&mut scene, &secret).await;
    let owner = scene.nodes[0].agent().clone();
    let first = scene.world.borrow().bindings[&owner][0].clone();
    let second = bind_again(&scene, 0, None);

    // Each binding, from an empty cache and a full one, in either lookup order.
    let mut last = None;
    for (cited, restart, reversed) in [
        (&first, true, false),
        (&second, false, false),
        (&first, false, false),
        (&second, true, true),
        (&first, true, true),
        (&first, false, false),
    ] {
        if restart {
            scene.restart(1).await;
        }
        if reversed {
            scene
                .world
                .borrow_mut()
                .bindings
                .get_mut(&owner)
                .unwrap()
                .reverse();
        }
        let (request, report) = request_citing(&mut scene, plan, &cited.action, HOUR_MS).await;
        assert!(report.rejected.is_empty(), "{:?}", report.rejected);
        assert!(requested(&report, request), "{report:?}");
        last = Some(request);
    }

    let request = last.unwrap();
    scene.nodes[2].poll().await.unwrap();
    for index in [1, 2] {
        scene.nodes[index]
            .approve_recovery_request(request)
            .await
            .unwrap();
    }
    scene.nodes[0].poll().await.unwrap();
    let recovered = scene.nodes[0].complete_recovery(&request).unwrap();
    assert_eq!(recovered.as_slice(), secret.as_slice());
}

#[tokio::test]
async fn a_request_citing_a_binding_that_is_not_its_own_is_never_acted_on() {
    let mut scene = Scene::new(2).await;
    let plan = enrolled(&mut scene, generate_key().as_slice()).await;
    let owner = scene.nodes[0].agent().clone();

    // A binding of the owner's, for another key.
    let other_key = sss_holochain::sss_native::channel::ChannelKey::generate().public_key();
    let other = bind_again(&scene, 0, Some(other_key));
    let (_, report) = request_citing(&mut scene, plan, &other.action, HOUR_MS).await;
    // The guardian had not seen that binding: it looks again at the next poll.
    assert_eq!(report.deferred, 1, "{report:?}");
    let report = scene.nodes[1].poll().await.unwrap();
    assert!(
        matches!(report.rejected.as_slice(), [(_, Error::UntrustedSenderKey)]),
        "{report:?}"
    );
    assert_eq!(report.deferred, 0, "{report:?}");

    // A binding of the right key, published by someone else.
    let foreign = {
        let mut world = scene.world.borrow_mut();
        let mut foreign = world.bindings[&owner][0].clone();
        foreign.action = world.action();
        foreign.author = AgentId::new([3; ID_LEN]);
        world
            .bindings
            .entry(foreign.author.clone())
            .or_default()
            .push(foreign.clone());
        foreign
    };
    let (_, report) = request_citing(&mut scene, plan, &foreign.action, HOUR_MS).await;
    assert!(report
        .events
        .iter()
        .all(|event| !matches!(event, Event::RecoveryRequested(_))));

    // An action that no one published.
    let (_, report) = request_citing(
        &mut scene,
        plan,
        &ActionId::new([0xee; ID_LEN]),
        2 * 60 * 1000,
    )
    .await;
    assert!(report
        .events
        .iter()
        .all(|event| !matches!(event, Event::RecoveryRequested(_))));

    // Neither is ever acted on, and both are gone once their requests lapse.
    let later = now() + HOUR_MS + 1;
    let report = scene.nodes[1].poll_at(later).await.unwrap();
    assert!(report
        .events
        .iter()
        .all(|event| !matches!(event, Event::RecoveryRequested(_))));
    assert_eq!(report.deferred, 0, "{report:?}");
    assert!(scene.nodes[1].pending_approvals().unwrap().is_empty());
}

fn key_lookups(scene: &Scene) -> usize {
    scene.world.borrow().key_lookups
}

/// Has the owner publish a second binding of its key, which guardian 1 has not
/// seen, and makes every binding lookup fail. Guardian 1 can then open the owner's
/// messages, but cannot find the binding a request cites.
async fn unseen_binding_unreachable(scene: &mut Scene) -> (PlanRef, KeyBindingRecord) {
    let plan = enrolled(scene, generate_key().as_slice()).await;
    let second = bind_again(scene, 0, None);
    scene.world.borrow_mut().failing_lookups = true;
    (plan, second)
}

#[tokio::test]
async fn a_failed_binding_lookup_waits_for_a_retry_and_ends_with_the_request() {
    let mut scene = Scene::new(2).await;
    let (plan, second) = unseen_binding_unreachable(&mut scene).await;
    let ttl = 2 * 60 * 1000;
    let (_, report) = request_citing(&mut scene, plan, &second.action, ttl).await;
    assert_eq!(report.deferred, 1, "{report:?}");
    let start = now();
    scene.world.borrow_mut().key_lookups = 0;

    // Held, the request has its sender looked up once. Until it is tried again on
    // its schedule, a failure is not repeated.
    for step in 1..=5 {
        scene.nodes[1].poll_at(start + step).await.unwrap();
    }
    assert_eq!(key_lookups(&scene), 1);

    // Each retry asks once more, so the schedule bounds the lookups.
    let mut time = start;
    let mut expired = false;
    while time < start + ttl + 10_000 {
        time += 1000;
        let report = scene.nodes[1].poll_at(time).await.unwrap();
        expired |= matches!(report.rejected.as_slice(), [(_, Error::RequestExpired)]);
    }
    assert!(expired);
    assert!(key_lookups(&scene) <= 10, "{}", key_lookups(&scene));
    assert!(scene.nodes[1].quarantine().unwrap().is_empty());

    // Lapsed, it costs nothing more.
    scene.world.borrow_mut().key_lookups = 0;
    for _ in 0..20 {
        time += HOUR_MS;
        scene.nodes[1].poll_at(time).await.unwrap();
    }
    assert_eq!(key_lookups(&scene), 0);
}

#[tokio::test]
async fn a_request_past_its_deadline_has_no_binding_looked_up() {
    let mut scene = Scene::new(2).await;
    let (plan, second) = unseen_binding_unreachable(&mut scene).await;
    let ttl = 2 * 60 * 1000;
    let (_, report) = request_citing(&mut scene, plan, &second.action, ttl).await;
    assert_eq!(report.deferred, 1, "{report:?}");
    scene.world.borrow_mut().key_lookups = 0;

    // Its sender was to be looked up at this poll, but it has lapsed: it is judged,
    // and no one is asked.
    let report = scene.nodes[1].poll_at(now() + ttl).await.unwrap();
    assert!(
        matches!(report.rejected.as_slice(), [(_, Error::RequestExpired)]),
        "{report:?}"
    );
    assert_eq!(key_lookups(&scene), 0);
}

#[tokio::test]
async fn waiting_requests_share_binding_lookups_which_end_with_the_last_discarded() {
    let mut scene = Scene::new(2).await;
    let (plan, second) = unseen_binding_unreachable(&mut scene).await;
    scene.nodes[0]
        .engine()
        .set_key_binding(&second.action)
        .unwrap();
    for _ in 0..2 {
        scene.nodes[0]
            .request_recovery(plan.plan_id, HOUR_MS)
            .await
            .unwrap();
    }
    let report = scene.nodes[1].poll().await.unwrap();
    assert_eq!(report.deferred, 2, "{report:?}");
    let start = now();
    scene.world.borrow_mut().key_lookups = 0;

    // Two requests from one sender: one lookup, not repeated.
    for step in 1..=3 {
        scene.nodes[1].poll_at(start + step).await.unwrap();
    }
    assert_eq!(key_lookups(&scene), 1);

    // Both are retried and held again, and one is discarded. The other still waits,
    // so its sender is looked up.
    scene.nodes[1].poll_at(start + 5000).await.unwrap();
    let held = scene.nodes[1].quarantine().unwrap();
    assert_eq!(held.len(), 2, "{held:?}");
    assert!(scene.nodes[1].discard_quarantined(held[0].0).unwrap());
    scene.nodes[1].poll_at(start + 5001).await.unwrap();
    assert_eq!(key_lookups(&scene), 2);

    // The other is retried and held again, then discarded: no lookup follows.
    scene.nodes[1].poll_at(start + 20_000).await.unwrap();
    let held = scene.nodes[1].quarantine().unwrap();
    assert_eq!(held.len(), 1, "{held:?}");
    assert!(held[0].1.attempts >= 3, "{:?}", held[0].1);
    assert!(scene.nodes[1].discard_quarantined(held[0].0).unwrap());
    for step in 1..=10 {
        scene.nodes[1].poll_at(start + 20_000 + step).await.unwrap();
    }
    assert_eq!(key_lookups(&scene), 2);
}

#[tokio::test]
async fn a_request_whose_binding_lookups_failed_is_acted_on_once_they_succeed() {
    let mut scene = Scene::new(2).await;
    let secret = generate_key().to_vec();
    let plan = enrolled(&mut scene, &secret).await;
    let second = bind_again(&scene, 0, None);
    scene.world.borrow_mut().failing_lookups = true;
    let (request, report) = request_citing(&mut scene, plan, &second.action, HOUR_MS).await;
    assert_eq!(report.deferred, 1, "{report:?}");
    let start = now();
    scene.nodes[1].poll_at(start + 1).await.unwrap();

    // The DHT recovers between retries: nothing asks until the next one.
    scene.world.borrow_mut().failing_lookups = false;
    scene.world.borrow_mut().key_lookups = 0;
    let report = scene.nodes[1].poll_at(start + 2).await.unwrap();
    assert_eq!(report.deferred, 1, "{report:?}");
    assert_eq!(key_lookups(&scene), 0);

    // The retry holds it again, the next poll finds the binding, and that wakes it.
    let report = scene.nodes[1].poll_at(start + 1000).await.unwrap();
    assert_eq!(report.deferred, 1, "{report:?}");
    let report = scene.nodes[1].poll_at(start + 1001).await.unwrap();
    assert!(requested(&report, request), "{report:?}");
    assert_eq!(report.deferred, 0, "{report:?}");

    // The other guardian, which never had a failure, and recovery completes.
    let report = scene.nodes[2].poll().await.unwrap();
    assert_eq!(report.deferred, 1, "{report:?}");
    let report = scene.nodes[2].poll().await.unwrap();
    assert!(requested(&report, request), "{report:?}");
    for index in [1, 2] {
        scene.nodes[index]
            .approve_recovery_request(request)
            .await
            .unwrap();
    }
    scene.nodes[0].poll().await.unwrap();
    let recovered = scene.nodes[0].complete_recovery(&request).unwrap();
    assert_eq!(recovered.as_slice(), secret.as_slice());
}
