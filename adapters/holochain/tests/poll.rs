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
    _directory: tempfile::TempDir,
}

impl Scene {
    /// One owner, at index 0, and `guardians` guardians.
    async fn new(guardians: u8) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let world = Rc::new(RefCell::new(World::default()));
        let mut nodes = Vec::new();
        for byte in 0..=guardians {
            let path = directory.path().join(format!("{byte}.sqlite"));
            let key = MasterKey::from_bytes(*generate_key()).unwrap();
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
            _directory: directory,
        }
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
