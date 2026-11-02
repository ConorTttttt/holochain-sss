//! An in-memory network of engines. This is a simulation: it exercises the state
//! machines and adversarial inputs, and says nothing about real conductors.
#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};

use sss_native::channel::ChannelKey;
use sss_native::engine::{Engine, Event, Inbound, PlanOptions, PlanRef};
use sss_native::keys::MasterKey;
use sss_native::protocol::api::KeyBindingRecord;
use sss_native::protocol::{
    ActionId, AgentId, GuardianCandidate, MessageContext, MessageKind, RecoveryRequestBody,
    SealedPacket, ID_LEN, PROTOCOL_VERSION,
};
use sss_native::store::SecureStore;

pub const NOW: u64 = 1_800_000_000_000;
pub const HOUR: u64 = 60 * 60 * 1000;

pub fn agent(byte: u8) -> AgentId {
    AgentId::new([byte; ID_LEN])
}

/// One participant. `key` is a copy of the channel secret that only a test can
/// have, so that a test can act as this participant turning malicious.
pub struct Node {
    pub engine: Engine,
    pub agent: AgentId,
    pub key: ChannelKey,
    pub binding: KeyBindingRecord,
    pub path: PathBuf,
    pub master: [u8; 32],
}

impl Node {
    pub fn create(directory: &Path, id: u8) -> Self {
        let master = *sss_native::generate_key();
        let path = directory.join(format!("node-{id}.sqlite"));
        let mut store = SecureStore::open(&path, MasterKey::from_bytes(master).unwrap()).unwrap();
        let key = ChannelKey::generate();
        let secret = key.to_secret_bytes();
        store
            .transaction(|tx| tx.put_record("identity", b"channel-key", secret.as_slice()))
            .unwrap();
        let agent = agent(id);
        let mut engine = Engine::open(store, agent.clone()).unwrap();
        assert_eq!(engine.encryption_key(), key.public_key());
        let binding = KeyBindingRecord {
            action: ActionId::new([id ^ 0xff; ID_LEN]),
            author: agent.clone(),
            public_key: key.public_key(),
            key_version: 1,
        };
        engine.set_key_binding(&binding.action).unwrap();
        Self {
            engine,
            agent,
            key,
            binding,
            path,
            master,
        }
    }

    /// Drops the engine, closing the database, and opens it again.
    pub fn restart(&mut self) {
        let store =
            SecureStore::open(&self.path, MasterKey::from_bytes(self.master).unwrap()).unwrap();
        let placeholder = std::mem::replace(
            &mut self.engine,
            Engine::open(store, self.agent.clone()).unwrap(),
        );
        drop(placeholder);
    }

    /// The destination key of a request this guardian holds, from its store.
    pub fn destination_of(&self, request_id: [u8; 32]) -> [u8; 32] {
        let mut store =
            SecureStore::open(&self.path, MasterKey::from_bytes(self.master).unwrap()).unwrap();
        let record = store
            .transaction(|tx| tx.get_record("requests", &request_id))
            .unwrap()
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&record).unwrap();
        let body: Vec<u8> = serde_json::from_value(value["body"].clone()).unwrap();
        RecoveryRequestBody::from_bytes(&body)
            .unwrap()
            .destination_key
    }

    pub fn candidate(&self) -> GuardianCandidate {
        (
            self.agent.clone(),
            self.key.public_key(),
            self.binding.action.clone(),
        )
    }
}

/// `nodes[0]` is the owner; the rest are guardians.
pub struct Net {
    pub nodes: Vec<Node>,
    pub queues: BTreeMap<AgentId, VecDeque<(AgentId, SealedPacket)>>,
    pub offline: Vec<AgentId>,
    _directory: tempfile::TempDir,
}

impl Net {
    pub fn new(guardians: u8) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let nodes = (0..=guardians)
            .map(|i| Node::create(directory.path(), i + 1))
            .collect();
        Self {
            nodes,
            queues: BTreeMap::new(),
            offline: Vec::new(),
            _directory: directory,
        }
    }

    pub fn directory(&self) -> &Path {
        self._directory.path()
    }

    pub fn guardian_candidates(&self) -> Vec<GuardianCandidate> {
        self.nodes[1..].iter().map(Node::candidate).collect()
    }

    pub fn options(&self, threshold: u16) -> PlanOptions {
        PlanOptions {
            guardians: self.guardian_candidates(),
            threshold,
            required_acceptances: None,
            requesters: None,
        }
    }

    pub fn index_of(&self, agent: &AgentId) -> usize {
        self.nodes
            .iter()
            .position(|node| node.agent == *agent)
            .unwrap()
    }

    /// Moves every deliverable packet from outboxes to receive queues.
    pub fn flush(&mut self) {
        for node in &mut self.nodes {
            for outbound in node.engine.pending_outbound(NOW).unwrap() {
                if self.offline.contains(&outbound.recipient) {
                    continue;
                }
                node.engine.mark_delivered(outbound.id).unwrap();
                self.queues
                    .entry(outbound.recipient)
                    .or_default()
                    .push_back((node.agent.clone(), outbound.packet));
            }
        }
    }

    /// Delivers everything until the network is quiet, panicking on any rejection.
    pub fn settle(&mut self) -> Vec<Event> {
        let mut events = Vec::new();
        loop {
            self.flush();
            let mut delivered = false;
            let targets: Vec<AgentId> = self.queues.keys().cloned().collect();
            for target in targets {
                if self.offline.contains(&target) {
                    continue;
                }
                while let Some((sender, packet)) = self.queues.get_mut(&target).unwrap().pop_front()
                {
                    delivered = true;
                    let event = self.deliver(&target, &sender, packet).unwrap();
                    events.push(event);
                }
            }
            if !delivered {
                return events;
            }
        }
    }

    pub fn deliver(
        &mut self,
        target: &AgentId,
        sender: &AgentId,
        packet: SealedPacket,
    ) -> sss_native::Result<Event> {
        let binding = self.nodes[self.index_of(sender)].binding.clone();
        let index = self.index_of(target);
        self.nodes[index].engine.handle_inbound(
            Inbound {
                sender: sender.clone(),
                packet,
                sender_bindings: vec![binding],
            },
            NOW,
        )
    }

    /// Runs enrolment and distribution to completion.
    pub fn enrol(&mut self, threshold: u16, secret: &[u8]) -> PlanRef {
        let options = self.options(threshold);
        let plan = self.nodes[0].engine.create_recovery_plan(options).unwrap();
        self.enrol_existing(plan, secret);
        plan
    }

    pub fn enrol_existing(&mut self, plan: PlanRef, secret: &[u8]) {
        self.nodes[0].engine.invite_guardians(plan, NOW).unwrap();
        self.settle();
        for node in &mut self.nodes[1..] {
            node.engine.accept_guardian_role(plan, NOW).unwrap();
        }
        self.settle();
        self.nodes[0]
            .engine
            .distribute_shares(plan, secret, NOW)
            .unwrap();
        self.settle();
    }

    /// Guardian node indices, as share-holding order is by sorted agent key and
    /// node ids ascend, so `nodes[i]` holds share `i`.
    pub fn approve(&mut self, guardians: &[usize], request_id: [u8; 32]) {
        for guardian in guardians {
            self.nodes[*guardian]
                .engine
                .approve_recovery_request(request_id, NOW)
                .unwrap();
        }
        self.settle();
    }
}

/// Seals a message as `from`, bypassing the engine, as an attacker would.
#[allow(clippy::too_many_arguments)]
pub fn forge(
    from: &Node,
    kind: MessageKind,
    plan: PlanRef,
    request_id: [u8; 32],
    claimed_sender: &AgentId,
    recipient: &AgentId,
    sequence: u64,
    recipient_key: &[u8; 32],
    payload: &[u8],
) -> SealedPacket {
    let context = MessageContext {
        protocol_version: PROTOCOL_VERSION,
        kind,
        plan_id: plan.plan_id,
        epoch: plan.epoch,
        sequence,
        request_id,
        sender: claimed_sender.clone(),
        recipient: recipient.clone(),
    };
    from.key.seal(&context, payload, recipient_key).unwrap()
}
