//! The inbox between real conductors: concurrent delivery, and a recipient that
//! cannot process what it received.

use futures::future::join_all;
use sss_holochain::sss_native::channel::ChannelKey;
use sss_holochain::sss_native::engine::Event;
use sss_holochain::sss_native::protocol::api::{
    DeliveryStatus, InboxItem, InboxQuery, SendSealedInput,
};
use sss_holochain::sss_native::protocol::{
    AgentId, MessageContext, MessageKind, SealedPacket, PROTOCOL_VERSION,
};
use sss_holochain::sss_native::{generate_key, Error, Wait};
use sss_holochain::PollReport;
use sss_integration::{with_conductors, Network, RETRIED_DELIVERY_WAIT, WAIT};

const HOUR_MS: u64 = 60 * 60 * 1000;
/// From the coordinator zome.
const MAX_INBOX_PER_SENDER: usize = 512;
/// Passes an outbox would make over packets refused by a moved chain head.
const OUTBOX_PASSES: usize = 8;

/// A distinct, well-formed packet. Its contents never matter to the zome.
fn packet(sequence: u64) -> SealedPacket {
    let context = MessageContext {
        protocol_version: PROTOCOL_VERSION,
        kind: MessageKind::Invite,
        plan_id: [1; 32],
        epoch: 1,
        sequence,
        request_id: [0; 32],
        sender: AgentId::new([2; 39]),
        recipient: AgentId::new([3; 39]),
    };
    ChannelKey::generate()
        .seal(&context, b"payload", &ChannelKey::generate().public_key())
        .unwrap()
}

async fn send(
    net: &Network,
    sender: usize,
    recipient: usize,
    packet: SealedPacket,
) -> Result<DeliveryStatus, String> {
    let input = SendSealedInput {
        recipient: net.agents[recipient].agent_id.clone(),
        packet,
    };
    net.conductors[sender]
        .call_fallible(&net.agents[sender].cell.zome("sss"), "send_sealed", input)
        .await
        .map_err(|error| error.to_string())
}

/// Sends every `(sender, packet)` to `recipient` at once, and again for those
/// refused only by a conflict, as outboxes would. Returns the final results.
async fn deliver(
    net: &Network,
    recipient: usize,
    mut pending: Vec<(usize, SealedPacket)>,
) -> Vec<Result<DeliveryStatus, String>> {
    let mut finished = Vec::new();
    for _ in 0..OUTBOX_PASSES {
        let attempts = pending
            .iter()
            .map(|(sender, packet)| send(net, *sender, recipient, packet.clone()));
        let results = join_all(attempts).await;
        let mut retry = Vec::new();
        for (item, result) in pending.into_iter().zip(results) {
            match result {
                Err(error) if error.contains("kept moving") => retry.push(item),
                other => finished.push(other),
            }
        }
        pending = retry;
        if pending.is_empty() {
            break;
        }
    }
    assert!(pending.is_empty(), "retries must not run out at this load");
    finished
}

async fn inbox(net: &Network, index: usize) -> Vec<InboxItem> {
    let query = InboxQuery {
        after_seq: 0,
        limit: u32::MAX,
    };
    net.conductors[index]
        .call_fallible(&net.agents[index].cell.zome("sss"), "get_inbox", query)
        .await
        .unwrap()
}

fn count(results: &[Result<DeliveryStatus, String>], status: DeliveryStatus) -> usize {
    results
        .iter()
        .filter(|result| result.as_ref().ok() == Some(&status))
        .count()
}

#[test]
fn concurrent_deliveries_cannot_pass_the_inbox_limits() {
    with_conductors(async {
        let net = Network::start(4, "sss-concurrent").await;

        // Distinct messages from several senders all arrive, once each.
        let mut sequence = 0;
        let mut burst = Vec::new();
        for sender in 1..4 {
            for _ in 0..4 {
                sequence += 1;
                burst.push((sender, packet(sequence)));
            }
        }
        let results = deliver(&net, 0, burst.clone()).await;
        assert_eq!(count(&results, DeliveryStatus::Stored), 12, "{results:?}");
        let stored = inbox(&net, 0).await;
        assert_eq!(stored.len(), 12);
        for (_, packet) in &burst {
            let copies = stored.iter().filter(|item| item.packet == *packet);
            assert_eq!(copies.count(), 1);
        }

        // Copies of one message, offered together, are stored once.
        let copy = packet(1000);
        let copies = vec![(1, copy.clone()); 8];
        let results = deliver(&net, 0, copies).await;
        assert_eq!(count(&results, DeliveryStatus::Stored), 1, "{results:?}");
        assert_eq!(count(&results, DeliveryStatus::AlreadyStored), 7);
        let stored = inbox(&net, 0).await;
        assert_eq!(stored.iter().filter(|item| item.packet == copy).count(), 1);

        // A sender with room for three cannot fit eight by sending them together.
        let room = 3;
        let from_one = stored
            .iter()
            .filter(|item| item.sender == net.agents[1].agent_id);
        for _ in from_one.count()..MAX_INBOX_PER_SENDER - room {
            sequence += 1;
            send(&net, 1, 0, packet(sequence)).await.unwrap();
        }
        let burst = (0..8).map(|offset| (1, packet(2000 + offset))).collect();
        let results = deliver(&net, 0, burst).await;
        assert_eq!(count(&results, DeliveryStatus::Stored), room, "{results:?}");
        let refused = results
            .iter()
            .filter(|result| matches!(result, Err(error) if error.contains("quota")))
            .count();
        assert_eq!(refused, 8 - room, "{results:?}");
        let stored = inbox(&net, 0).await;
        assert_eq!(
            stored
                .iter()
                .filter(|item| item.sender == net.agents[1].agent_id)
                .count(),
            MAX_INBOX_PER_SENDER
        );

        // Another sender's quota is its own.
        send(&net, 2, 0, packet(3000)).await.unwrap();

        net.shutdown().await;
    });
}

fn stored_shares(report: &PollReport) -> usize {
    report
        .events
        .iter()
        .filter(|event| matches!(event, Event::ShareStored { .. }))
        .count()
}

#[test]
fn a_share_meeting_a_full_outbox_is_stored_once_room_appears() {
    with_conductors(async {
        let mut net = Network::start(4, "sss-full-outbox").await;
        let secret = generate_key();
        let guardians = net.ids(1..4);
        let plan = net.agents[0]
            .node
            .create_recovery_plan(&guardians, 2, None, None)
            .await
            .unwrap();
        net.agents[0].node.invite_guardians(plan).await.unwrap();
        for index in 1..4 {
            net.agents[index]
                .poll_until(WAIT, |report, _| !report.events.is_empty())
                .await
                .unwrap();
            net.agents[index]
                .node
                .accept_guardian_role(plan)
                .await
                .unwrap();
        }
        net.agents[0]
            .poll_until(WAIT, |_, node| {
                node.get_recovery_plan_status(plan).unwrap().accepted.len() == 3
            })
            .await
            .unwrap();

        net.agents[1].node.engine().set_outbox_limit(0);
        net.agents[0]
            .node
            .distribute_shares(plan, secret.as_slice())
            .await
            .unwrap();

        let report = net.agents[1]
            .poll_until(WAIT, |report, _| {
                matches!(report.stalled, Some(Error::OutboxFull))
            })
            .await
            .unwrap();
        assert_eq!(stored_shares(&report), 0);
        assert!(report.rejected.is_empty(), "{:?}", report.rejected);

        net.agents[1].node.engine().set_outbox_limit(4096);
        let report = net.agents[1]
            .poll_until(WAIT, |report, _| stored_shares(report) > 0)
            .await
            .unwrap();
        assert_eq!(stored_shares(&report), 1);

        // Read from the start: stored once, however often it is delivered.
        net.agents[1].node.engine().set_inbox_cursor(0).unwrap();
        let report = net.agents[1].node.poll().await.unwrap();
        assert_eq!(stored_shares(&report), 0, "{report:?}");
        assert!(report.rejected.is_empty(), "{:?}", report.rejected);

        for index in 2..4 {
            net.agents[index]
                .poll_until(WAIT, |report, _| stored_shares(report) > 0)
                .await
                .unwrap();
        }
        net.agents[0]
            .poll_until(WAIT, |_, node| {
                node.get_recovery_plan_status(plan)
                    .unwrap()
                    .acknowledged
                    .len()
                    == 3
            })
            .await
            .unwrap();
        net.settle().await;

        let request = net.agents[0]
            .node
            .request_recovery(plan.plan_id, HOUR_MS)
            .await
            .unwrap();
        net.approve(&[1, 2], request).await;
        net.await_ready(0, request).await;
        let recovered = net.agents[0].node.complete_recovery(&request).unwrap();
        assert_eq!(recovered.as_slice(), secret.as_slice());

        net.shutdown().await;
    });
}

/// Owner 0, requester 1, guardians 2 and 3. The owner's shares are queued but not
/// sent until the requester's request has reached the guardians, so on each chain
/// the request really does come first.
async fn request_before_shares(restarting: bool) {
    let mut net = Network::start(4, "sss-order").await;
    let secret = generate_key();
    let guardians = net.ids(2..4);
    let requester = net.agents[1].agent_id.clone();
    let plan = net.agents[0]
        .node
        .create_recovery_plan(&guardians, 2, None, Some(vec![requester]))
        .await
        .unwrap();
    net.agents[0].node.invite_guardians(plan).await.unwrap();
    for index in 2..4 {
        net.agents[index]
            .poll_until(WAIT, |report, _| !report.events.is_empty())
            .await
            .unwrap();
        net.agents[index]
            .node
            .accept_guardian_role(plan)
            .await
            .unwrap();
    }
    net.agents[0]
        .poll_until(WAIT, |_, node| {
            node.get_recovery_plan_status(plan).unwrap().accepted.len() == 2
        })
        .await
        .unwrap();

    // Distributed and committed, but nothing sent: the packets stay in the outbox.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    net.agents[0]
        .node
        .engine()
        .distribute_shares(plan, secret.as_slice(), now)
        .unwrap();
    net.agents[0].node.commit_plan(plan).await.unwrap();
    let (manifest, sealed) = net.agents[0].node.engine().export_plan(plan).unwrap();
    net.settle().await;
    let owner = net.agents[0].agent_id.clone();
    net.agents[1]
        .node
        .import_plan(&owner, &manifest, &sealed)
        .await
        .unwrap();
    let request = net.agents[1]
        .node
        .request_recovery(plan.plan_id, HOUR_MS)
        .await
        .unwrap();

    for index in 2..4 {
        let report = net.agents[index]
            .poll_until(WAIT, |report, _| report.deferred == 1)
            .await
            .unwrap();
        assert!(report.rejected.is_empty(), "{:?}", report.rejected);
        let held = net.agents[index].node.quarantine().unwrap();
        assert_eq!(held.len(), 1, "{held:?}");
        assert_eq!(held[0].1.wait, Wait::Share, "{held:?}");
        assert!(net.agents[index]
            .node
            .pending_approvals()
            .unwrap()
            .is_empty());
    }
    if restarting {
        net.restart(2).await;
    }

    // Now the shares go, and arrive after the request on each chain.
    // A guardian that has just restarted may not be reachable at the first attempt.
    net.agents[0]
        .poll_until(RETRIED_DELIVERY_WAIT, |report, _| report.unsent == 0)
        .await
        .unwrap();
    if restarting {
        net.restart(2).await;
    }
    net.approve(&[2, 3], request).await;
    if restarting {
        net.restart(2).await;
    }

    net.agents[1]
        .poll_until(RETRIED_DELIVERY_WAIT, |_, node| {
            node.get_recovery_status(&request).unwrap().ready()
        })
        .await
        .unwrap();
    let recovered = net.agents[1].node.complete_recovery(&request).unwrap();
    assert_eq!(recovered.as_slice(), secret.as_slice());
    net.shutdown().await;
}

#[test]
fn a_recovery_request_ahead_of_the_shares_is_answered_once_they_arrive() {
    with_conductors(request_before_shares(false));
}

#[test]
fn a_recovery_request_ahead_of_the_shares_survives_restarts() {
    with_conductors(request_before_shares(true));
}
