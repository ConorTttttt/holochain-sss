//! Inbox progress: what happens to a message that cannot be applied yet.
//!
//! A sender forgets a packet once the recipient's conductor has stored it, so a
//! message this node gives up on is gone.

mod common;

use common::*;
use rusqlite::Connection;
use sss_native::engine::{Engine, Event, Inbound, InboxOutcome, InboxPass, PlanRef};
use sss_native::protocol::{MessageKind, SealedPacket};
use sss_native::{Disposition, Error};

const DAY: u64 = 24 * HOUR;

fn inbound(net: &Net, sender: usize, packet: SealedPacket, bound: bool) -> Inbound {
    Inbound {
        sender: net.nodes[sender].agent.clone(),
        packet,
        sender_binding: bound.then(|| net.nodes[sender].binding.clone()),
    }
}

/// Enrols to the point where the owner's shares are in the guardians' queues.
fn shares_in_flight(net: &mut Net, threshold: u16, secret: &[u8]) -> PlanRef {
    let options = net.options(threshold);
    let plan = net.nodes[0].engine.create_recovery_plan(options).unwrap();
    net.nodes[0].engine.invite_guardians(plan, NOW).unwrap();
    net.settle();
    for node in &mut net.nodes[1..] {
        node.engine.accept_guardian_role(plan, NOW).unwrap();
    }
    net.settle();
    net.nodes[0]
        .engine
        .distribute_shares(plan, secret, NOW)
        .unwrap();
    net.flush();
    plan
}

fn take_packet(net: &mut Net, target: usize) -> (usize, SealedPacket) {
    let agent = net.nodes[target].agent.clone();
    let (sender, packet) = net.queues.get_mut(&agent).unwrap().pop_front().unwrap();
    (net.index_of(&sender), packet)
}

fn process(
    net: &mut Net,
    target: usize,
    pass: &mut InboxPass,
    sequence: u64,
    message: Inbound,
    now: u64,
) -> InboxOutcome {
    net.nodes[target]
        .engine
        .process_inbox(pass, sequence, message, now)
        .unwrap()
}

fn engine(net: &mut Net, index: usize) -> &mut Engine {
    &mut net.nodes[index].engine
}

#[test]
fn a_share_refused_by_a_full_outbox_is_kept_and_stored_exactly_once() {
    let mut net = Net::new(5);
    let key = sss_native::generate_key().to_vec();
    let plan = shares_in_flight(&mut net, 3, &key);

    let (sender, packet) = take_packet(&mut net, 1);
    engine(&mut net, 1).set_outbox_limit(0);

    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let cursor = pass.cursor();
    let message = inbound(&net, sender, packet.clone(), true);
    assert!(matches!(
        process(&mut net, 1, &mut pass, cursor + 7, message, NOW),
        InboxOutcome::Stopped(Error::OutboxFull)
    ));
    assert!(!pass.is_settled(cursor + 7));
    engine(&mut net, 1).finish_inbox(pass).unwrap();
    assert_eq!(engine(&mut net, 1).inbox_cursor().unwrap(), cursor);
    assert!(
        engine(&mut net, 1)
            .pending_outbound(NOW)
            .unwrap()
            .is_empty(),
        "nothing of the rolled-back message may remain queued"
    );

    // Room appears. The same message, read again, now succeeds.
    engine(&mut net, 1).set_outbox_limit(4096);
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, sender, packet.clone(), true);
    assert!(matches!(
        process(&mut net, 1, &mut pass, cursor + 7, message, NOW),
        InboxOutcome::Applied(Event::ShareStored { .. })
    ));
    engine(&mut net, 1).finish_inbox(pass).unwrap();
    assert_eq!(engine(&mut net, 1).inbox_cursor().unwrap(), cursor + 7);
    assert_eq!(engine(&mut net, 1).pending_outbound(NOW).unwrap().len(), 1);

    // Delivering it yet again has no effect: one share, one acknowledgement.
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, sender, packet, true);
    assert!(matches!(
        process(&mut net, 1, &mut pass, cursor + 9, message, NOW),
        InboxOutcome::Applied(Event::Duplicate)
    ));
    assert_eq!(engine(&mut net, 1).pending_outbound(NOW).unwrap().len(), 1);

    net.settle();
    let status = net.nodes[0].engine.get_recovery_plan_status(plan).unwrap();
    assert_eq!(status.acknowledged.len(), 5);

    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.settle();
    net.approve(&[1, 2, 3], request_id);
    let recovered = net.nodes[0].engine.complete_recovery(&request_id).unwrap();
    assert_eq!(recovered.as_slice(), key.as_slice());
}

#[test]
fn a_share_that_meets_a_locked_database_is_retried_safely() {
    let mut net = Net::new(3);
    shares_in_flight(&mut net, 2, &[7; 32]);
    let (sender, packet) = take_packet(&mut net, 1);
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();

    // Another connection holding the write lock outlasts the store's busy timeout.
    let lock = Connection::open(&net.nodes[1].path).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    let message = inbound(&net, sender, packet.clone(), true);
    let outcome = process(&mut net, 1, &mut pass, 5, message, NOW);
    assert!(
        matches!(outcome, InboxOutcome::Stopped(Error::Storage(_))),
        "{outcome:?}"
    );
    assert!(!pass.is_settled(5));
    lock.execute_batch("ROLLBACK").unwrap();

    let message = inbound(&net, sender, packet, true);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 5, message, NOW),
        InboxOutcome::Applied(Event::ShareStored { .. })
    ));
}

#[test]
fn a_rejected_message_is_finished_and_is_not_seen_again() {
    let mut net = Net::new(3);
    let plan = shares_in_flight(&mut net, 2, &[7; 32]);
    let forged = forge(
        &net.nodes[2],
        MessageKind::ShareDelivery,
        plan,
        [0; 32],
        &net.nodes[2].agent.clone(),
        &net.nodes[1].agent.clone(),
        1,
        &net.nodes[1].key.public_key(),
        b"not a share",
    );
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, 2, forged, true);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 4, message, NOW),
        InboxOutcome::Rejected(_)
    ));
    engine(&mut net, 1).finish_inbox(pass).unwrap();
    assert_eq!(engine(&mut net, 1).inbox_cursor().unwrap(), 4);
    assert!(engine(&mut net, 1).begin_inbox().unwrap().is_settled(4));
}

#[test]
fn a_held_message_keeps_the_cursor_back_without_blocking_later_ones() {
    let mut net = Net::new(3);
    shares_in_flight(&mut net, 2, &[7; 32]);
    let (held_sender, held) = take_packet(&mut net, 1);
    let (other_sender, later) = take_packet(&mut net, 2);

    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, held_sender, held.clone(), false);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 3, message, NOW),
        InboxOutcome::Held(Error::SenderKeyUnavailable)
    ));
    // Any message at a later position proceeds. This one is invalid here, because
    // it was sealed for another guardian, and that is final.
    let message = inbound(&net, other_sender, later, true);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 6, message, NOW),
        InboxOutcome::Rejected(Error::WrongRecipient)
    ));
    engine(&mut net, 1).finish_inbox(pass).unwrap();
    assert_eq!(engine(&mut net, 1).inbox_cursor().unwrap(), 2);

    // The next pass retries the held message and skips what was finished.
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    assert!(!pass.is_settled(3));
    assert!(pass.is_settled(6));
    let message = inbound(&net, held_sender, held, true);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 3, message, NOW),
        InboxOutcome::Applied(Event::ShareStored { .. })
    ));
    engine(&mut net, 1).finish_inbox(pass).unwrap();
    assert_eq!(engine(&mut net, 1).inbox_cursor().unwrap(), 6);
}

#[test]
fn a_request_behind_a_held_share_waits_for_it_instead_of_being_rejected() {
    let mut net = Net::new(3);
    let plan = shares_in_flight(&mut net, 2, &[7; 32]);
    let (share_sender, share) = take_packet(&mut net, 1);
    net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.flush();
    let (request_sender, request) = take_packet(&mut net, 1);

    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, share_sender, share.clone(), false);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 3, message, NOW),
        InboxOutcome::Held(_)
    ));
    // Without the share this guardian "holds no share", but only for now.
    let message = inbound(&net, request_sender, request.clone(), true);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 4, message, NOW),
        InboxOutcome::Held(Error::WrongState(_))
    ));
    engine(&mut net, 1).finish_inbox(pass).unwrap();

    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, share_sender, share, true);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 3, message, NOW),
        InboxOutcome::Applied(Event::ShareStored { .. })
    ));
    let message = inbound(&net, request_sender, request, true);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 4, message, NOW),
        InboxOutcome::Applied(Event::RecoveryRequested(_))
    ));
    engine(&mut net, 1).finish_inbox(pass).unwrap();
    assert_eq!(engine(&mut net, 1).inbox_cursor().unwrap(), 4);
}

#[test]
fn the_same_failure_without_an_earlier_held_message_is_final() {
    let mut net = Net::new(3);
    let plan = shares_in_flight(&mut net, 2, &[7; 32]);
    net.queues.clear();
    net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.flush();
    let (sender, request) = take_packet(&mut net, 1);
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, sender, request, true);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 3, message, NOW),
        InboxOutcome::Rejected(Error::WrongState(_))
    ));
}

#[test]
fn a_message_that_can_never_be_authenticated_is_given_up_within_the_policy() {
    let mut net = Net::new(3);
    let plan = shares_in_flight(&mut net, 2, &[7; 32]);
    let poison = forge(
        &net.nodes[2],
        MessageKind::ShareDelivery,
        plan,
        [0; 32],
        &net.nodes[2].agent.clone(),
        &net.nodes[1].agent.clone(),
        9,
        &net.nodes[1].key.public_key(),
        b"sealed under a key nobody published",
    );
    let attempt = |net: &mut Net, now: u64| {
        let mut pass = engine(net, 1).begin_inbox().unwrap();
        let message = inbound(net, 2, poison.clone(), false);
        let outcome = process(net, 1, &mut pass, 3, message, now);
        engine(net, 1).finish_inbox(pass).unwrap();
        outcome
    };

    // A week of downtime is not enough on its own, nor are many retries.
    assert!(matches!(attempt(&mut net, NOW), InboxOutcome::Held(_)));
    assert!(matches!(
        attempt(&mut net, NOW + 30 * DAY),
        InboxOutcome::Held(_)
    ));
    assert_eq!(engine(&mut net, 1).inbox_cursor().unwrap(), 2);
    for _ in 0..61 {
        assert!(matches!(
            attempt(&mut net, NOW + DAY),
            InboxOutcome::Held(_)
        ));
    }
    assert!(matches!(
        attempt(&mut net, NOW + 8 * DAY),
        InboxOutcome::Abandoned(Error::SenderKeyUnavailable)
    ));
    assert_eq!(engine(&mut net, 1).inbox_cursor().unwrap(), 3);
}

#[test]
fn inbox_progress_survives_a_restart() {
    let mut net = Net::new(3);
    shares_in_flight(&mut net, 2, &[7; 32]);
    let (sender, share) = take_packet(&mut net, 1);
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, sender, share.clone(), false);
    process(&mut net, 1, &mut pass, 3, message, NOW);
    net.nodes[1].restart();
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    assert!(!pass.is_settled(3));
    let message = inbound(&net, sender, share, true);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 3, message, NOW),
        InboxOutcome::Applied(Event::ShareStored { .. })
    ));
}

#[test]
fn only_faults_of_this_node_stop_the_inbox() {
    let stop = [
        Error::OutboxFull,
        Error::StateEncoding,
        Error::StoreCorrupted,
        Error::Storage(rusqlite::Error::InvalidQuery),
    ];
    for error in stop {
        assert_eq!(error.disposition(), Disposition::Stop, "{error}");
    }
    assert_eq!(Error::SenderKeyUnavailable.disposition(), Disposition::Hold);
    assert_eq!(Error::UnknownPlan.disposition(), Disposition::Reorder);
    let reject = [
        Error::Crypto,
        Error::UntrustedSenderKey,
        Error::ContextMismatch("sender"),
        Error::ReplayConflict,
        Error::NotAuthorized,
        Error::RequestExpired,
        Error::StaleEpoch,
    ];
    for error in reject {
        assert_eq!(error.disposition(), Disposition::Reject, "{error}");
    }
}
