//! Inbox progress: what happens to a message that cannot be applied yet.
//!
//! A sender forgets a packet once the recipient's conductor has stored it, so a
//! message this node gives up on is gone.

mod common;

use common::*;
use rusqlite::Connection;
use sss_native::engine::{Engine, Event, Inbound, InboxOutcome, InboxPass, PlanRef};
use sss_native::keys::MasterKey;
use sss_native::protocol::{MessageKind, RecoveryRequestBody, SealedPacket, ShareDeliveryBody};
use sss_native::store::SecureStore;
use sss_native::{Disposition, Error, Wait};

const DAY: u64 = 24 * HOUR;

fn inbound(net: &Net, sender: usize, packet: SealedPacket, bound: bool) -> Inbound {
    Inbound {
        sender: net.nodes[sender].agent.clone(),
        packet,
        sender_bindings: bound
            .then(|| net.nodes[sender].binding.clone())
            .into_iter()
            .collect(),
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
fn a_held_message_is_kept_by_quarantine_without_blocking_later_ones() {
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
    // Quarantine holds the packet itself, so the chain need not be read there again.
    assert_eq!(engine(&mut net, 1).inbox_cursor().unwrap(), 6);

    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    assert!(pass.is_settled(3));
    assert!(pass.is_settled(6));
    let due = retry(&mut net, 1, &mut pass, true, NOW + HOUR);
    assert!(matches!(
        due.as_slice(),
        [InboxOutcome::Applied(Event::ShareStored { .. })]
    ));
    engine(&mut net, 1).finish_inbox(pass).unwrap();
    assert!(engine(&mut net, 1).quarantine().unwrap().is_empty());
    assert_eq!(engine(&mut net, 1).inbox_cursor().unwrap(), 6);
}

/// Tries every message that is due, as a driver would. `bound` says whether the
/// sender's binding can be found.
fn retry(
    net: &mut Net,
    target: usize,
    pass: &mut InboxPass,
    bound: bool,
    now: u64,
) -> Vec<InboxOutcome> {
    let mut outcomes = Vec::new();
    loop {
        let due = engine(net, target).due_messages(pass, now, 64).unwrap();
        if due.is_empty() {
            return outcomes;
        }
        for message in due {
            let sender = net.index_of(&message.sender);
            let inbound = inbound(net, sender, message.packet, bound);
            outcomes.push(process(net, target, pass, message.sequence, inbound, now));
        }
    }
}

/// One poll that reads nothing new from the inbox.
fn retry_pass(net: &mut Net, target: usize, bound: bool, now: u64) -> Vec<InboxOutcome> {
    let mut pass = engine(net, target).begin_inbox().unwrap();
    let outcomes = retry(net, target, &mut pass, bound, now);
    engine(net, target).finish_inbox(pass).unwrap();
    outcomes
}

fn hold(net: &mut Net, target: usize, sequence: u64, message: Inbound, now: u64) -> InboxOutcome {
    let mut pass = engine(net, target).begin_inbox().unwrap();
    let outcome = process(net, target, &mut pass, sequence, message, now);
    engine(net, target).finish_inbox(pass).unwrap();
    outcome
}

fn stored(outcomes: &[InboxOutcome]) -> usize {
    outcomes
        .iter()
        .filter(|outcome| matches!(outcome, InboxOutcome::Applied(Event::ShareStored { .. })))
        .count()
}

#[test]
fn a_valid_share_outlasts_a_week_and_many_retries_and_a_restart() {
    let mut net = Net::new(5);
    let key = sss_native::generate_key().to_vec();
    let plan = shares_in_flight(&mut net, 3, &key);
    let (sender, packet) = take_packet(&mut net, 1);

    // The sender has forgotten this packet, and its binding cannot be found.
    let message = inbound(&net, sender, packet.clone(), false);
    assert!(matches!(
        hold(&mut net, 1, 3, message, NOW),
        InboxOutcome::Held(Error::SenderKeyUnavailable)
    ));

    let mut now = NOW;
    while now < NOW + 9 * DAY {
        now += HOUR;
        for outcome in retry_pass(&mut net, 1, false, now) {
            assert!(matches!(outcome, InboxOutcome::Held(_)), "{outcome:?}");
        }
    }
    let quarantine = engine(&mut net, 1).quarantine().unwrap();
    let [(position, entry)] = quarantine.as_slice() else {
        panic!("the message must still be held: {quarantine:?}");
    };
    assert_eq!(*position, 3);
    assert_eq!(entry.wait, Wait::SenderKey);
    assert!(entry.attempts >= 64, "{} attempts", entry.attempts);
    assert!(now - entry.first_held_ms > 7 * DAY);
    assert!(entry.next_retry_ms - now <= HOUR, "retries stay bounded");

    net.nodes[1].restart();
    assert_eq!(engine(&mut net, 1).quarantine().unwrap().len(), 1);

    // The binding arrives, and a restarted node does not wait for the schedule.
    let outcomes = retry_pass(&mut net, 1, true, now);
    assert_eq!(stored(&outcomes), 1, "{outcomes:?}");
    assert!(engine(&mut net, 1).quarantine().unwrap().is_empty());

    // Stored exactly once, however often the message is seen again.
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, sender, packet, true);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 9, message, now),
        InboxOutcome::Applied(Event::Duplicate)
    ));
    engine(&mut net, 1).finish_inbox(pass).unwrap();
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
fn a_quarantined_message_is_not_tried_on_every_poll() {
    let mut net = Net::new(3);
    shares_in_flight(&mut net, 2, &[7; 32]);
    let (sender, packet) = take_packet(&mut net, 1);
    let message = inbound(&net, sender, packet, false);
    hold(&mut net, 1, 3, message, NOW);

    for _ in 0..50 {
        assert!(retry_pass(&mut net, 1, false, NOW).is_empty());
    }
    let tries: usize = (1..=240)
        .map(|step| retry_pass(&mut net, 1, false, NOW + step * 10_000).len())
        .sum();
    assert!((5..12).contains(&tries), "{tries} tries in 40 minutes");

    // A new process tries everything once, and then keeps to the schedule.
    net.nodes[1].restart();
    assert_eq!(retry_pass(&mut net, 1, false, NOW + 2410 * 1000).len(), 1);
    assert!(retry_pass(&mut net, 1, false, NOW + 2410 * 1000).is_empty());
}

#[test]
fn a_packet_that_is_invalid_is_refused_once_and_never_retried() {
    let mut net = Net::new(3);
    let plan = shares_in_flight(&mut net, 2, &[7; 32]);
    let forged = forge(
        &net.nodes[0],
        MessageKind::Invite,
        plan,
        [0; 32],
        &net.nodes[0].agent.clone(),
        &net.nodes[1].agent.clone(),
        9,
        &net.nodes[1].key.public_key(),
        b"not a manifest",
    );
    let message = inbound(&net, 0, forged, true);
    assert!(matches!(
        hold(&mut net, 1, 3, message, NOW),
        InboxOutcome::Rejected(Error::Protocol(_))
    ));
    assert!(engine(&mut net, 1).quarantine().unwrap().is_empty());
    assert!(retry_pass(&mut net, 1, true, NOW + 30 * DAY).is_empty());
}

fn unpublished(net: &Net, plan: PlanRef, sequence: u64) -> SealedPacket {
    forge(
        &net.nodes[2],
        MessageKind::ShareDelivery,
        plan,
        [0; 32],
        &net.nodes[2].agent.clone(),
        &net.nodes[1].agent.clone(),
        sequence,
        &net.nodes[1].key.public_key(),
        b"sealed under a key nobody published",
    )
}

#[test]
fn a_flood_that_can_never_be_authenticated_cannot_fill_quarantine() {
    let mut net = Net::new(3);
    let plan = shares_in_flight(&mut net, 2, &[7; 32]);
    engine(&mut net, 1).set_quarantine_limits(4, 2);

    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    for sequence in 3..8 {
        let message = inbound(&net, 2, unpublished(&net, plan, sequence), false);
        let outcome = process(&mut net, 1, &mut pass, sequence, message, NOW);
        if sequence < 5 {
            assert!(matches!(outcome, InboxOutcome::Held(_)), "{outcome:?}");
        } else {
            assert!(
                matches!(outcome, InboxOutcome::Overflowed(_)),
                "{outcome:?}"
            );
        }
    }
    // Another sender is unaffected, and what did not fit is not skipped.
    let (sender, share) = take_packet(&mut net, 1);
    let message = inbound(&net, sender, share, true);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 8, message, NOW),
        InboxOutcome::Applied(Event::ShareStored { .. })
    ));
    assert_eq!(pass.quarantined(), 2);
    engine(&mut net, 1).finish_inbox(pass).unwrap();
    assert_eq!(engine(&mut net, 1).inbox_cursor().unwrap(), 4);
    let pass = engine(&mut net, 1).begin_inbox().unwrap();
    assert!(!pass.is_settled(5));
    assert!(pass.is_settled(8));

    // An operator makes room, and the message that was left is read again.
    assert!(engine(&mut net, 1).discard_quarantined(3).unwrap());
    assert!(!engine(&mut net, 1).discard_quarantined(3).unwrap());
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, 2, unpublished(&net, plan, 5), false);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 5, message, NOW),
        InboxOutcome::Held(_)
    ));
}

#[test]
fn a_message_quarantined_beyond_the_cursor_is_not_read_twice() {
    let mut net = Net::new(3);
    let plan = shares_in_flight(&mut net, 2, &[7; 32]);
    engine(&mut net, 1).set_quarantine_limits(8, 1);
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, 2, unpublished(&net, plan, 1), false);
    process(&mut net, 1, &mut pass, 3, message, NOW);
    let message = inbound(&net, 2, unpublished(&net, plan, 2), false);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 4, message, NOW),
        InboxOutcome::Overflowed(_)
    ));
    let (sender, share) = take_packet(&mut net, 1);
    let message = inbound(&net, sender, share, false);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 5, message, NOW),
        InboxOutcome::Held(_)
    ));
    engine(&mut net, 1).finish_inbox(pass).unwrap();
    assert_eq!(engine(&mut net, 1).inbox_cursor().unwrap(), 3);

    let pass = engine(&mut net, 1).begin_inbox().unwrap();
    assert!(!pass.is_settled(4));
    assert!(pass.is_settled(5));
}

#[test]
fn a_full_quarantine_refuses_whichever_sender_comes_next() {
    let mut net = Net::new(3);
    let plan = shares_in_flight(&mut net, 2, &[7; 32]);
    engine(&mut net, 1).set_quarantine_limits(1, 64);
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, 2, unpublished(&net, plan, 1), false);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 3, message, NOW),
        InboxOutcome::Held(_)
    ));
    let (sender, share) = take_packet(&mut net, 1);
    let message = inbound(&net, sender, share, false);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 4, message, NOW),
        InboxOutcome::Overflowed(Error::SenderKeyUnavailable)
    ));
}

#[test]
fn a_node_fault_after_a_message_that_did_not_fit_does_not_lose_it() {
    let mut net = Net::new(3);
    let plan = shares_in_flight(&mut net, 2, &[7; 32]);
    engine(&mut net, 1).set_quarantine_limits(4, 1);
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, 2, unpublished(&net, plan, 1), false);
    process(&mut net, 1, &mut pass, 3, message, NOW);
    let message = inbound(&net, 2, unpublished(&net, plan, 2), false);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 4, message, NOW),
        InboxOutcome::Overflowed(_)
    ));
    let (sender, share) = take_packet(&mut net, 1);
    let message = inbound(&net, sender, share.clone(), true);
    process(&mut net, 1, &mut pass, 5, message, NOW);
    engine(&mut net, 1).finish_inbox(pass).unwrap();
    assert_eq!(engine(&mut net, 1).inbox_cursor().unwrap(), 3);

    // Position 4 is read again, and this time the node itself fails. Everything
    // above it is settled or quarantined, but the cursor must still not pass it.
    engine(&mut net, 1).set_quarantine_limits(4, 4);
    engine(&mut net, 1).set_outbox_limit(0);
    let lock = Connection::open(&net.nodes[1].path).unwrap();
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    let message = inbound(&net, 2, unpublished(&net, plan, 2), true);
    let outcome = process(&mut net, 1, &mut pass, 4, message, NOW);
    assert!(matches!(outcome, InboxOutcome::Stopped(_)), "{outcome:?}");
    lock.execute_batch("ROLLBACK").unwrap();
    engine(&mut net, 1).finish_inbox(pass).unwrap();
    assert_eq!(engine(&mut net, 1).inbox_cursor().unwrap(), 3);
}

#[test]
fn a_node_fault_during_a_retry_leaves_the_message_in_quarantine() {
    let mut net = Net::new(3);
    shares_in_flight(&mut net, 2, &[7; 32]);
    let (sender, share) = take_packet(&mut net, 1);
    let message = inbound(&net, sender, share, false);
    hold(&mut net, 1, 3, message, NOW);

    engine(&mut net, 1).set_outbox_limit(0);
    let outcomes = retry_pass(&mut net, 1, true, NOW + HOUR);
    assert!(
        matches!(
            outcomes.as_slice(),
            [InboxOutcome::Stopped(Error::OutboxFull)]
        ),
        "{outcomes:?}"
    );
    assert_eq!(engine(&mut net, 1).quarantine().unwrap().len(), 1);

    engine(&mut net, 1).set_outbox_limit(4096);
    assert_eq!(stored(&retry_pass(&mut net, 1, true, NOW + 2 * HOUR)), 1);
}

#[test]
fn two_copies_of_a_held_message_take_effect_once() {
    let mut net = Net::new(3);
    shares_in_flight(&mut net, 2, &[7; 32]);
    let (sender, share) = take_packet(&mut net, 1);
    for sequence in [3, 4] {
        let message = inbound(&net, sender, share.clone(), false);
        hold(&mut net, 1, sequence, message, NOW);
    }
    let outcomes = retry_pass(&mut net, 1, true, NOW + HOUR);
    assert_eq!(stored(&outcomes), 1, "{outcomes:?}");
    assert!(matches!(
        outcomes[1],
        InboxOutcome::Applied(Event::Duplicate)
    ));
    assert_eq!(engine(&mut net, 1).pending_outbound(NOW).unwrap().len(), 1);
}

#[test]
fn a_message_held_by_an_earlier_version_is_read_from_the_chain_again() {
    let mut net = Net::new(3);
    shares_in_flight(&mut net, 2, &[7; 32]);
    let (sender, share) = take_packet(&mut net, 1);
    // That version's record: no packet, and the cursor stopped behind the message.
    let mut store = SecureStore::open(
        &net.nodes[1].path,
        MasterKey::from_bytes(net.nodes[1].master).unwrap(),
    )
    .unwrap();
    store
        .transaction(|tx| {
            tx.put_record(
                "inbox-held",
                &3u64.to_be_bytes(),
                br#"{"first_held_ms":1,"attempts":63}"#,
            )
        })
        .unwrap();
    drop(store);
    engine(&mut net, 1).set_inbox_cursor(2).unwrap();
    net.nodes[1].restart();

    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    assert!(!pass.is_settled(3));
    assert_eq!(pass.cursor(), 2);
    let message = inbound(&net, sender, share, false);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 3, message, NOW),
        InboxOutcome::Held(_)
    ));
    let held = engine(&mut net, 1).quarantine().unwrap();
    assert_eq!(held[0].1.attempts, 1);
    engine(&mut net, 1).finish_inbox(pass).unwrap();

    let mut store = SecureStore::open(
        &net.nodes[1].path,
        MasterKey::from_bytes(net.nodes[1].master).unwrap(),
    )
    .unwrap();
    let left = store
        .transaction(|tx| tx.list_records("inbox-held"))
        .unwrap();
    assert!(left.is_empty(), "the old record must not linger");
}

/// A request from the owner, taken from the wire, with the share still in flight.
fn request_before_share(net: &mut Net, plan: PlanRef) -> ([u8; 32], usize, SealedPacket) {
    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.flush();
    let agent = net.nodes[1].agent.clone();
    let (sender, request) = net.queues.get_mut(&agent).unwrap().pop_back().unwrap();
    (request_id, net.index_of(&sender), request)
}

fn request_arrives_before_the_share(restarting: bool) {
    let mut net = Net::new(5);
    let key = sss_native::generate_key().to_vec();
    let plan = shares_in_flight(&mut net, 3, &key);
    let (request_id, sender, request) = request_before_share(&mut net, plan);

    // The first thing this guardian reads is the request: nothing else is waiting.
    let message = inbound(&net, sender, request, true);
    match hold(&mut net, 1, 3, message, NOW) {
        InboxOutcome::Held(Error::Awaiting {
            wait,
            plan_id,
            deadline_ms,
        }) => {
            assert_eq!(wait, Wait::Share);
            assert_eq!(plan_id, plan.plan_id);
            assert_eq!(deadline_ms, Some(NOW + HOUR));
        }
        other => panic!("{other:?}"),
    }
    assert!(engine(&mut net, 1)
        .pending_approvals(NOW)
        .unwrap()
        .is_empty());
    if restarting {
        net.nodes[1].restart();
    }

    let (share_sender, share) = take_packet(&mut net, 1);
    if restarting {
        net.nodes[1].restart();
    }
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, share_sender, share, true);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 4, message, NOW),
        InboxOutcome::Applied(Event::ShareStored { .. })
    ));
    // The share arrival makes the request due at once, whatever its schedule says.
    let outcomes = retry(&mut net, 1, &mut pass, true, NOW);
    assert!(
        matches!(
            outcomes.as_slice(),
            [InboxOutcome::Applied(Event::RecoveryRequested(_))]
        ),
        "{outcomes:?}"
    );
    engine(&mut net, 1).finish_inbox(pass).unwrap();
    assert_eq!(engine(&mut net, 1).pending_approvals(NOW).unwrap().len(), 1);
    if restarting {
        net.nodes[1].restart();
    }

    net.settle();
    net.approve(&[1, 2, 3], request_id);
    let recovered = net.nodes[0].engine.complete_recovery(&request_id).unwrap();
    assert_eq!(recovered.as_slice(), key.as_slice());
}

#[test]
fn a_request_that_arrives_before_the_share_waits_for_it() {
    request_arrives_before_the_share(false);
}

#[test]
fn a_request_that_arrives_before_the_share_survives_restarts() {
    request_arrives_before_the_share(true);
}

#[test]
fn a_request_waiting_for_a_share_lapses_at_its_own_deadline() {
    let mut net = Net::new(3);
    let plan = shares_in_flight(&mut net, 2, &[7; 32]);
    let (_, sender, request) = request_before_share(&mut net, plan);
    let message = inbound(&net, sender, request, true);
    assert!(matches!(
        hold(&mut net, 1, 3, message, NOW),
        InboxOutcome::Held(_)
    ));
    assert!(retry_pass(&mut net, 1, true, NOW)
        .iter()
        .all(|outcome| { matches!(outcome, InboxOutcome::Held(_)) }));
    let outcomes = retry_pass(&mut net, 1, true, NOW + HOUR);
    assert!(
        matches!(
            outcomes.as_slice(),
            [InboxOutcome::Rejected(Error::RequestExpired)]
        ),
        "{outcomes:?}"
    );
    assert!(engine(&mut net, 1).quarantine().unwrap().is_empty());
}

#[test]
fn a_deadline_ends_the_wait_even_when_the_next_retry_is_later() {
    let mut net = Net::new(3);
    let plan = shares_in_flight(&mut net, 2, &[7; 32]);
    let body = request_body(&net, 0, NOW, NOW + 60 * 1000);
    let packet = request_from(&net, 0, plan, 1, &body);
    let message = inbound(&net, 0, packet, true);
    hold(&mut net, 1, 3, message, NOW);

    // Enough tries that the next one falls after the deadline.
    let deadline = NOW + 60 * 1000;
    loop {
        let next = engine(&mut net, 1).quarantine().unwrap()[0].1.next_retry_ms;
        if next > deadline {
            break;
        }
        retry_pass(&mut net, 1, true, next);
    }
    let outcomes = retry_pass(&mut net, 1, true, deadline);
    assert!(
        matches!(
            outcomes.as_slice(),
            [InboxOutcome::Rejected(Error::RequestExpired)]
        ),
        "{outcomes:?}"
    );
}

fn request_body(net: &Net, sender: usize, issued: u64, expires: u64) -> Vec<u8> {
    RecoveryRequestBody {
        destination_key: sss_native::channel::ChannelKey::generate().public_key(),
        plan_digest: [1; 32],
        requester_binding: net.nodes[sender].binding.action.clone(),
        issued_at_ms: issued,
        expires_at_ms: expires,
    }
    .to_bytes()
}

fn request_from(
    net: &Net,
    sender: usize,
    plan: PlanRef,
    sequence: u64,
    body: &[u8],
) -> SealedPacket {
    forge(
        &net.nodes[sender],
        MessageKind::RecoveryRequest,
        plan,
        [sequence as u8; 32],
        &net.nodes[sender].agent.clone(),
        &net.nodes[1].agent.clone(),
        sequence,
        &net.nodes[1].key.public_key(),
        body,
    )
}

#[test]
fn a_request_that_can_never_succeed_is_refused_without_waiting_for_the_share() {
    let mut net = Net::new(3);
    let plan = shares_in_flight(&mut net, 2, &[7; 32]);

    // Malformed.
    let packet = request_from(&net, 0, plan, 1, b"nonsense");
    let message = inbound(&net, 0, packet, true);
    assert!(matches!(
        hold(&mut net, 1, 3, message, NOW),
        InboxOutcome::Rejected(Error::Protocol(_))
    ));
    // Already over.
    let packet = request_from(
        &net,
        0,
        plan,
        2,
        &request_body(&net, 0, NOW - 2 * HOUR, NOW - HOUR),
    );
    let message = inbound(&net, 0, packet, true);
    assert!(matches!(
        hold(&mut net, 1, 4, message, NOW),
        InboxOutcome::Rejected(Error::RequestExpired)
    ));
    // Longer than any request may last, so its deadline bounds nothing.
    let packet = request_from(&net, 0, plan, 3, &request_body(&net, 0, NOW, NOW + 8 * DAY));
    let message = inbound(&net, 0, packet, true);
    assert!(matches!(
        hold(&mut net, 1, 5, message, NOW),
        InboxOutcome::Rejected(Error::RequestExpired)
    ));
    // From a co-guardian the manifest does not authorize.
    let packet = request_from(&net, 2, plan, 4, &request_body(&net, 2, NOW, NOW + HOUR));
    let message = inbound(&net, 2, packet, true);
    assert!(matches!(
        hold(&mut net, 1, 6, message, NOW),
        InboxOutcome::Rejected(Error::NotAuthorized)
    ));
    assert!(engine(&mut net, 1).quarantine().unwrap().is_empty());
}

#[test]
fn a_request_for_a_plan_declined_is_final() {
    let mut net = Net::new(2);
    let options = net.options(2);
    let plan = net.nodes[0].engine.create_recovery_plan(options).unwrap();
    net.nodes[0].engine.invite_guardians(plan, NOW).unwrap();
    net.settle();
    engine(&mut net, 1)
        .decline_guardian_role(plan, NOW)
        .unwrap();
    let packet = request_from(&net, 0, plan, 1, &request_body(&net, 0, NOW, NOW + HOUR));
    let message = inbound(&net, 0, packet, true);
    assert!(matches!(
        hold(&mut net, 1, 3, message, NOW),
        InboxOutcome::Rejected(Error::WrongState(_))
    ));
}

#[test]
fn a_request_for_a_plan_not_heard_of_waits_for_the_invitation() {
    let mut net = Net::new(2);
    let options = net.options(2);
    let plan = net.nodes[0].engine.create_recovery_plan(options).unwrap();
    let packet = request_from(&net, 0, plan, 1, &request_body(&net, 0, NOW, NOW + HOUR));
    let message = inbound(&net, 0, packet, true);
    assert!(matches!(
        hold(&mut net, 1, 3, message, NOW),
        InboxOutcome::Held(Error::Awaiting {
            wait: Wait::Plan,
            ..
        })
    ));

    // The invitation moves it on to waiting for the share, without a timed retry.
    net.nodes[0].engine.invite_guardians(plan, NOW).unwrap();
    net.flush();
    let (sender, invitation) = take_packet(&mut net, 1);
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, sender, invitation, true);
    process(&mut net, 1, &mut pass, 4, message, NOW);
    let outcomes = retry(&mut net, 1, &mut pass, true, NOW);
    assert!(
        matches!(
            outcomes.as_slice(),
            [InboxOutcome::Held(Error::Awaiting {
                wait: Wait::Share,
                ..
            })]
        ),
        "{outcomes:?}"
    );
}

#[test]
fn a_request_for_a_future_epoch_waits_and_one_for_a_past_epoch_does_not() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &[7; 32]);
    let options = net.options(2);
    let next = net.nodes[0]
        .engine
        .create_next_epoch(plan.plan_id, options)
        .unwrap();

    let packet = request_from(&net, 0, next, 1, &request_body(&net, 0, NOW, NOW + HOUR));
    let message = inbound(&net, 0, packet, true);
    assert!(matches!(
        hold(&mut net, 1, 3, message, NOW),
        InboxOutcome::Held(Error::Awaiting {
            wait: Wait::Epoch,
            ..
        })
    ));

    net.enrol_existing(next, &[8; 32]);
    let packet = request_from(&net, 0, plan, 2, &request_body(&net, 0, NOW, NOW + HOUR));
    let message = inbound(&net, 0, packet, true);
    assert!(matches!(
        hold(&mut net, 1, 4, message, NOW),
        InboxOutcome::Rejected(Error::Sss(sss_core::SssError::IncorrectEpoch))
    ));
}

/// Replaces a guardian's store with an empty one holding only its channel key, as
/// after losing a disk: it has heard of no plan, and has decided nothing.
fn rebuild_guardian(net: &mut Net, index: usize) {
    let path = net.directory().join("rebuilt.sqlite");
    let master = *sss_native::generate_key();
    let mut store = SecureStore::open(&path, MasterKey::from_bytes(master).unwrap()).unwrap();
    let secret = net.nodes[index].key.to_secret_bytes();
    store
        .transaction(|tx| tx.put_record("identity", b"channel-key", secret.as_slice()))
        .unwrap();
    let agent = net.nodes[index].agent.clone();
    net.nodes[index].engine = Engine::open(store, agent).unwrap();
    net.nodes[index].path = path;
    net.nodes[index].master = master;
}

fn invite_again(net: &mut Net, plan: PlanRef, index: usize) -> SealedPacket {
    let manifest = net.nodes[0].engine.export_plan(plan).unwrap().0;
    forge(
        &net.nodes[0],
        MessageKind::Invite,
        plan,
        [0; 32],
        &net.nodes[0].agent.clone(),
        &net.nodes[index].agent.clone(),
        900,
        &net.nodes[index].key.public_key(),
        &manifest,
    )
}

#[test]
fn a_share_after_a_refusal_is_final() {
    let mut net = Net::new(2);
    let plan = shares_in_flight(&mut net, 2, &[7; 32]);
    rebuild_guardian(&mut net, 1);
    let invitation = invite_again(&mut net, plan, 1);
    let message = inbound(&net, 0, invitation, true);
    hold(&mut net, 1, 3, message, NOW);
    engine(&mut net, 1)
        .decline_guardian_role(plan, NOW)
        .unwrap();
    let (sender, share) = take_packet(&mut net, 1);
    let message = inbound(&net, sender, share, true);
    assert!(matches!(
        hold(&mut net, 1, 4, message, NOW),
        InboxOutcome::Rejected(Error::WrongState(_))
    ));
}

#[test]
fn a_share_before_a_human_decision_waits_for_it() {
    let mut net = Net::new(2);
    let options = net.options(2);
    let plan = net.nodes[0].engine.create_recovery_plan(options).unwrap();
    net.nodes[0].engine.invite_guardians(plan, NOW).unwrap();
    net.settle();
    engine(&mut net, 1).accept_guardian_role(plan, NOW).unwrap();
    engine(&mut net, 2).accept_guardian_role(plan, NOW).unwrap();
    net.settle();
    net.nodes[0]
        .engine
        .distribute_shares(plan, &[7; 32], NOW)
        .unwrap();
    net.flush();

    rebuild_guardian(&mut net, 1);

    let (sender, share) = take_packet(&mut net, 1);
    let message = inbound(&net, sender, share, true);
    assert!(matches!(
        hold(&mut net, 1, 3, message, NOW),
        InboxOutcome::Held(Error::Awaiting {
            wait: Wait::Plan,
            ..
        })
    ));
    let invitation = invite_again(&mut net, plan, 1);
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, 0, invitation, true);
    process(&mut net, 1, &mut pass, 4, message, NOW);
    let outcomes = retry(&mut net, 1, &mut pass, true, NOW);
    assert!(
        matches!(
            outcomes.as_slice(),
            [InboxOutcome::Held(Error::Awaiting {
                wait: Wait::Acceptance,
                ..
            })]
        ),
        "{outcomes:?}"
    );
    engine(&mut net, 1).finish_inbox(pass).unwrap();

    // The decision itself makes the share due: no time has passed.
    assert!(retry_pass(&mut net, 1, true, NOW).is_empty());
    engine(&mut net, 1).accept_guardian_role(plan, NOW).unwrap();
    assert_eq!(stored(&retry_pass(&mut net, 1, true, NOW)), 1);
}

#[test]
fn a_share_for_a_past_epoch_or_a_refused_plan_is_final() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &[7; 32]);
    let options = net.options(2);
    let next = net.nodes[0]
        .engine
        .create_next_epoch(plan.plan_id, options)
        .unwrap();
    net.enrol_existing(next, &[8; 32]);
    let stale = forge(
        &net.nodes[0],
        MessageKind::ShareDelivery,
        plan,
        [0; 32],
        &net.nodes[0].agent.clone(),
        &net.nodes[1].agent.clone(),
        901,
        &net.nodes[1].key.public_key(),
        b"irrelevant",
    );
    let message = inbound(&net, 0, stale, true);
    assert!(matches!(
        hold(&mut net, 1, 500, message, NOW),
        InboxOutcome::Rejected(Error::StaleEpoch)
    ));
}

#[test]
fn a_message_for_a_finished_recovery_needs_no_key_binding_to_be_refused() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &[7; 32]);
    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.settle();
    engine(&mut net, 1)
        .approve_recovery_request(request_id, NOW)
        .unwrap();
    net.flush();
    let (sender, response) = take_packet(&mut net, 0);

    // While the session lives, an unbound response waits, but only until it lapses.
    let message = inbound(&net, sender, response.clone(), false);
    assert!(matches!(
        hold(&mut net, 0, 900, message, NOW),
        InboxOutcome::Held(Error::SenderKeyUnavailable)
    ));
    let outcomes = retry_pass(&mut net, 0, false, NOW + HOUR);
    assert!(
        matches!(
            outcomes.as_slice(),
            [InboxOutcome::Rejected(Error::RequestExpired)]
        ),
        "{outcomes:?}"
    );

    net.nodes[0].engine.abandon_recovery(&request_id);
    let message = inbound(&net, sender, response, false);
    assert!(matches!(
        hold(&mut net, 0, 901, message, NOW),
        InboxOutcome::Rejected(Error::WrongRecipient)
    ));
}

#[test]
fn inbox_progress_survives_a_restart() {
    let mut net = Net::new(3);
    shares_in_flight(&mut net, 2, &[7; 32]);
    let (sender, share) = take_packet(&mut net, 1);
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, sender, share, false);
    process(&mut net, 1, &mut pass, 3, message, NOW);
    // The process dies before it can finish the pass.
    net.nodes[1].restart();
    let outcomes = retry_pass(&mut net, 1, true, NOW);
    assert_eq!(stored(&outcomes), 1, "{outcomes:?}");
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
    let waiting = Error::Awaiting {
        wait: Wait::Share,
        plan_id: [0; 32],
        deadline_ms: None,
    };
    assert_eq!(waiting.disposition(), Disposition::Hold);
    let reject = [
        Error::UnknownPlan,
        Error::WrongState("final"),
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

const MINUTE: u64 = 60 * 1000;

/// Makes a node's store fail every write to `namespace`, as a failing disk would at
/// that point. Writes succeed again once the returned connection is given to
/// [`allow_writes`].
fn refuse_writes(net: &Net, index: usize, namespace: &str) -> Connection {
    let connection = Connection::open(&net.nodes[index].path).unwrap();
    connection
        .execute_batch(&format!(
            "CREATE TRIGGER refuse_writes BEFORE INSERT ON records
             WHEN NEW.namespace = '{namespace}'
             BEGIN SELECT RAISE(ABORT, 'injected storage failure'); END;"
        ))
        .unwrap();
    connection
}

fn allow_writes(connection: Connection) {
    connection
        .execute_batch("DROP TRIGGER refuse_writes")
        .unwrap();
}

/// A two-minute request read by guardian 1 before its share, and retried until its
/// next try falls after its deadline. The share is left in guardian 1's queue.
fn request_backed_off_past_its_deadline(net: &mut Net, plan: PlanRef) -> [u8; 32] {
    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, 2 * MINUTE)
        .unwrap();
    net.flush();
    let agent = net.nodes[1].agent.clone();
    let (sender, request) = net.queues.get_mut(&agent).unwrap().pop_back().unwrap();
    let message = inbound(net, net.index_of(&sender), request, true);
    hold(net, 1, 3, message, NOW);
    loop {
        let next = engine(net, 1).quarantine().unwrap()[0].1.next_retry_ms;
        if next > NOW + 2 * MINUTE {
            return request_id;
        }
        retry_pass(net, 1, true, next);
    }
}

/// Approves and completes a recovery, then checks that nothing can be approved twice.
fn recover_after(net: &mut Net, request_id: [u8; 32], key: &[u8]) {
    net.settle();
    net.approve(&[1, 2], request_id);
    let recovered = net.nodes[0].engine.complete_recovery(&request_id).unwrap();
    assert_eq!(recovered.as_slice(), key);
    assert!(matches!(
        engine(net, 1).approve_recovery_request(request_id, NOW),
        Err(Error::AlreadyAnswered)
    ));
}

fn approvals(outcomes: &[InboxOutcome]) -> usize {
    outcomes
        .iter()
        .filter(|outcome| matches!(outcome, InboxOutcome::Applied(Event::RecoveryRequested(_))))
        .count()
}

/// The share is stored, and recording that its message is finished fails.
fn a_share_whose_settlement_fails(restarting: bool) {
    let mut net = Net::new(3);
    let key = sss_native::generate_key().to_vec();
    let plan = shares_in_flight(&mut net, 2, &key);
    let request_id = request_backed_off_past_its_deadline(&mut net, plan);
    let arrival = NOW + 64 * 1000;
    let (sender, share) = take_packet(&mut net, 1);

    let failing = refuse_writes(&net, 1, "inbox-settled");
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, sender, share.clone(), true);
    let outcome = process(&mut net, 1, &mut pass, 4, message, arrival);
    assert!(
        matches!(outcome, InboxOutcome::Stopped(Error::Storage(_))),
        "{outcome:?}"
    );
    engine(&mut net, 1).finish_inbox(pass).unwrap();
    // The share itself is stored: its acknowledgement is queued.
    assert_eq!(
        engine(&mut net, 1).pending_outbound(arrival).unwrap().len(),
        1
    );
    allow_writes(failing);
    if restarting {
        net.nodes[1].restart();
    }

    // The next poll reads the share again, finds it applied, and acts on the request.
    let now = arrival + 1000;
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    assert!(!pass.is_settled(4));
    let message = inbound(&net, sender, share, true);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 4, message, now),
        InboxOutcome::Applied(Event::Duplicate)
    ));
    let outcomes = retry(&mut net, 1, &mut pass, true, now);
    assert_eq!(approvals(&outcomes), 1, "{outcomes:?}");
    engine(&mut net, 1).finish_inbox(pass).unwrap();
    assert_eq!(engine(&mut net, 1).pending_approvals(now).unwrap().len(), 1);
    assert_eq!(
        engine(&mut net, 1).pending_outbound(now).unwrap().len(),
        1,
        "one share, one acknowledgement"
    );
    recover_after(&mut net, request_id, &key);
}

#[test]
fn a_share_whose_settlement_fails_still_wakes_the_request_waiting_for_it() {
    a_share_whose_settlement_fails(false);
}

#[test]
fn a_share_whose_settlement_fails_still_wakes_the_request_after_a_restart() {
    a_share_whose_settlement_fails(true);
}

/// The share wakes the request, and the request then meets a storage failure.
fn a_woken_request_meeting_a_storage_failure(restarting: bool) {
    let mut net = Net::new(3);
    let key = sss_native::generate_key().to_vec();
    let plan = shares_in_flight(&mut net, 2, &key);
    let request_id = request_backed_off_past_its_deadline(&mut net, plan);
    let arrival = NOW + 64 * 1000;
    let (sender, share) = take_packet(&mut net, 1);

    let failing = refuse_writes(&net, 1, "requests");
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, sender, share, true);
    assert!(matches!(
        process(&mut net, 1, &mut pass, 4, message, arrival),
        InboxOutcome::Applied(Event::ShareStored { .. })
    ));
    let outcomes = retry(&mut net, 1, &mut pass, true, arrival);
    assert!(
        matches!(
            outcomes.as_slice(),
            [InboxOutcome::Stopped(Error::Storage(_))]
        ),
        "{outcomes:?}"
    );
    engine(&mut net, 1).finish_inbox(pass).unwrap();
    allow_writes(failing);
    if restarting {
        net.nodes[1].restart();
    }

    let now = arrival + 1000;
    let outcomes = retry_pass(&mut net, 1, true, now);
    assert_eq!(approvals(&outcomes), 1, "{outcomes:?}");
    assert!(engine(&mut net, 1).quarantine().unwrap().is_empty());
    recover_after(&mut net, request_id, &key);

    // A redelivery of the request is recognised, and asks no one again.
    let outcomes = retry_pass(&mut net, 1, true, now);
    assert!(outcomes.is_empty(), "{outcomes:?}");
}

#[test]
fn a_woken_request_that_meets_a_storage_failure_stays_woken() {
    a_woken_request_meeting_a_storage_failure(false);
}

#[test]
fn a_woken_request_that_meets_a_storage_failure_stays_woken_across_a_restart() {
    a_woken_request_meeting_a_storage_failure(true);
}

#[test]
fn a_woken_request_still_lapses_at_its_own_deadline() {
    let mut net = Net::new(3);
    let plan = shares_in_flight(&mut net, 2, &[7; 32]);
    request_backed_off_past_its_deadline(&mut net, plan);
    let arrival = NOW + 64 * 1000;
    let (sender, share) = take_packet(&mut net, 1);
    let failing = refuse_writes(&net, 1, "requests");
    let mut pass = engine(&mut net, 1).begin_inbox().unwrap();
    let message = inbound(&net, sender, share, true);
    process(&mut net, 1, &mut pass, 4, message, arrival);
    retry(&mut net, 1, &mut pass, true, arrival);
    engine(&mut net, 1).finish_inbox(pass).unwrap();
    allow_writes(failing);

    // The store recovers only after the request's own deadline.
    let outcomes = retry_pass(&mut net, 1, true, NOW + 2 * MINUTE);
    assert!(
        matches!(
            outcomes.as_slice(),
            [InboxOutcome::Rejected(Error::RequestExpired)]
        ),
        "{outcomes:?}"
    );
    assert!(engine(&mut net, 1)
        .pending_approvals(NOW)
        .unwrap()
        .is_empty());
    assert!(engine(&mut net, 1).quarantine().unwrap().is_empty());
}

/// The parts of the share delivery meant for guardian 1, opened as guardian 1.
fn delivery_parts(net: &mut Net) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (_, packet) = take_packet(net, 1);
    let (_, payload) = net.nodes[1]
        .key
        .open(&net.nodes[0].key.public_key(), &packet)
        .unwrap();
    let body = ShareDeliveryBody::decode(&payload).unwrap();
    (
        body.manifest.to_vec(),
        body.plan.to_vec(),
        body.share.to_vec(),
    )
}

/// A delivery's manifest, plan and share.
type Parts<'a> = (&'a [u8], &'a [u8], &'a [u8]);

/// A share delivery to guardian 1, sealed by `from` claiming to be the plan's owner
/// or itself.
fn delivery(
    net: &Net,
    from: usize,
    plan: PlanRef,
    sequence: u64,
    (manifest, sealed_plan, share): Parts,
) -> SealedPacket {
    let body = ShareDeliveryBody {
        manifest,
        plan: sealed_plan,
        share,
    };
    let mut payload = Vec::with_capacity(body.encoded_len());
    body.encode_into(&mut payload);
    forge(
        &net.nodes[from],
        MessageKind::ShareDelivery,
        plan,
        [0; 32],
        &net.nodes[from].agent.clone(),
        &net.nodes[1].agent.clone(),
        sequence,
        &net.nodes[1].key.public_key(),
        &payload,
    )
}

#[test]
fn a_share_for_an_unknown_plan_is_refused_if_it_cannot_be_valid() {
    let mut net = Net::new(3);
    let plan = shares_in_flight(&mut net, 2, &[7; 32]);
    let (manifest, sealed_plan, share) = delivery_parts(&mut net);
    // Another guardian's share of the same plan.
    let other_share = {
        let (_, packet) = take_packet(&mut net, 2);
        let (_, payload) = net.nodes[2]
            .key
            .open(&net.nodes[0].key.public_key(), &packet)
            .unwrap();
        ShareDeliveryBody::decode(&payload).unwrap().share.to_vec()
    };
    // The plan of another epoch, and a manifest it does not match.
    let mut tampered_share = share.clone();
    *tampered_share.last_mut().unwrap() ^= 1;
    let truncated_plan = &sealed_plan[..sealed_plan.len() / 2];
    let next_epoch = PlanRef {
        plan_id: plan.plan_id,
        epoch: plan.epoch + 1,
    };
    rebuild_guardian(&mut net, 1);

    let cases: [(&str, usize, PlanRef, Parts); 7] = [
        (
            "malformed share",
            0,
            plan,
            (&manifest, &sealed_plan, b"not a share"),
        ),
        (
            "malformed plan",
            0,
            plan,
            (&manifest, truncated_plan, &share),
        ),
        (
            "malformed manifest",
            0,
            plan,
            (b"not a manifest", &sealed_plan, &share),
        ),
        (
            "someone else's share",
            0,
            plan,
            (&manifest, &sealed_plan, &other_share),
        ),
        (
            "share failing its commitment",
            0,
            plan,
            (&manifest, &sealed_plan, &tampered_share),
        ),
        (
            "plan and epoch disagree",
            0,
            next_epoch,
            (&manifest, &sealed_plan, &share),
        ),
        (
            "sender is not the owner",
            2,
            plan,
            (&manifest, &sealed_plan, &share),
        ),
    ];
    for (sequence, (case, from, plan, parts)) in (10..).zip(cases) {
        let packet = delivery(&net, from, plan, sequence, parts);
        let message = inbound(&net, from, packet, true);
        let outcome = hold(&mut net, 1, sequence, message, NOW);
        assert!(
            matches!(outcome, InboxOutcome::Rejected(_)),
            "{case}: {outcome:?}"
        );
    }
    assert!(engine(&mut net, 1).quarantine().unwrap().is_empty());

    // The genuine share is kept for the invitation, through a restart.
    let packet = delivery(&net, 0, plan, 30, (&manifest, &sealed_plan, &share));
    let message = inbound(&net, 0, packet, true);
    assert!(matches!(
        hold(&mut net, 1, 30, message, NOW),
        InboxOutcome::Held(Error::Awaiting {
            wait: Wait::Plan,
            ..
        })
    ));
    net.nodes[1].restart();
    let invitation = invite_again(&mut net, plan, 1);
    let message = inbound(&net, 0, invitation, true);
    hold(&mut net, 1, 31, message, NOW);
    engine(&mut net, 1).accept_guardian_role(plan, NOW).unwrap();
    net.nodes[1].restart();
    assert_eq!(stored(&retry_pass(&mut net, 1, true, NOW)), 1);
    assert!(engine(&mut net, 1).quarantine().unwrap().is_empty());
}
