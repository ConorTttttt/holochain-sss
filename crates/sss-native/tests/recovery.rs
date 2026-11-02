//! The full protocol over a simulated network, honest and adversarial.
//!
//! A simulation: it does not stand in for the conductor tests in `tests/`.

mod common;

use common::*;
use sss_core::{split_secret, PlanParams, RecoveryPlan, SecretShare, SplitOutput, SssError};
use sss_native::engine::{Event, Inbound, PlanOptions, PlanRef};
use sss_native::keys::MasterKey;
use sss_native::protocol::{
    ActionId, MessageKind, PlanManifest, RecoveryRequestBody, ShareDeliveryBody, ID_LEN,
};
use sss_native::store::SecureStore;
use sss_native::{vault, Error, Wait};

fn secret() -> Vec<u8> {
    sss_native::generate_key().to_vec()
}

#[test]
fn three_of_five_with_two_guardians_offline_decrypts_the_vault() {
    let mut net = Net::new(5);
    let key = secret();
    let sealed_vault = vault::encrypt(&key, b"the deeds to the house").unwrap();
    let plan = net.enrol(3, &key);
    drop(key); // The vault key is gone from the owner.

    net.offline = vec![net.nodes[3].agent.clone(), net.nodes[5].agent.clone()];
    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.settle();
    net.approve(&[1, 2, 4], request_id);

    let status = net.nodes[0]
        .engine
        .get_recovery_status(&request_id)
        .unwrap();
    assert_eq!((status.collected, status.threshold), (3, 3));
    assert!(status.ready());
    let recovered = net.nodes[0].engine.complete_recovery(&request_id).unwrap();
    assert_eq!(
        vault::decrypt(&recovered, &sealed_vault)
            .unwrap()
            .as_slice(),
        b"the deeds to the house"
    );
}

#[test]
fn every_three_guardian_subset_recovers() {
    let mut net = Net::new(5);
    let key = secret();
    let plan = net.enrol(3, &key);
    for mask in 0u8..32 {
        if mask.count_ones() != 3 {
            continue;
        }
        let chosen: Vec<usize> = (1..=5).filter(|i| mask & (1 << (i - 1)) != 0).collect();
        let (request_id, _) = net.nodes[0]
            .engine
            .request_recovery(plan.plan_id, NOW, HOUR)
            .unwrap();
        net.settle();
        net.approve(&chosen, request_id);
        let recovered = net.nodes[0].engine.complete_recovery(&request_id).unwrap();
        assert_eq!(*recovered, key, "guardians {chosen:?}");
    }
}

#[test]
fn two_approvals_cannot_reconstruct() {
    let mut net = Net::new(5);
    let plan = net.enrol(3, &secret());
    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.settle();
    net.approve(&[1, 2], request_id);
    assert!(!net.nodes[0]
        .engine
        .get_recovery_status(&request_id)
        .unwrap()
        .ready());
    assert!(matches!(
        net.nodes[0].engine.complete_recovery(&request_id),
        Err(Error::Sss(SssError::InsufficientShares {
            have: 2,
            need: 3
        }))
    ));
    // The failed attempt does not end the session.
    net.approve(&[3], request_id);
    net.nodes[0].engine.complete_recovery(&request_id).unwrap();
}

#[test]
fn no_share_moves_without_explicit_approval() {
    let mut net = Net::new(5);
    let plan = net.enrol(3, &secret());
    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    let events = net.settle();
    let requested = events
        .iter()
        .filter(|e| matches!(e, Event::RecoveryRequested(_)))
        .count();
    assert_eq!(requested, 5);
    assert_eq!(
        net.nodes[0]
            .engine
            .get_recovery_status(&request_id)
            .unwrap()
            .collected,
        0
    );
    assert_eq!(net.nodes[1].engine.pending_approvals(NOW).unwrap().len(), 1);
}

#[test]
fn distribution_waits_for_the_enrolment_policy() {
    let mut net = Net::new(5);
    let options = net.options(3);
    let plan = net.nodes[0].engine.create_recovery_plan(options).unwrap();
    net.nodes[0].engine.invite_guardians(plan, NOW).unwrap();
    net.settle();
    for node in &mut net.nodes[1..5] {
        node.engine.accept_guardian_role(plan, NOW).unwrap();
    }
    net.settle();
    assert!(matches!(
        net.nodes[0].engine.distribute_shares(plan, &secret(), NOW),
        Err(Error::EnrolmentIncomplete {
            accepted: 4,
            required: 5
        })
    ));
    net.nodes[5].engine.accept_guardian_role(plan, NOW).unwrap();
    net.settle();
    net.nodes[0]
        .engine
        .distribute_shares(plan, &secret(), NOW)
        .unwrap();
    net.settle();
    let status = net.nodes[0].engine.get_recovery_plan_status(plan).unwrap();
    assert_eq!(status.acknowledged.len(), 5);
}

#[test]
fn a_relaxed_policy_distributes_to_acceptors_only_and_still_recovers() {
    let mut net = Net::new(5);
    let key = secret();
    let options = PlanOptions {
        required_acceptances: Some(3),
        ..net.options(3)
    };
    let plan = net.nodes[0].engine.create_recovery_plan(options).unwrap();
    net.nodes[0].engine.invite_guardians(plan, NOW).unwrap();
    net.settle();
    for node in &mut net.nodes[1..4] {
        node.engine.accept_guardian_role(plan, NOW).unwrap();
    }
    net.nodes[4]
        .engine
        .decline_guardian_role(plan, NOW)
        .unwrap();
    net.settle();
    let status = net.nodes[0].engine.get_recovery_plan_status(plan).unwrap();
    assert_eq!((status.accepted.len(), status.declined.len()), (3, 1));
    net.nodes[0]
        .engine
        .distribute_shares(plan, &key, NOW)
        .unwrap();
    net.settle();
    assert_eq!(
        net.nodes[0]
            .engine
            .get_recovery_plan_status(plan)
            .unwrap()
            .acknowledged
            .len(),
        3
    );

    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.queues.clear();
    net.flush();
    // Nodes 4 and 5 hold no share and must refuse rather than crash.
    for target in [4usize, 5] {
        let agent = net.nodes[target].agent.clone();
        let owner = net.nodes[0].agent.clone();
        let (_, packet) = net.queues.get_mut(&agent).unwrap().pop_front().unwrap();
        assert!(net.deliver(&agent, &owner, packet).is_err());
    }
    net.settle();
    net.approve(&[1, 2, 3], request_id);
    assert_eq!(
        *net.nodes[0].engine.complete_recovery(&request_id).unwrap(),
        key
    );
}

#[test]
fn guardian_restart_keeps_the_share_and_replay_is_a_no_op() {
    let mut net = Net::new(3);
    let key = secret();
    let plan = net.enrol(2, &key);
    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.flush();
    let agent = net.nodes[1].agent.clone();
    let owner = net.nodes[0].agent.clone();
    let (_, packet) = net.queues.get_mut(&agent).unwrap().pop_front().unwrap();
    assert!(matches!(
        net.deliver(&agent, &owner, packet.clone()).unwrap(),
        Event::RecoveryRequested(_)
    ));

    net.nodes[1].restart();
    assert_eq!(
        net.deliver(&agent, &owner, packet).unwrap(),
        Event::Duplicate
    );
    assert_eq!(net.nodes[1].engine.pending_approvals(NOW).unwrap().len(), 1);

    net.settle();
    net.approve(&[1, 2], request_id);
    assert_eq!(
        *net.nodes[0].engine.complete_recovery(&request_id).unwrap(),
        key
    );
}

#[test]
fn a_replayed_share_delivery_is_ignored() {
    let mut net = Net::new(3);
    let options = net.options(2);
    let plan = net.nodes[0].engine.create_recovery_plan(options).unwrap();
    net.nodes[0].engine.invite_guardians(plan, NOW).unwrap();
    net.settle();
    for node in &mut net.nodes[1..] {
        node.engine.accept_guardian_role(plan, NOW).unwrap();
    }
    net.settle();
    net.nodes[0]
        .engine
        .distribute_shares(plan, &secret(), NOW)
        .unwrap();
    net.flush();
    let agent = net.nodes[1].agent.clone();
    let owner = net.nodes[0].agent.clone();
    let (_, packet) = net.queues.get_mut(&agent).unwrap().pop_front().unwrap();
    assert!(matches!(
        net.deliver(&agent, &owner, packet.clone()).unwrap(),
        Event::ShareStored { .. }
    ));
    assert_eq!(
        net.deliver(&agent, &owner, packet).unwrap(),
        Event::Duplicate
    );
}

#[test]
fn tampered_packets_change_nothing() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.flush();
    let agent = net.nodes[1].agent.clone();
    let owner = net.nodes[0].agent.clone();
    let (_, mut packet) = net.queues.get_mut(&agent).unwrap().pop_front().unwrap();
    packet.ciphertext[40] ^= 1;
    assert!(matches!(
        net.deliver(&agent, &owner, packet),
        Err(Error::Crypto)
    ));
    assert!(net.nodes[1]
        .engine
        .pending_approvals(NOW)
        .unwrap()
        .is_empty());
}

#[test]
fn packet_for_one_guardian_delivered_to_another_is_refused() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.flush();
    let first = net.nodes[1].agent.clone();
    let second = net.nodes[2].agent.clone();
    let owner = net.nodes[0].agent.clone();
    let (_, packet) = net.queues.get_mut(&first).unwrap().pop_front().unwrap();
    assert!(matches!(
        net.deliver(&second, &owner, packet),
        Err(Error::WrongRecipient)
    ));
}

#[test]
fn missing_binding_is_retryable_and_a_false_binding_is_fatal() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.flush();
    let agent = net.nodes[1].agent.clone();
    let owner = net.nodes[0].agent.clone();
    let (_, packet) = net.queues.get_mut(&agent).unwrap().pop_front().unwrap();
    let target = net.index_of(&agent);
    let no_binding = Inbound {
        sender: owner.clone(),
        packet: packet.clone(),
        sender_bindings: Vec::new(),
    };
    assert!(matches!(
        net.nodes[target].engine.handle_inbound(no_binding, NOW),
        Err(Error::SenderKeyUnavailable)
    ));

    // A binding authored by someone other than the sender.
    let foreign = net.nodes[2].binding.clone();
    let forged = Inbound {
        sender: owner.clone(),
        packet: packet.clone(),
        sender_bindings: vec![foreign],
    };
    assert!(matches!(
        net.nodes[target].engine.handle_inbound(forged, NOW),
        Err(Error::UntrustedSenderKey)
    ));
    // The real delivery was not consumed by either failure.
    assert!(matches!(
        net.deliver(&agent, &owner, packet).unwrap(),
        Event::RecoveryRequested(_)
    ));
}

#[test]
fn a_forged_sender_identity_is_refused() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    let mallory = Node::create(net.directory(), 99);
    let victim = net.nodes[0].agent.clone();
    let target = net.nodes[1].agent.clone();
    let target_key = net.nodes[1].key.public_key();
    let digest = plan_digest(&mut net, plan);
    let body = request_body(digest, &mallory, mallory.key.public_key());

    // Mallory's key, Mallory's binding, but the context claims the owner.
    let packet = forge(
        &mallory,
        MessageKind::RecoveryRequest,
        plan,
        [8; 32],
        &victim,
        &target,
        1,
        &target_key,
        &body,
    );
    let index = net.index_of(&target);
    let inbound = Inbound {
        sender: mallory.agent.clone(),
        packet: packet.clone(),
        sender_bindings: vec![mallory.binding.clone()],
    };
    assert!(matches!(
        net.nodes[index].engine.handle_inbound(inbound, NOW),
        Err(Error::ContextMismatch("sender"))
    ));

    // The same with a transport that lies about the sender: the binding fails.
    let lying = Inbound {
        sender: victim,
        packet,
        sender_bindings: vec![mallory.binding.clone()],
    };
    assert!(matches!(
        net.nodes[index].engine.handle_inbound(lying, NOW),
        Err(Error::UntrustedSenderKey)
    ));
}

fn plan_digest(net: &mut Net, plan: sss_native::engine::PlanRef) -> [u8; 32] {
    net.nodes[0]
        .engine
        .get_recovery_plan_status(plan)
        .unwrap()
        .plan_digest
        .unwrap()
}

fn request_body(digest: [u8; 32], requester: &Node, destination: [u8; 32]) -> Vec<u8> {
    RecoveryRequestBody {
        destination_key: destination,
        plan_digest: digest,
        requester_binding: requester.binding.action.clone(),
        issued_at_ms: NOW,
        expires_at_ms: NOW + HOUR,
    }
    .to_bytes()
}

#[test]
fn an_unauthorized_requester_is_refused_even_with_a_valid_binding() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    let digest = plan_digest(&mut net, plan);
    let mallory = Node::create(net.directory(), 99);
    let target = net.nodes[1].agent.clone();
    let body = request_body(digest, &mallory, mallory.key.public_key());
    let packet = forge(
        &mallory,
        MessageKind::RecoveryRequest,
        plan,
        [8; 32],
        &mallory.agent,
        &target,
        1,
        &net.nodes[1].key.public_key(),
        &body,
    );
    let index = net.index_of(&target);
    let inbound = Inbound {
        sender: mallory.agent.clone(),
        packet,
        sender_bindings: vec![mallory.binding.clone()],
    };
    assert!(matches!(
        net.nodes[index].engine.handle_inbound(inbound, NOW),
        Err(Error::NotAuthorized)
    ));
    assert!(net.nodes[index]
        .engine
        .pending_approvals(NOW)
        .unwrap()
        .is_empty());
}

#[test]
fn a_guardian_cannot_start_a_recovery_of_a_plan_it_holds() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    assert!(matches!(
        net.nodes[1]
            .engine
            .request_recovery(plan.plan_id, NOW, HOUR),
        Err(Error::UnknownPlan)
    ));
    let (manifest, sealed) = net.nodes[0].engine.export_plan(plan).unwrap();
    net.nodes[1].engine.import_plan(&manifest, &sealed).unwrap();
    assert!(matches!(
        net.nodes[1]
            .engine
            .request_recovery(plan.plan_id, NOW, HOUR),
        Err(Error::NotAuthorized)
    ));
}

#[test]
fn shares_cannot_be_redirected_by_substituting_the_destination_key() {
    // Everything a network attacker can reach is outside the ciphertext. The
    // destination travels inside, so all it can do is break the packet.
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.flush();
    let agent = net.nodes[1].agent.clone();
    let owner = net.nodes[0].agent.clone();
    let (_, mut packet) = net.queues.get_mut(&agent).unwrap().pop_front().unwrap();
    let attacker = sss_native::channel::ChannelKey::generate();
    packet.sender_key = attacker.public_key();
    // No binding of the owner's binds that key, so the packet cannot be opened.
    assert!(matches!(
        net.deliver(&agent, &owner, packet),
        Err(Error::SenderKeyUnavailable)
    ));

    // A request that the attacker seals itself names the attacker as sender,
    // which `an_unauthorized_requester_is_refused` covers.
    assert!(net.nodes[1]
        .engine
        .pending_approvals(NOW)
        .unwrap()
        .is_empty());
}

#[test]
fn a_share_released_to_one_destination_cannot_be_opened_elsewhere() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.settle();
    net.nodes[1]
        .engine
        .approve_recovery_request(request_id, NOW)
        .unwrap();
    net.flush();
    let owner = net.nodes[0].agent.clone();
    let (sender, packet) = net.queues.get_mut(&owner).unwrap().pop_front().unwrap();
    // Even the requester's static key cannot read it, only the fresh key.
    assert!(net.nodes[0]
        .key
        .open(&net.nodes[1].key.public_key(), &packet)
        .is_err());
    assert!(matches!(
        net.deliver(&owner, &sender, packet).unwrap(),
        Event::RecoveryShareAccepted { .. }
    ));
}

#[test]
fn a_malicious_share_is_attributed_and_with_exactly_threshold_blocks_recovery() {
    let mut net = Net::new(5);
    let key = secret();
    let plan = net.enrol(3, &key);
    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    let events = net.settle();
    let destination = net.queue_destination(&events, request_id);

    // Guardian 1 turns malicious: it answers with a corrupted copy of its share.
    let mut share = honest_share_bytes(&mut net, 1, plan, destination, request_id);
    let last = share.len() - 1;
    share[last] ^= 1;
    let owner = net.nodes[0].agent.clone();
    let packet = forge(
        &net.nodes[1],
        MessageKind::RecoveryResponse,
        plan,
        request_id,
        &net.nodes[1].agent,
        &owner,
        1000,
        &destination,
        &share,
    );
    let guardian = net.nodes[1].agent.clone();
    let event = net.deliver(&owner, &guardian, packet).unwrap();
    assert!(matches!(
        event,
        Event::RecoveryShareRejected {
            reason: SssError::ShareAuthenticationFailed { share_index: 1 },
            ..
        }
    ));
    let status = net.nodes[0]
        .engine
        .get_recovery_status(&request_id)
        .unwrap();
    assert_eq!(status.rejected, vec![guardian]);

    // With only two honest guardians recovery cannot finish. This is the
    // documented limit: a bad share costs one guardian, it cannot be repaired.
    net.approve(&[2, 3], request_id);
    assert!(matches!(
        net.nodes[0].engine.complete_recovery(&request_id),
        Err(Error::Sss(SssError::InsufficientShares {
            have: 2,
            need: 3
        }))
    ));

    // A further honest guardian completes it.
    net.approve(&[4], request_id);
    assert_eq!(
        *net.nodes[0].engine.complete_recovery(&request_id).unwrap(),
        key
    );
}

#[test]
fn a_guardian_cannot_submit_another_guardians_share() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    let events = net.settle();
    let destination = net.queue_destination(&events, request_id);
    let stolen = honest_share_bytes(&mut net, 2, plan, destination, request_id);
    let owner = net.nodes[0].agent.clone();
    let guardian = net.nodes[1].agent.clone();
    let packet = forge(
        &net.nodes[1],
        MessageKind::RecoveryResponse,
        plan,
        request_id,
        &guardian,
        &owner,
        1000,
        &destination,
        &stolen,
    );
    assert!(matches!(
        net.deliver(&owner, &guardian, packet).unwrap(),
        Event::RecoveryShareRejected { .. }
    ));
    assert_eq!(
        net.nodes[0]
            .engine
            .get_recovery_status(&request_id)
            .unwrap()
            .collected,
        0
    );
}

#[test]
fn malformed_share_in_a_response_is_rejected_without_ending_the_session() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    let events = net.settle();
    let destination = net.queue_destination(&events, request_id);
    let owner = net.nodes[0].agent.clone();
    let guardian = net.nodes[1].agent.clone();
    let packet = forge(
        &net.nodes[1],
        MessageKind::RecoveryResponse,
        plan,
        request_id,
        &guardian,
        &owner,
        1000,
        &destination,
        b"not a share",
    );
    assert!(matches!(
        net.deliver(&owner, &guardian, packet).unwrap(),
        Event::RecoveryShareRejected {
            reason: SssError::MalformedShare,
            ..
        }
    ));
    net.approve(&[1, 2], request_id);
    net.nodes[0].engine.complete_recovery(&request_id).unwrap();
}

#[test]
fn duplicate_responses_do_not_count_twice() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.settle();
    net.nodes[1]
        .engine
        .approve_recovery_request(request_id, NOW)
        .unwrap();
    net.flush();
    let owner = net.nodes[0].agent.clone();
    let (sender, packet) = net.queues.get_mut(&owner).unwrap().pop_front().unwrap();
    assert!(matches!(
        net.deliver(&owner, &sender, packet.clone()).unwrap(),
        Event::RecoveryShareAccepted { .. }
    ));
    assert_eq!(
        net.deliver(&owner, &sender, packet).unwrap(),
        Event::Duplicate
    );
    assert_eq!(
        net.nodes[0]
            .engine
            .get_recovery_status(&request_id)
            .unwrap()
            .collected,
        1
    );
    assert!(matches!(
        net.nodes[1]
            .engine
            .approve_recovery_request(request_id, NOW),
        Err(Error::AlreadyAnswered)
    ));
}

#[test]
fn a_share_cannot_be_sent_over_the_static_channel() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.settle();
    let owner = net.nodes[0].agent.clone();
    let guardian = net.nodes[1].agent.clone();
    let packet = forge(
        &net.nodes[1],
        MessageKind::RecoveryResponse,
        plan,
        request_id,
        &guardian,
        &owner,
        1000,
        &net.nodes[0].key.public_key(),
        b"x",
    );
    assert!(matches!(
        net.deliver(&owner, &guardian, packet),
        Err(Error::ContextMismatch(_))
    ));
}

#[test]
fn responses_bound_to_a_different_request_plan_or_epoch_are_refused() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    let events = net.settle();
    let destination = net.queue_destination(&events, request_id);
    let owner = net.nodes[0].agent.clone();
    let guardian = net.nodes[1].agent.clone();
    let mut seq = 1000;
    let mut send = |net: &mut Net, plan: sss_native::engine::PlanRef, request: [u8; 32]| {
        seq += 1;
        let packet = forge(
            &net.nodes[1],
            MessageKind::RecoveryResponse,
            plan,
            request,
            &guardian,
            &owner,
            seq,
            &destination,
            b"x",
        );
        net.deliver(&owner, &guardian, packet)
    };
    assert!(matches!(
        send(&mut net, plan, [9; 32]),
        Err(Error::ContextMismatch("request id"))
    ));
    let other_plan = sss_native::engine::PlanRef {
        plan_id: [9; 32],
        ..plan
    };
    assert!(matches!(
        send(&mut net, other_plan, request_id),
        Err(Error::Sss(SssError::IncorrectRecoveryPlan))
    ));
    let other_epoch = sss_native::engine::PlanRef { epoch: 7, ..plan };
    assert!(matches!(
        send(&mut net, other_epoch, request_id),
        Err(Error::Sss(SssError::IncorrectEpoch))
    ));
}

#[test]
fn expired_requests_are_refused_at_every_stage() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    assert!(matches!(
        net.nodes[0].engine.request_recovery(plan.plan_id, NOW, 0),
        Err(Error::RequestExpired)
    ));
    assert!(matches!(
        net.nodes[0]
            .engine
            .request_recovery(plan.plan_id, NOW, 8 * 24 * HOUR),
        Err(Error::RequestExpired)
    ));
    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.settle();
    let later = NOW + 2 * HOUR;
    assert!(net.nodes[1]
        .engine
        .pending_approvals(later)
        .unwrap()
        .is_empty());
    assert!(matches!(
        net.nodes[1]
            .engine
            .approve_recovery_request(request_id, later),
        Err(Error::RequestExpired)
    ));

    // A request arriving after its deadline never reaches a human.
    let (late_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.flush();
    let agent = net.nodes[1].agent.clone();
    let owner = net.nodes[0].agent.clone();
    let (_, packet) = net.queues.get_mut(&agent).unwrap().pop_front().unwrap();
    let binding = net.nodes[0].binding.clone();
    let inbound = Inbound {
        sender: owner,
        packet,
        sender_bindings: vec![binding],
    };
    assert!(matches!(
        net.nodes[1].engine.handle_inbound(inbound, later),
        Err(Error::RequestExpired)
    ));
    net.nodes[0].engine.abandon_recovery(&late_id);

    // An expired packet is never sent.
    let (_, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    assert!(net.nodes[0]
        .engine
        .pending_outbound(later)
        .unwrap()
        .is_empty());
}

#[test]
fn a_request_for_a_replaced_epoch_is_refused() {
    let mut net = Net::new(3);
    let key = secret();
    let first = net.enrol(2, &key);
    let digest = plan_digest(&mut net, first);
    let options = net.options(2);
    let second = net.nodes[0]
        .engine
        .create_next_epoch(first.plan_id, options)
        .unwrap();
    assert_eq!(second.epoch, 2);
    net.enrol_existing(second, &key);

    // A request for epoch 1, sealed by the genuine owner key.
    let target = net.nodes[1].agent.clone();
    let body = request_body(digest, &net.nodes[0], net.nodes[0].key.public_key());
    let packet = forge(
        &net.nodes[0],
        MessageKind::RecoveryRequest,
        first,
        [8; 32],
        &net.nodes[0].agent,
        &target,
        500,
        &net.nodes[1].key.public_key(),
        &body,
    );
    let owner = net.nodes[0].agent.clone();
    assert!(matches!(
        net.deliver(&target, &owner, packet),
        Err(Error::Sss(SssError::IncorrectEpoch))
    ));

    // Recovery uses the new epoch and succeeds.
    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(first.plan_id, NOW, HOUR)
        .unwrap();
    net.settle();
    net.approve(&[1, 3], request_id);
    assert_eq!(
        *net.nodes[0].engine.complete_recovery(&request_id).unwrap(),
        key
    );
}

#[test]
fn a_stale_invitation_is_refused_after_the_epoch_has_advanced() {
    let mut net = Net::new(3);
    let key = secret();
    let first = net.enrol(2, &key);
    let options = net.options(2);
    let second = net.nodes[0]
        .engine
        .create_next_epoch(first.plan_id, options)
        .unwrap();
    net.enrol_existing(second, &key);
    let (manifest, _) = net.nodes[0].engine.export_plan(second).unwrap();
    let mut old = sss_native::protocol::PlanManifest::from_bytes(&manifest).unwrap();
    old.epoch = 1;
    let target = net.nodes[1].agent.clone();
    let owner = net.nodes[0].agent.clone();
    let packet = forge(
        &net.nodes[0],
        MessageKind::Invite,
        first,
        [0; 32],
        &owner,
        &target,
        900,
        &net.nodes[1].key.public_key(),
        &old.to_bytes(),
    );
    assert!(matches!(
        net.deliver(&target, &owner, packet),
        Err(Error::StaleEpoch)
    ));
}

#[test]
fn a_malformed_share_is_refused_whatever_the_guardian_has_decided() {
    let mut net = Net::new(3);
    let options = net.options(2);
    let plan = net.nodes[0].engine.create_recovery_plan(options).unwrap();
    net.nodes[0].engine.invite_guardians(plan, NOW).unwrap();
    net.settle();
    let target = net.nodes[1].agent.clone();
    let owner = net.nodes[0].agent.clone();
    let packet = forge(
        &net.nodes[0],
        MessageKind::ShareDelivery,
        plan,
        [0; 32],
        &owner,
        &target,
        900,
        &net.nodes[1].key.public_key(),
        b"irrelevant",
    );
    assert!(matches!(
        net.deliver(&target, &owner, packet),
        Err(Error::Protocol(_))
    ));
}

#[test]
fn an_invitation_with_a_mismatched_owner_or_key_is_refused() {
    let mut net = Net::new(3);
    let options = net.options(2);
    let plan = net.nodes[0].engine.create_recovery_plan(options).unwrap();
    net.nodes[0].engine.invite_guardians(plan, NOW).unwrap();
    net.flush();
    let target = net.nodes[1].agent.clone();
    let owner = net.nodes[0].agent.clone();
    let (_, genuine) = net.queues.get_mut(&target).unwrap().pop_front().unwrap();
    let (_, payload) = net.nodes[1]
        .key
        .open(&net.nodes[0].key.public_key(), &genuine)
        .unwrap();

    // A guardian relaying the owner's manifest as its own invitation.
    let relay = net.nodes[2].agent.clone();
    let packet = forge(
        &net.nodes[2],
        MessageKind::Invite,
        plan,
        [0; 32],
        &relay,
        &target,
        1,
        &net.nodes[1].key.public_key(),
        &payload,
    );
    assert!(matches!(
        net.deliver(&target, &relay, packet),
        Err(Error::ContextMismatch("manifest owner"))
    ));
    assert!(matches!(
        net.deliver(&target, &owner, genuine).unwrap(),
        Event::GuardianInvited { .. }
    ));
}

#[test]
fn a_guardian_answer_for_a_different_manifest_is_refused() {
    let mut net = Net::new(3);
    let options = net.options(2);
    let plan = net.nodes[0].engine.create_recovery_plan(options).unwrap();
    net.nodes[0].engine.invite_guardians(plan, NOW).unwrap();
    net.settle();
    let owner = net.nodes[0].agent.clone();
    let guardian = net.nodes[1].agent.clone();
    let packet = forge(
        &net.nodes[1],
        MessageKind::Accept,
        plan,
        [0; 32],
        &guardian,
        &owner,
        1,
        &net.nodes[0].key.public_key(),
        &[0xaa; 32],
    );
    assert!(matches!(
        net.deliver(&owner, &guardian, packet),
        Err(Error::ContextMismatch(_))
    ));
    assert!(net.nodes[0]
        .engine
        .get_recovery_plan_status(plan)
        .unwrap()
        .accepted
        .is_empty());
}

#[test]
fn sender_outside_the_roster_cannot_accept() {
    let mut net = Net::new(3);
    let options = net.options(2);
    let plan = net.nodes[0].engine.create_recovery_plan(options).unwrap();
    net.nodes[0].engine.invite_guardians(plan, NOW).unwrap();
    net.settle();
    let mallory = Node::create(net.directory(), 99);
    let owner = net.nodes[0].agent.clone();
    let packet = forge(
        &mallory,
        MessageKind::Accept,
        plan,
        [0; 32],
        &mallory.agent,
        &owner,
        1,
        &net.nodes[0].key.public_key(),
        &[0; 32],
    );
    let inbound = Inbound {
        sender: mallory.agent.clone(),
        packet,
        sender_bindings: vec![mallory.binding.clone()],
    };
    assert!(matches!(
        net.nodes[0].engine.handle_inbound(inbound, NOW),
        Err(Error::NotAuthorized)
    ));
}

#[test]
fn a_replaced_key_on_a_roster_member_is_refused() {
    let mut net = Net::new(3);
    let options = net.options(2);
    let plan = net.nodes[0].engine.create_recovery_plan(options).unwrap();
    net.nodes[0].engine.invite_guardians(plan, NOW).unwrap();
    net.settle();
    // A genuinely author-signed but unpinned key does not satisfy the roster.
    let imposter = Node::create(net.directory(), 99);
    let guardian = net.nodes[1].agent.clone();
    let owner = net.nodes[0].agent.clone();
    let digest = [0u8; 32];
    let packet = forge(
        &imposter,
        MessageKind::Accept,
        plan,
        [0; 32],
        &guardian,
        &owner,
        1,
        &net.nodes[0].key.public_key(),
        &digest,
    );
    let mut rotated = imposter.binding.clone();
    rotated.author = guardian.clone();
    let inbound = Inbound {
        sender: guardian,
        packet,
        sender_bindings: vec![rotated],
    };
    assert!(matches!(
        net.nodes[0].engine.handle_inbound(inbound, NOW),
        Err(Error::UntrustedSenderKey)
    ));
}

#[test]
fn a_changed_requester_key_is_surfaced_to_the_guardian() {
    // The agent key survives but the native store is lost: the owner registers a
    // new X25519 key and must be recognizable as changed, not silently trusted.
    let mut net = Net::new(3);
    let key = secret();
    let plan = net.enrol(2, &key);
    let (manifest, sealed) = net.nodes[0].engine.export_plan(plan).unwrap();
    let directory = net.directory().to_path_buf();
    let mut replacement = Node::create(&directory, 77);
    replacement.agent = net.nodes[0].agent.clone();
    let store = sss_native::store::SecureStore::open(
        &directory.join("replacement.sqlite"),
        sss_native::keys::MasterKey::generate(),
    )
    .unwrap();
    let mut engine = sss_native::engine::Engine::open(store, replacement.agent.clone()).unwrap();
    replacement.key = sss_native::channel::ChannelKey::from_secret_bytes(&[5; 32]).unwrap();
    engine.import_plan(&manifest, &sealed).unwrap();
    engine
        .set_key_binding(&sss_native::protocol::ActionId::new([0xee; ID_LEN]))
        .unwrap();
    let public = engine.encryption_key();
    let (request_id, _) = engine.request_recovery(plan.plan_id, NOW, HOUR).unwrap();
    let outbound = engine.pending_outbound(NOW).unwrap();
    let packet = outbound[0].packet.clone();
    let target = outbound[0].recipient.clone();
    let index = net.index_of(&target);
    let binding = sss_native::protocol::api::KeyBindingRecord {
        action: sss_native::protocol::ActionId::new([0xee; ID_LEN]),
        author: replacement.agent.clone(),
        public_key: public,
        key_version: 2,
    };
    let inbound = Inbound {
        sender: replacement.agent.clone(),
        packet,
        sender_bindings: vec![binding],
    };
    match net.nodes[index]
        .engine
        .handle_inbound(inbound, NOW)
        .unwrap()
    {
        Event::RecoveryRequested(pending) => {
            assert_eq!(pending.request_id, request_id);
            assert!(pending.requester_key_changed);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn delegated_requester_recovers_with_an_imported_plan() {
    let mut net = Net::new(3);
    let key = secret();
    let delegate = Node::create(net.directory(), 50);
    let options = PlanOptions {
        requesters: Some(vec![net.nodes[0].agent.clone(), delegate.agent.clone()]),
        ..net.options(2)
    };
    let plan = net.nodes[0].engine.create_recovery_plan(options).unwrap();
    net.enrol_existing(plan, &key);
    let (manifest, sealed) = net.nodes[0].engine.export_plan(plan).unwrap();
    net.nodes.push(delegate);
    let delegate_index = net.nodes.len() - 1;
    let digest = net.nodes[delegate_index]
        .engine
        .import_plan(&manifest, &sealed)
        .unwrap();
    assert_eq!(digest, plan_digest(&mut net, plan));
    let (request_id, _) = net.nodes[delegate_index]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.settle();
    net.approve(&[1, 2], request_id);
    assert_eq!(
        *net.nodes[delegate_index]
            .engine
            .complete_recovery(&request_id)
            .unwrap(),
        key
    );
}

#[test]
fn a_tampered_plan_cannot_be_imported() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    let (manifest, sealed) = net.nodes[0].engine.export_plan(plan).unwrap();
    let other = Net::new(3);
    let mut other_nodes = other;
    let other_plan = other_nodes.enrol(2, &secret());
    let (_, foreign) = other_nodes.nodes[0].engine.export_plan(other_plan).unwrap();
    assert!(matches!(
        net.nodes[1].engine.import_plan(&manifest, &foreign),
        Err(Error::Sss(SssError::IncorrectRecoveryPlan))
    ));
    let mut truncated = sealed;
    truncated.pop();
    assert!(net.nodes[1]
        .engine
        .import_plan(&manifest, &truncated)
        .is_err());
}

#[test]
fn a_restarted_requester_loses_the_session_by_design_and_can_start_again() {
    let mut net = Net::new(3);
    let key = secret();
    let plan = net.enrol(2, &key);
    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    net.settle();
    net.approve(&[1], request_id);
    net.nodes[0].restart();
    assert!(matches!(
        net.nodes[0].engine.get_recovery_status(&request_id),
        Err(Error::UnknownRequest)
    ));
    let (fresh, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    assert_ne!(fresh, request_id);
    net.settle();
    net.approve(&[1, 2], fresh);
    assert_eq!(*net.nodes[0].engine.complete_recovery(&fresh).unwrap(), key);
}

#[test]
fn an_undelivered_packet_survives_a_restart_and_reaches_a_returning_guardian() {
    let mut net = Net::new(3);
    let key = secret();
    let options = net.options(2);
    let plan = net.nodes[0].engine.create_recovery_plan(options).unwrap();
    net.nodes[0].engine.invite_guardians(plan, NOW).unwrap();
    net.settle();
    for node in &mut net.nodes[1..] {
        node.engine.accept_guardian_role(plan, NOW).unwrap();
    }
    net.settle();
    let absent = net.nodes[3].agent.clone();
    net.offline = vec![absent];
    net.nodes[0]
        .engine
        .distribute_shares(plan, &key, NOW)
        .unwrap();
    net.settle();
    assert_eq!(
        net.nodes[0]
            .engine
            .get_recovery_plan_status(plan)
            .unwrap()
            .acknowledged
            .len(),
        2
    );

    net.nodes[0].restart();
    net.offline.clear();
    net.settle();
    assert_eq!(
        net.nodes[0]
            .engine
            .get_recovery_plan_status(plan)
            .unwrap()
            .acknowledged
            .len(),
        3
    );
}

#[test]
fn a_store_cannot_be_reopened_for_a_different_agent() {
    let net = Net::new(2);
    let (path, master) = (net.nodes[1].path.clone(), net.nodes[1].master);
    let store = sss_native::store::SecureStore::open(
        &path,
        sss_native::keys::MasterKey::from_bytes(master).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        sss_native::engine::Engine::open(store, agent(200)),
        Err(Error::WrongState(_))
    ));
}

#[test]
fn distribution_happens_once_per_epoch() {
    let mut net = Net::new(3);
    let key = secret();
    let plan = net.enrol(2, &key);
    assert!(matches!(
        net.nodes[0].engine.distribute_shares(plan, &key, NOW),
        Err(Error::WrongState(_))
    ));
}

#[test]
fn a_weak_secret_is_refused_before_anything_is_queued() {
    let mut net = Net::new(3);
    let options = net.options(2);
    let plan = net.nodes[0].engine.create_recovery_plan(options).unwrap();
    net.nodes[0].engine.invite_guardians(plan, NOW).unwrap();
    net.settle();
    for node in &mut net.nodes[1..] {
        node.engine.accept_guardian_role(plan, NOW).unwrap();
    }
    net.settle();
    assert!(matches!(
        net.nodes[0].engine.distribute_shares(plan, b"hunter2", NOW),
        Err(Error::Sss(SssError::InvalidSecret))
    ));
    assert!(net.nodes[0]
        .engine
        .pending_outbound(NOW)
        .unwrap()
        .is_empty());
}

#[test]
fn recovered_key_decrypts_nothing_it_should_not() {
    let (a, b) = (secret(), secret());
    let sealed = vault::encrypt(&a, b"contents").unwrap();
    assert!(vault::decrypt(&b, &sealed).is_err());
}

#[test]
fn share_bytes_are_not_exposed_by_debug_output_of_events() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    let (request_id, _) = net.nodes[0]
        .engine
        .request_recovery(plan.plan_id, NOW, HOUR)
        .unwrap();
    let mut events = net.settle();
    net.nodes[1]
        .engine
        .approve_recovery_request(request_id, NOW)
        .unwrap();
    events.extend(net.settle());
    let rendered = format!("{events:?}");
    assert!(!rendered.contains("share_data"));
    let _ = SecretShare::from_bytes;
}

/// A plan with every guardian accepted, and the manifest as guardians saw it.
fn enrolled_but_undistributed(net: &mut Net) -> (PlanRef, PlanManifest) {
    let options = net.options(2);
    let plan = net.nodes[0].engine.create_recovery_plan(options).unwrap();
    net.nodes[0].engine.invite_guardians(plan, NOW).unwrap();
    net.flush();
    let target = net.nodes[1].agent.clone();
    let owner = net.nodes[0].agent.clone();
    let (_, packet) = net.queues.get_mut(&target).unwrap().pop_front().unwrap();
    let (_, payload) = net.nodes[1]
        .key
        .open(&net.nodes[0].key.public_key(), &packet)
        .unwrap();
    let manifest = PlanManifest::from_bytes(&payload).unwrap();
    net.deliver(&target, &owner, packet).unwrap();
    net.settle();
    for node in &mut net.nodes[1..] {
        node.engine.accept_guardian_role(plan, NOW).unwrap();
    }
    net.settle();
    (plan, manifest)
}

/// Delivers `share` to guardian 1 from the genuine owner.
fn deliver_share(
    net: &mut Net,
    plan: PlanRef,
    manifest: &PlanManifest,
    sealed: &RecoveryPlan,
    share: &[u8],
) -> sss_native::Result<Event> {
    let manifest_bytes = manifest.to_bytes();
    let plan_bytes = sealed.to_bytes();
    let body = ShareDeliveryBody {
        manifest: &manifest_bytes,
        plan: &plan_bytes,
        share,
    };
    let mut payload = Vec::with_capacity(body.encoded_len());
    body.encode_into(&mut payload);
    let target = net.nodes[1].agent.clone();
    let owner = net.nodes[0].agent.clone();
    let packet = forge(
        &net.nodes[0],
        MessageKind::ShareDelivery,
        plan,
        [0; 32],
        &owner,
        &target,
        900,
        &net.nodes[1].key.public_key(),
        &payload,
    );
    net.deliver(&target, &owner, packet)
}

fn honest_split(plan: PlanRef, manifest: &PlanManifest) -> SplitOutput {
    split_secret(
        secret().as_slice(),
        &PlanParams {
            plan_id: plan.plan_id,
            epoch: plan.epoch,
            threshold: manifest.threshold,
            share_count: manifest.guardians.len() as u16,
            context: manifest.digest(),
        },
    )
    .unwrap()
}

#[test]
fn a_guardian_refuses_a_share_assigned_to_another_index() {
    let mut net = Net::new(3);
    let (plan, manifest) = enrolled_but_undistributed(&mut net);
    let output = honest_split(plan, &manifest);
    // Genuine and matching its commitment, but it is guardian 2's share.
    let share = output.shares[1].to_bytes();
    assert!(matches!(
        deliver_share(&mut net, plan, &manifest, &output.plan, &share),
        Err(Error::ContextMismatch(
            "share index does not follow the roster"
        ))
    ));
    let id = net.nodes[1].agent.clone();
    let mut store = SecureStore::open(
        &net.nodes[1].path,
        MasterKey::from_bytes(net.nodes[1].master).unwrap(),
    )
    .unwrap();
    let stored = store.transaction(|tx| Ok(tx.get_share(&plan.plan_id, 1, &id)?.is_some()));
    assert!(!stored.unwrap(), "a refused share must not be persisted");
}

#[test]
fn a_guardian_refuses_a_share_that_fails_its_commitment() {
    let mut net = Net::new(3);
    let (plan, manifest) = enrolled_but_undistributed(&mut net);
    let output = honest_split(plan, &manifest);
    let mut share = output.shares[0].to_bytes().to_vec();
    *share.last_mut().unwrap() ^= 1;
    assert!(matches!(
        deliver_share(&mut net, plan, &manifest, &output.plan, &share),
        Err(Error::Sss(SssError::ShareAuthenticationFailed {
            share_index: 1
        }))
    ));
}

#[test]
fn a_plan_whose_context_is_not_this_manifest_is_refused() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    let (manifest, sealed) = net.nodes[0].engine.export_plan(plan).unwrap();
    let parsed = PlanManifest::from_bytes(&manifest).unwrap();
    let real = RecoveryPlan::from_bytes(&sealed).unwrap();
    // Same plan, epoch, threshold and count. Only the roster commitment differs,
    // which is what a swapped guardian list would look like.
    let forged = split_secret(
        secret().as_slice(),
        &PlanParams {
            plan_id: plan.plan_id,
            epoch: plan.epoch,
            threshold: real.threshold(),
            share_count: real.share_count(),
            context: [0x77; 32],
        },
    )
    .unwrap();
    assert_ne!(forged.plan.context(), &parsed.digest());
    assert!(matches!(
        net.nodes[1]
            .engine
            .import_plan(&manifest, &forged.plan.to_bytes()),
        Err(Error::Sss(SssError::IncorrectRecoveryPlan))
    ));
}

/// A request from the genuine owner, delivered to guardian 1.
fn owner_request(net: &mut Net, plan: PlanRef, body: &[u8]) -> sss_native::Result<Event> {
    let target = net.nodes[1].agent.clone();
    let owner = net.nodes[0].agent.clone();
    let packet = forge(
        &net.nodes[0],
        MessageKind::RecoveryRequest,
        plan,
        [8; 32],
        &owner,
        &target,
        900,
        &net.nodes[1].key.public_key(),
        body,
    );
    net.deliver(&target, &owner, packet)
}

#[test]
fn a_genuine_owner_request_for_a_different_plan_digest_is_refused() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    let destination = net.nodes[0].key.public_key();
    let body = request_body([0x55; 32], &net.nodes[0], destination);
    assert!(matches!(
        owner_request(&mut net, plan, &body),
        Err(Error::Sss(SssError::IncorrectRecoveryPlan))
    ));
    assert!(net.nodes[1]
        .engine
        .pending_approvals(NOW)
        .unwrap()
        .is_empty());
}

#[test]
fn a_request_naming_a_binding_other_than_the_one_verified_is_refused() {
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    let digest = plan_digest(&mut net, plan);
    let destination = net.nodes[0].key.public_key();
    let mut other = Node::create(net.directory(), 60);
    other.binding.action = ActionId::new([0x66; ID_LEN]);
    // A binding no one has seen may still arrive, so the request waits for it, but
    // only until its own deadline.
    let body = request_body(digest, &other, destination);
    assert!(matches!(
        owner_request(&mut net, plan, &body),
        Err(Error::Awaiting {
            wait: Wait::SenderKey,
            deadline_ms: Some(_),
            ..
        })
    ));
    // The owner's own binding of another key never binds this one.
    let mut rotated = net.nodes[0].binding.clone();
    rotated.action = ActionId::new([0x67; ID_LEN]);
    rotated.public_key = other.key.public_key();
    let mut citing = Node::create(net.directory(), 62);
    citing.binding.action = rotated.action.clone();
    let body = request_body(digest, &citing, destination);
    let target = net.nodes[1].agent.clone();
    let owner = net.nodes[0].agent.clone();
    let packet = forge(
        &net.nodes[0],
        MessageKind::RecoveryRequest,
        plan,
        [9; 32],
        &owner,
        &target,
        901,
        &net.nodes[1].key.public_key(),
        &body,
    );
    let inbound = Inbound {
        sender: owner,
        packet,
        sender_bindings: vec![net.nodes[0].binding.clone(), rotated],
    };
    assert!(matches!(
        net.nodes[1].engine.handle_inbound(inbound, NOW),
        Err(Error::UntrustedSenderKey)
    ));
    assert!(net.nodes[1]
        .engine
        .pending_approvals(NOW)
        .unwrap()
        .is_empty());
}

#[test]
fn a_message_whose_context_names_another_recipient_is_refused() {
    // Sealed to guardian 1's key, but bound to guardian 2. Guardian 1 could
    // otherwise be tricked into acting on a message meant for someone else.
    let mut net = Net::new(3);
    let plan = net.enrol(2, &secret());
    let digest = plan_digest(&mut net, plan);
    let target = net.nodes[1].agent.clone();
    let elsewhere = net.nodes[2].agent.clone();
    let owner = net.nodes[0].agent.clone();
    let body = request_body(digest, &net.nodes[0], net.nodes[0].key.public_key());
    let packet = forge(
        &net.nodes[0],
        MessageKind::RecoveryRequest,
        plan,
        [8; 32],
        &owner,
        &elsewhere,
        900,
        &net.nodes[1].key.public_key(),
        &body,
    );
    assert!(matches!(
        net.deliver(&target, &owner, packet),
        Err(Error::ContextMismatch("recipient"))
    ));
}

/// Helpers that need to read test-only state.
impl Net {
    /// The destination key of `request_id`, read the way a guardian would: by
    /// decrypting the request that guardian 1 received.
    fn queue_destination(&mut self, _events: &[Event], request_id: [u8; 32]) -> [u8; 32] {
        self.nodes[1]
            .engine
            .pending_approvals(NOW)
            .unwrap()
            .iter()
            .find(|pending| pending.request_id == request_id)
            .expect("request should be pending");
        self.nodes[1].destination_of(request_id)
    }
}

/// `guardian`'s real share, obtained by opening its own encrypted store.
fn honest_share_bytes(
    net: &mut Net,
    guardian: usize,
    plan: sss_native::engine::PlanRef,
    _destination: [u8; 32],
    _request_id: [u8; 32],
) -> Vec<u8> {
    let node = &net.nodes[guardian];
    let agent = node.agent.clone();
    let path = node.path.clone();
    let master = node.master;
    let mut store = sss_native::store::SecureStore::open(
        &path,
        sss_native::keys::MasterKey::from_bytes(master).unwrap(),
    )
    .unwrap();
    store
        .transaction(|tx| {
            Ok(tx
                .get_share(&plan.plan_id, plan.epoch, &agent)?
                .unwrap()
                .to_bytes()
                .to_vec())
        })
        .unwrap()
}
