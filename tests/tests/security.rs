//! Adversarial scenarios on real conductors.

use sss_core::SssError;
use sss_holochain::sss_native::channel::ChannelKey;
use sss_holochain::sss_native::engine::{Event, PlanRef};
use sss_holochain::sss_native::keys::MasterKey;
use sss_holochain::sss_native::protocol::api::{
    DeliveryStatus, InboxItem, InboxQuery, KeyBindingRecord, PlanCommitmentRecord,
    PublishCommitmentInput, RegisterKeyInput, SendSealedInput,
};
use sss_holochain::sss_native::protocol::{
    AgentId, MessageContext, MessageKind, RecoveryRequestBody, SealedPacket, PROTOCOL_VERSION,
};
use sss_holochain::sss_native::store::SecureStore;
use sss_holochain::sss_native::{generate_key, Error};
use sss_holochain::{NodeError, ZomeCaller};
use sss_integration::{with_conductors, Agent, Network, RETRIED_DELIVERY_WAIT, WAIT};

const HOUR_MS: u64 = 60 * 60 * 1000;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn open_store(agent: &Agent) -> SecureStore {
    SecureStore::open(
        &agent.store_path,
        MasterKey::from_bytes(agent.master_key).unwrap(),
    )
    .unwrap()
}

/// A guardian's plaintext share, read from its encrypted store.
fn share_bytes(agent: &Agent, plan: PlanRef) -> Vec<u8> {
    let id = agent.agent_id.clone();
    open_store(agent)
        .transaction(|tx| {
            Ok(tx
                .get_share(&plan.plan_id, plan.epoch, &id)?
                .unwrap()
                .to_bytes()
                .to_vec())
        })
        .unwrap()
}

/// A participant's channel key, as if that participant had turned malicious.
fn channel_key_of(agent: &Agent) -> ChannelKey {
    let secret = open_store(agent)
        .transaction(|tx| Ok(tx.get_record("identity", b"channel-key")?.unwrap()))
        .unwrap();
    ChannelKey::from_secret_bytes(secret.as_slice().try_into().unwrap()).unwrap()
}

/// The destination key in a recovery request a guardian has stored.
fn destination_of(agent: &Agent, request_id: [u8; 32]) -> [u8; 32] {
    let record = open_store(agent)
        .transaction(|tx| Ok(tx.get_record("requests", &request_id)?.unwrap()))
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&record).unwrap();
    let body: Vec<u8> = serde_json::from_value(value["body"].clone()).unwrap();
    RecoveryRequestBody::from_bytes(&body)
        .unwrap()
        .destination_key
}

fn context(
    kind: MessageKind,
    plan: PlanRef,
    request_id: [u8; 32],
    sender: &AgentId,
    recipient: &AgentId,
    sequence: u64,
) -> MessageContext {
    MessageContext {
        protocol_version: PROTOCOL_VERSION,
        kind,
        plan_id: plan.plan_id,
        epoch: plan.epoch,
        sequence,
        request_id,
        sender: sender.clone(),
        recipient: recipient.clone(),
    }
}

async fn send(
    agent: &Agent,
    recipient: &AgentId,
    packet: SealedPacket,
) -> Result<DeliveryStatus, String> {
    agent
        .node
        .caller()
        .call::<_, DeliveryStatus>(
            "send_sealed",
            SendSealedInput {
                recipient: recipient.clone(),
                packet,
            },
        )
        .await
        .map_err(|error| error.0)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// `bytes` as msgpack would encode a sequence of small integers.
fn msgpack_ints(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for byte in bytes {
        if *byte >= 0x80 {
            out.push(0xcc);
        }
        out.push(*byte);
    }
    out
}

#[test]
fn no_plaintext_share_or_key_reaches_any_conductor_database() {
    with_conductors(async {
        let mut net = Network::start(4, "sss-privacy").await;
        let key = generate_key();
        let plan = net.enrol(&[1, 2, 3], 2, key.as_slice()).await;
        let request_id = net.agents[0]
            .node
            .request_recovery(plan.plan_id, HOUR_MS)
            .await
            .unwrap();
        net.approve(&[1, 2], request_id).await;
        net.await_ready(0, request_id).await;
        net.settle().await;

        // A sealed packet that demonstrably lives in guardian 1's conductor. If the
        // dump missed private entries, this control would fail and the scan below
        // would prove nothing.
        let inbox: Vec<InboxItem> = net.agents[1]
            .node
            .caller()
            .call(
                "get_inbox",
                InboxQuery {
                    after_seq: 0,
                    limit: 16,
                },
            )
            .await
            .unwrap();
        let control = inbox[0].packet.ciphertext.clone();

        let mut secrets: Vec<Vec<u8>> = vec![key.to_vec()];
        for index in 1..=3 {
            let encoded = share_bytes(&net.agents[index], plan);
            secrets.push(encoded[encoded.len() - 32..].to_vec());
        }

        let mut state = Vec::new();
        for index in 0..4 {
            state.extend(net.conductor_state(index).await);
        }
        assert!(
            contains(&state, &control),
            "positive control: packet not in state"
        );
        for (position, secret) in secrets.iter().enumerate() {
            assert!(
                !contains(&state, secret),
                "secret {position} found as raw bytes"
            );
            assert!(
                !contains(&state, &msgpack_ints(secret)),
                "secret {position} found as msgpack"
            );
        }

        net.shutdown().await;
    });
}

#[test]
fn private_entries_and_plan_metadata_stay_on_their_authors_conductors() {
    with_conductors(async {
        // Agent 3 takes no part in the plan, but gossips the same DHT.
        let mut net = Network::start(4, "sss-private-entry").await;
        let plan = net.enrol(&[1, 2], 2, generate_key().as_slice()).await;
        net.settle().await;

        let inbox: Vec<InboxItem> = net.agents[1]
            .node
            .caller()
            .call(
                "get_inbox",
                InboxQuery {
                    after_seq: 0,
                    limit: 16,
                },
            )
            .await
            .unwrap();
        assert!(!inbox.is_empty());
        let mut states = Vec::new();
        for index in 0..4 {
            states.push(net.conductor_state(index).await);
        }

        // A share delivery is on the recipient's conductor and nowhere else.
        let ciphertext = &inbox[0].packet.ciphertext;
        assert!(contains(&states[1], ciphertext), "positive control");
        for other in [0, 2, 3] {
            assert!(
                !contains(&states[other], ciphertext),
                "ciphertext on conductor {other}"
            );
        }

        // The manifest names the guardians. The owner keeps it in a private entry,
        // and it reaches guardians only inside ciphertext. No plaintext copy of the
        // plan identifier exists anywhere else, including on a stranger's conductor.
        assert!(contains(&states[0], &plan.plan_id), "positive control");
        for other in [1, 2, 3] {
            assert!(
                !contains(&states[other], &plan.plan_id),
                "plan id on conductor {other}"
            );
        }

        net.shutdown().await;
    });
}

#[test]
fn the_public_plan_commitment_is_a_bare_digest_signed_by_the_owner() {
    with_conductors(async {
        let mut net = Network::start(3, "sss-metadata").await;
        let plan = net.enrol(&[1, 2], 2, generate_key().as_slice()).await;
        let owner = net.agents[0].agent_id.clone();
        let commitments: Vec<PlanCommitmentRecord> = net.agents[2]
            .node
            .caller()
            .call("get_plan_commitments", owner.clone())
            .await
            .unwrap();
        assert_eq!(commitments.len(), 1);
        let status = net.agents[0].node.get_recovery_plan_status(plan).unwrap();
        assert_eq!(Some(commitments[0].plan_digest), status.plan_digest);
        assert_eq!(commitments[0].author, owner);
        assert_eq!(commitments[0].epoch, 1);

        net.shutdown().await;
    });
}

#[test]
fn integrity_rejects_forged_public_records() {
    with_conductors(async {
        let net = Network::start(2, "sss-integrity").await;
        let alice = &net.agents[0];
        let bob = &net.agents[1];
        let alice_keys: Vec<KeyBindingRecord> = bob
            .node
            .caller()
            .call("get_encryption_keys", alice.agent_id.clone())
            .await
            .unwrap();
        let alice_binding = alice_keys[0].action.clone();

        let rotate_as_bob: Result<KeyBindingRecord, _> = bob
            .node
            .caller()
            .call(
                "register_encryption_key",
                RegisterKeyInput {
                    public_key: [7; 32],
                    previous: Some(alice_binding.clone()),
                },
            )
            .await;
        let message = rotate_as_bob.unwrap_err().0;
        assert!(message.contains("Only the original author"), "{message}");

        let zero_key: Result<KeyBindingRecord, _> = alice
            .node
            .caller()
            .call(
                "register_encryption_key",
                RegisterKeyInput {
                    public_key: [0; 32],
                    previous: None,
                },
            )
            .await;
        assert!(zero_key.unwrap_err().0.contains("must not be zero"));

        let skipped_epoch: Result<PlanCommitmentRecord, _> = alice
            .node
            .caller()
            .call(
                "publish_plan_commitment",
                PublishCommitmentInput {
                    plan_digest: [1; 32],
                    epoch: 5,
                    previous: None,
                },
            )
            .await;
        assert!(skipped_epoch.unwrap_err().0.contains("no predecessor"));

        let wrong_type: Result<PlanCommitmentRecord, _> = alice
            .node
            .caller()
            .call(
                "publish_plan_commitment",
                PublishCommitmentInput {
                    plan_digest: [1; 32],
                    epoch: 2,
                    previous: Some(alice_binding),
                },
            )
            .await;
        assert!(wrong_type
            .unwrap_err()
            .0
            .contains("advance the previous epoch"));

        let zero_digest: Result<PlanCommitmentRecord, _> = alice
            .node
            .caller()
            .call(
                "publish_plan_commitment",
                PublishCommitmentInput {
                    plan_digest: [0; 32],
                    epoch: 1,
                    previous: None,
                },
            )
            .await;
        assert!(zero_digest.unwrap_err().0.contains("must not be zero"));

        net.shutdown().await;
    });
}

#[test]
fn the_inbound_grant_exposes_only_receive_sealed() {
    with_conductors(async {
        // Two agents on one conductor, so that the test can call as the other agent.
        let mut net = Network::adopt(holochain::sweettest::SweetConductorBatch::standard(1).await);
        let conductor = &mut net.conductors[0];
        let dna = sss_integration::load_dna().await;
        let apps = conductor.setup_apps("sss-cap", 2, [&dna]).await.unwrap();
        let cells = apps.cells_flattened();
        let (alice, bob) = (cells[0].zome("sss"), cells[1].agent_pubkey().clone());

        // Local calls run `init`, which creates the grant.
        let _: AgentId = conductor.call(&alice, "whoami", ()).await;

        let query = InboxQuery {
            after_seq: 0,
            limit: 8,
        };
        let denied: Result<Vec<InboxItem>, _> = conductor
            .call_from_fallible(&bob, None, &alice, "get_inbox", query)
            .await;
        assert!(format!("{denied:?}").contains("Unauthorized"), "{denied:?}");
        let denied: Result<AgentId, _> = conductor
            .call_from_fallible(&bob, None, &alice, "whoami", ())
            .await;
        assert!(format!("{denied:?}").contains("Unauthorized"), "{denied:?}");
        let denied: Result<KeyBindingRecord, _> = conductor
            .call_from_fallible(
                &bob,
                None,
                &alice,
                "register_encryption_key",
                RegisterKeyInput {
                    public_key: [1; 32],
                    previous: None,
                },
            )
            .await;
        assert!(format!("{denied:?}").contains("Unauthorized"), "{denied:?}");

        // The sender recorded is the authenticated caller.
        let key = ChannelKey::generate();
        let peer = ChannelKey::generate();
        let bob_id = AgentId::from_slice(bob.get_raw_39()).unwrap();
        let alice_id: AgentId = conductor.call(&alice, "whoami", ()).await;
        let plan = PlanRef {
            plan_id: [1; 32],
            epoch: 1,
        };
        let ctx = context(MessageKind::Invite, plan, [0; 32], &bob_id, &alice_id, 1);
        let packet = key.seal(&ctx, b"payload", &peer.public_key()).unwrap();
        let status: DeliveryStatus = conductor
            .call_from(&bob, None, &alice, "receive_sealed", packet.clone())
            .await;
        assert_eq!(status, DeliveryStatus::Stored);
        let status: DeliveryStatus = conductor
            .call_from(&bob, None, &alice, "receive_sealed", packet)
            .await;
        assert_eq!(status, DeliveryStatus::AlreadyStored);
        let inbox: Vec<InboxItem> = conductor
            .call(
                &alice,
                "get_inbox",
                InboxQuery {
                    after_seq: 0,
                    limit: 8,
                },
            )
            .await;
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].sender, bob_id);
        drop((apps, cells));
        net.shutdown().await;
    });
}

#[test]
fn a_forged_request_through_the_real_zomes_never_reaches_a_human() {
    with_conductors(async {
        let mut net = Network::start(4, "sss-forgery").await;
        let plan = net.enrol(&[1, 2], 2, generate_key().as_slice()).await;
        let owner = net.agents[0].agent_id.clone();
        let guardian = net.agents[1].agent_id.clone();
        let digest = net.agents[0]
            .node
            .get_recovery_plan_status(plan)
            .unwrap()
            .plan_digest
            .unwrap();
        let guardian_key = net.agents[1].node.engine().encryption_key();

        // Mallory is a real agent with a real, published key, outside the plan.
        let mallory_key = channel_key_of(&net.agents[3]);
        let mallory_binding = net.agents[3].node.ensure_key_registered().await.unwrap();
        let mallory = net.agents[3].agent_id.clone();
        let body = RecoveryRequestBody {
            destination_key: mallory_key.public_key(),
            plan_digest: digest,
            requester_binding: mallory_binding.action.clone(),
            issued_at_ms: now_ms(),
            expires_at_ms: now_ms() + HOUR_MS,
        }
        .to_bytes();

        // Attempt one: Mallory claims, inside the ciphertext, to be the owner.
        let claimed = context(
            MessageKind::RecoveryRequest,
            plan,
            [8; 32],
            &owner,
            &guardian,
            1,
        );
        let packet = mallory_key.seal(&claimed, &body, &guardian_key).unwrap();
        assert_eq!(
            send(&net.agents[3], &guardian, packet).await.unwrap(),
            DeliveryStatus::Stored
        );

        // Attempt two: Mallory asks in its own name.
        let honest = context(
            MessageKind::RecoveryRequest,
            plan,
            [9; 32],
            &mallory,
            &guardian,
            2,
        );
        let packet = mallory_key.seal(&honest, &body, &guardian_key).unwrap();
        assert_eq!(
            send(&net.agents[3], &guardian, packet).await.unwrap(),
            DeliveryStatus::Stored
        );

        let report = net.agents[1]
            .poll_until(WAIT, |report, _| {
                report.rejected.len() >= 2 || !report.events.is_empty()
            })
            .await
            .unwrap();
        assert_eq!(report.rejected.len(), 2, "{report:?}");
        assert!(report.rejected.iter().all(|(sender, _)| *sender == mallory));
        assert!(matches!(
            report.rejected[0].1,
            Error::ContextMismatch("sender")
        ));
        assert!(matches!(report.rejected[1].1, Error::NotAuthorized));
        assert!(net.agents[1].node.pending_approvals().unwrap().is_empty());

        net.shutdown().await;
    });
}

#[test]
fn a_redelivered_packet_is_stored_once_and_acted_on_once() {
    with_conductors(async {
        let mut net = Network::start(3, "sss-replay").await;
        let plan = net.enrol(&[1, 2], 2, generate_key().as_slice()).await;
        let request_id = net.agents[0]
            .node
            .request_recovery(plan.plan_id, HOUR_MS)
            .await
            .unwrap();
        let guardian = net.agents[1].agent_id.clone();
        net.agents[1]
            .poll_until(WAIT, |_, node| {
                !node.pending_approvals().unwrap().is_empty()
            })
            .await
            .unwrap();
        let inbox: Vec<InboxItem> = net.agents[1]
            .node
            .caller()
            .call(
                "get_inbox",
                InboxQuery {
                    after_seq: 0,
                    limit: 64,
                },
            )
            .await
            .unwrap();
        let packet = inbox.last().unwrap().packet.clone();

        assert_eq!(
            send(&net.agents[0], &guardian, packet).await.unwrap(),
            DeliveryStatus::AlreadyStored
        );
        let report = net.agents[1].node.poll().await.unwrap();
        assert!(report.events.is_empty(), "{:?}", report.events);
        assert_eq!(net.agents[1].node.pending_approvals().unwrap().len(), 1);

        // After a full restart the native ledger still refuses to act twice, even if
        // the inbox cursor is rewound to replay the whole chain.
        net.restart(1).await;
        net.agents[1].node.engine().set_inbox_cursor(0).unwrap();
        // The network takes a moment to come back. Messages wait rather than fail, so
        // keep polling until every one has been judged, then check how it was judged.
        let report = net.agents[1]
            .poll_until(WAIT, |report, _| report.deferred == 0)
            .await
            .unwrap();
        assert!(report.rejected.is_empty(), "{:?}", report.rejected);
        assert!(
            !report.events.is_empty(),
            "the rewound inbox must be replayed"
        );
        assert!(
            report.events.iter().all(|event| *event == Event::Duplicate),
            "{:?}",
            report.events
        );
        let pending = net.agents[1].node.pending_approvals().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].request_id, request_id);

        net.shutdown().await;
    });
}

#[test]
fn a_malicious_guardian_is_identified_and_an_honest_spare_completes_recovery() {
    with_conductors(async {
        let mut net = Network::start(5, "sss-malicious").await;
        let key = generate_key();
        let plan = net.enrol(&[1, 2, 3, 4], 3, key.as_slice()).await;
        let request_id = net.agents[0]
            .node
            .request_recovery(plan.plan_id, HOUR_MS)
            .await
            .unwrap();

        // Guardian 1 receives the request and answers with a corrupted share.
        net.agents[1]
            .poll_until(WAIT, |_, node| {
                !node.pending_approvals().unwrap().is_empty()
            })
            .await
            .unwrap();
        let destination = destination_of(&net.agents[1], request_id);
        let mut bad_share = share_bytes(&net.agents[1], plan);
        *bad_share.last_mut().unwrap() ^= 1;
        let owner = net.agents[0].agent_id.clone();
        let malicious = net.agents[1].agent_id.clone();
        let ctx = context(
            MessageKind::RecoveryResponse,
            plan,
            request_id,
            &malicious,
            &owner,
            5000,
        );
        let packet = channel_key_of(&net.agents[1])
            .seal(&ctx, &bad_share, &destination)
            .unwrap();
        send(&net.agents[1], &owner, packet).await.unwrap();

        let report = net.agents[0]
            .poll_until(WAIT, |report, _| {
                report
                    .events
                    .iter()
                    .any(|event| matches!(event, Event::RecoveryShareRejected { .. }))
            })
            .await
            .unwrap();
        assert!(report.events.iter().any(|event| matches!(
            event,
            Event::RecoveryShareRejected {
                guardian,
                reason: SssError::ShareAuthenticationFailed { .. },
                ..
            } if *guardian == malicious
        )));

        // Two honest guardians are not enough on their own.
        net.approve(&[2, 3], request_id).await;
        net.agents[0]
            .poll_until(WAIT, |_, node| {
                node.get_recovery_status(&request_id).unwrap().collected == 2
            })
            .await
            .unwrap();
        assert!(matches!(
            net.agents[0].node.complete_recovery(&request_id),
            Err(NodeError::Native(Error::Sss(
                SssError::InsufficientShares { have: 2, need: 3 }
            )))
        ));
        assert_eq!(
            net.agents[0]
                .node
                .get_recovery_status(&request_id)
                .unwrap()
                .rejected,
            vec![malicious]
        );

        // The fourth guardian, honest, completes it.
        net.approve(&[4], request_id).await;
        net.await_ready(0, request_id).await;
        let recovered = net.agents[0].node.complete_recovery(&request_id).unwrap();
        assert_eq!(recovered.as_slice(), key.as_slice());

        net.shutdown().await;
    });
}

#[test]
fn two_of_three_of_five_guardians_cannot_recover() {
    with_conductors(async {
        let mut net = Network::start(6, "sss-below-threshold").await;
        let plan = net
            .enrol(&[1, 2, 3, 4, 5], 3, generate_key().as_slice())
            .await;
        let request_id = net.agents[0]
            .node
            .request_recovery(plan.plan_id, HOUR_MS)
            .await
            .unwrap();
        net.approve(&[1, 2], request_id).await;
        net.agents[0]
            .poll_until(WAIT, |_, node| {
                node.get_recovery_status(&request_id).unwrap().collected == 2
            })
            .await
            .unwrap();
        assert!(matches!(
            net.agents[0].node.complete_recovery(&request_id),
            Err(NodeError::Native(Error::Sss(
                SssError::InsufficientShares { have: 2, need: 3 }
            )))
        ));

        net.shutdown().await;
    });
}

#[test]
fn a_guardian_restart_between_request_and_approval_loses_nothing() {
    with_conductors(async {
        let mut net = Network::start(3, "sss-restart").await;
        let key = generate_key();
        let plan = net.enrol(&[1, 2], 2, key.as_slice()).await;
        let request_id = net.agents[0]
            .node
            .request_recovery(plan.plan_id, HOUR_MS)
            .await
            .unwrap();
        net.agents[1]
            .poll_until(WAIT, |_, node| {
                !node.pending_approvals().unwrap().is_empty()
            })
            .await
            .unwrap();

        net.restart(1).await;
        assert_eq!(net.agents[1].node.pending_approvals().unwrap().len(), 1);
        let (sent, unsent) = net.agents[1]
            .node
            .approve_recovery_request(request_id)
            .await
            .unwrap();
        println!("right after restart: {sent} sent, {unsent} queued");

        // The network may still be coming up. An unsent share waits in the outbox,
        // and it is `poll`, which a real client runs on a timer, that retries it. The
        // first request after a restart can also vanish, which costs a whole network
        // timeout before the retry that delivers it.
        net.agents[1]
            .poll_until(RETRIED_DELIVERY_WAIT, |report, _| report.unsent == 0)
            .await
            .unwrap();

        net.approve(&[2], request_id).await;
        net.await_ready(0, request_id).await;
        let recovered = net.agents[0].node.complete_recovery(&request_id).unwrap();
        assert_eq!(recovered.as_slice(), key.as_slice());

        net.shutdown().await;
    });
}

#[test]
fn replacing_shares_in_a_new_epoch_erases_the_old_and_still_recovers() {
    with_conductors(async {
        let mut net = Network::start(4, "sss-epoch").await;
        let key = generate_key();
        let first = net.enrol(&[1, 2, 3], 2, key.as_slice()).await;
        let old_share = share_bytes(&net.agents[1], first);

        let guardians = net.ids(1..4);
        let second = net.agents[0]
            .node
            .create_next_epoch(first.plan_id, &guardians, 2)
            .await
            .unwrap();
        assert_eq!(second.epoch, 2);
        net.enrol_epoch(second, &[1, 2, 3], key.as_slice()).await;

        let new_share = share_bytes(&net.agents[1], second);
        assert_ne!(old_share, new_share);
        let id = net.agents[1].agent_id.clone();
        let gone = open_store(&net.agents[1])
            .transaction(|tx| Ok(tx.get_share(&first.plan_id, 1, &id)?.is_none()))
            .unwrap();
        assert!(gone, "epoch 1 share must be erased");

        let commitments: Vec<PlanCommitmentRecord> = net.agents[3]
            .node
            .caller()
            .call("get_plan_commitments", net.agents[0].agent_id.clone())
            .await
            .unwrap();
        assert_eq!(
            commitments.iter().map(|c| c.epoch).collect::<Vec<_>>(),
            [1, 2]
        );

        let request_id = net.agents[0]
            .node
            .request_recovery(first.plan_id, HOUR_MS)
            .await
            .unwrap();
        net.approve(&[1, 3], request_id).await;
        net.await_ready(0, request_id).await;
        let recovered = net.agents[0].node.complete_recovery(&request_id).unwrap();
        assert_eq!(recovered.as_slice(), key.as_slice());

        net.shutdown().await;
    });
}

#[test]
fn an_owner_who_lost_native_state_recovers_and_guardians_see_the_key_change() {
    with_conductors(async {
        let mut net = Network::start(3, "sss-device-loss").await;
        let key = generate_key();
        let plan = net.enrol(&[1, 2], 2, key.as_slice()).await;
        let original_key = net.agents[0].node.engine().encryption_key();

        // Agent key and source chain survive. Native keys and the store do not.
        net.lose_native_state(0).await;
        assert_ne!(net.agents[0].node.engine().encryption_key(), original_key);
        let binding = net.agents[0].node.ensure_key_registered().await.unwrap();
        assert_eq!(
            binding.key_version, 2,
            "a rotation, chained to the old binding"
        );
        assert_eq!(net.agents[0].node.restore_plans().await.unwrap(), 1);
        net.settle().await;

        let request_id = net.agents[0]
            .node
            .request_recovery(plan.plan_id, HOUR_MS)
            .await
            .unwrap();
        for index in [1, 2] {
            net.agents[index]
                .poll_until(WAIT, |_, node| {
                    !node.pending_approvals().unwrap().is_empty()
                })
                .await
                .unwrap();
            let pending = net.agents[index].node.pending_approvals().unwrap();
            assert!(pending[0].requester_key_changed, "a human must be told");
            net.agents[index]
                .node
                .approve_recovery_request(request_id)
                .await
                .unwrap();
        }
        net.await_ready(0, request_id).await;
        let recovered = net.agents[0].node.complete_recovery(&request_id).unwrap();
        assert_eq!(recovered.as_slice(), key.as_slice());

        net.shutdown().await;
    });
}

#[test]
fn a_share_for_an_offline_guardian_waits_encrypted_and_arrives_when_it_returns() {
    with_conductors(async {
        let mut net = Network::start(4, "sss-offline-delivery").await;
        let key = generate_key();
        let guardians = net.ids(1..4);
        let plan = net.agents[0]
            .node
            .create_recovery_plan(&guardians, 2, None, None)
            .await
            .unwrap();
        net.agents[0].node.invite_guardians(plan).await.unwrap();
        for index in 1..4 {
            net.agents[index]
                .poll_until(WAIT, |report, _| {
                    report
                        .events
                        .iter()
                        .any(|event| matches!(event, Event::GuardianInvited { .. }))
                })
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

        net.take_offline(3).await;
        net.agents[0]
            .node
            .distribute_shares(plan, key.as_slice())
            .await
            .unwrap();
        for index in [1, 2] {
            net.agents[index]
                .poll_until(WAIT, |report, _| {
                    report
                        .events
                        .iter()
                        .any(|event| matches!(event, Event::ShareStored { .. }))
                })
                .await
                .unwrap();
        }
        net.agents[0]
            .poll_until(WAIT, |_, node| {
                node.get_recovery_plan_status(plan)
                    .unwrap()
                    .acknowledged
                    .len()
                    == 2
            })
            .await
            .unwrap();

        // The failed delivery says why, so that a stalled outbox can be diagnosed.
        let report = net.agents[0].node.poll().await.unwrap();
        assert!(report.deliveries.iter().any(|attempt| {
            attempt.recipient == net.agents[3].agent_id && attempt.error.is_some()
        }));

        net.bring_online(3).await;
        net.settle().await;

        // The share is still in the owner's outbox. It is the owner's poll that retries.
        let retry = net.agents[0]
            .poll_until(WAIT, |report, _| report.unsent == 0)
            .await
            .unwrap();
        assert!(retry.sent >= 1, "the queued share must go out: {retry:?}");
        net.agents[3]
            .poll_until(WAIT, |report, _| {
                report
                    .events
                    .iter()
                    .any(|event| matches!(event, Event::ShareStored { .. }))
            })
            .await
            .unwrap();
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

        net.shutdown().await;
    });
}

#[test]
fn a_tampered_plan_is_not_accepted_without_the_owners_commitment() {
    with_conductors(async {
        let mut net = Network::start(4, "sss-commitment").await;
        let plan = net.enrol(&[1, 2], 2, generate_key().as_slice()).await;
        let owner = net.agents[0].agent_id.clone();
        let (manifest, sealed) = net.agents[0].node.engine().export_plan(plan).unwrap();

        // Agent 3, a stranger, imports the genuine plan.
        net.agents[3]
            .node
            .import_plan(&owner, &manifest, &sealed)
            .await
            .unwrap();

        // A different plan with a consistent manifest has no commitment from `owner`.
        let other = sss_core::split_secret(
            generate_key().as_slice(),
            &sss_core::PlanParams {
                plan_id: plan.plan_id,
                epoch: plan.epoch,
                threshold: 2,
                share_count: 2,
                context: *sss_core::RecoveryPlan::from_bytes(&sealed)
                    .unwrap()
                    .context(),
            },
        )
        .unwrap();
        let forged = net.agents[3]
            .node
            .import_plan(&owner, &manifest, &other.plan.to_bytes())
            .await;
        assert!(matches!(forged, Err(NodeError::PlanNotCommitted)));

        net.shutdown().await;
    });
}
