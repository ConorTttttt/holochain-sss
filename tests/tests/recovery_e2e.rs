//! The central acceptance test: 3-of-5 recovery between five guardians on five
//! separate conductors, with two conductors actually shut down.

use std::time::Duration;

use sss_holochain::sss_native::engine::Event;
use sss_holochain::sss_native::{generate_key, vault};
use sss_integration::{with_conductors, Network};

const WAIT: Duration = Duration::from_secs(60);
const HOUR_MS: u64 = 60 * 60 * 1000;

#[test]
fn three_of_five_recovery_with_two_conductors_down() {
    with_conductors(async {
        let mut net = Network::start(6, "sss-e2e").await;
        let guardians = net.ids(1..6);

        // 1. A key is generated and protects a vault.
        let key = generate_key();
        let sealed_vault = vault::encrypt(key.as_slice(), b"contents of the vault").unwrap();

        // Enrolment. Each guardian accepts as a separate decision.
        let plan = net.agents[0]
            .node
            .create_recovery_plan(&guardians, 3, None, None)
            .await
            .unwrap();
        let (sent, unsent) = net.agents[0].node.invite_guardians(plan).await.unwrap();
        assert_eq!((sent, unsent), (5, 0), "five sealed invitations");
        for guardian in &mut net.agents[1..] {
            guardian
                .poll_until(WAIT, |report, _| {
                    report
                        .events
                        .iter()
                        .any(|event| matches!(event, Event::GuardianInvited { .. }))
                })
                .await
                .unwrap();
            guardian.node.accept_guardian_role(plan).await.unwrap();
        }
        net.agents[0]
            .poll_until(WAIT, |_, node| {
                node.get_recovery_plan_status(plan).unwrap().accepted.len() == 5
            })
            .await
            .unwrap();

        // 2 and 3. Split into five shares, each sealed to one guardian.
        let digest = net.agents[0]
            .node
            .distribute_shares(plan, key.as_slice())
            .await
            .unwrap();

        // 4. Five guardians persist their shares.
        for guardian in &mut net.agents[1..] {
            let report = guardian
                .poll_until(WAIT, |report, _| {
                    report
                        .events
                        .iter()
                        .any(|event| matches!(event, Event::ShareStored { .. }))
                })
                .await
                .unwrap();
            assert!(report.rejected.is_empty(), "{:?}", report.rejected);
        }
        net.agents[0]
            .poll_until(WAIT, |_, node| {
                node.get_recovery_plan_status(plan)
                    .unwrap()
                    .acknowledged
                    .len()
                    == 5
            })
            .await
            .unwrap();
        let status = net.agents[0].node.get_recovery_plan_status(plan).unwrap();
        assert_eq!(status.plan_digest, Some(digest));

        // The vault key is lost to the owner: only the test's copy remains, to compare.
        net.settle().await;

        // 5. Two guardians become unavailable.
        net.take_offline(3).await;
        net.take_offline(5).await;

        // 6. Recovery is requested. Two guardians are unreachable by then.
        let request_id = net.agents[0]
            .node
            .request_recovery(plan.plan_id, HOUR_MS)
            .await
            .unwrap();

        for index in [1, 2, 4] {
            let report = net.agents[index]
                .poll_until(WAIT, |report, _| {
                    report
                        .events
                        .iter()
                        .any(|event| matches!(event, Event::RecoveryRequested(_)))
                })
                .await
                .unwrap();
            assert!(report.rejected.is_empty(), "{:?}", report.rejected);
            let pending = net.agents[index].node.pending_approvals().unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].request_id, request_id);
            assert!(!pending[0].requester_key_changed);
            net.agents[index]
                .node
                .approve_recovery_request(request_id)
                .await
                .unwrap();
        }

        // 7. The recovery client reconstructs the key.
        net.agents[0]
            .poll_until(WAIT, |_, node| {
                node.get_recovery_status(&request_id).unwrap().ready()
            })
            .await
            .unwrap();
        let recovered = net.agents[0].node.complete_recovery(&request_id).unwrap();
        assert_eq!(recovered.as_slice(), key.as_slice());

        // 8. The recovered key opens the original vault.
        let opened = vault::decrypt(&recovered, &sealed_vault).unwrap();
        assert_eq!(opened.as_slice(), b"contents of the vault");

        net.shutdown().await;
    });
}
