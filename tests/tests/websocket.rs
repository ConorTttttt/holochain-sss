//! A guardian whose native client reaches its conductor over a real WebSocket,
//! as a sidecar process would: admin interface, app interface, authentication
//! token and signing credentials.

use std::net::Ipv4Addr;
use std::sync::Arc;

use holochain_client::{
    AdminWebsocket, AllowedOrigins, AppWebsocket, AuthorizeSigningCredentialsPayload,
    ClientAgentSigner, IssueAppAuthenticationTokenPayload,
};
use sss_holochain::sss_native::engine::Event;
use sss_holochain::sss_native::keys::MasterKey;
use sss_holochain::sss_native::store::SecureStore;
use sss_holochain::sss_native::{generate_key, Error};
use sss_holochain::websocket::AppWsCaller;
use sss_holochain::{NodeError, SssNode};
use sss_integration::{with_conductors, Network, WAIT};

const APP_ID: &str = "sss-websocket";
const HOUR_MS: u64 = 60 * 60 * 1000;

async fn connect(net: &Network, index: usize) -> AppWsCaller {
    let conductor = &net.conductors[index];
    let cell_id = net.agents[index].cell.cell_id().clone();
    let admin_port = conductor.get_arbitrary_admin_websocket_port().unwrap();
    let admin = AdminWebsocket::connect((Ipv4Addr::LOCALHOST, admin_port), None)
        .await
        .unwrap();
    let app_port = admin
        .attach_app_interface(0, None, AllowedOrigins::Any, None)
        .await
        .unwrap();
    let token = admin
        .issue_app_auth_token(IssueAppAuthenticationTokenPayload::for_installed_app_id(
            APP_ID.into(),
        ))
        .await
        .unwrap()
        .token;
    let credentials = admin
        .authorize_signing_credentials(AuthorizeSigningCredentialsPayload {
            cell_id: cell_id.clone(),
            functions: None,
        })
        .await
        .unwrap();
    let signer = ClientAgentSigner::default();
    signer.add_credentials(cell_id.clone(), credentials);
    let socket = AppWebsocket::connect(
        (Ipv4Addr::LOCALHOST, app_port),
        token,
        Arc::new(signer),
        None,
    )
    .await
    .unwrap();
    AppWsCaller::new(socket, cell_id)
}

#[test]
fn a_guardian_over_a_real_app_websocket_completes_enrolment_and_recovery() {
    with_conductors(async {
        let mut net = Network::start(3, APP_ID).await;

        let directory = tempfile::tempdir().unwrap();
        let store = SecureStore::open(
            &directory.path().join("sidecar.sqlite"),
            MasterKey::generate(),
        )
        .unwrap();
        let mut sidecar = SssNode::open(connect(&net, 1).await, store).await.unwrap();
        assert_eq!(
            sidecar.agent(),
            &net.agents[1].agent_id,
            "the socket reaches this agent's cell"
        );
        sidecar.ensure_key_registered().await.unwrap();
        net.settle().await;

        let key = generate_key();
        let guardians = net.ids(1..3);
        let plan = net.agents[0]
            .node
            .create_recovery_plan(&guardians, 2, None, None)
            .await
            .unwrap();
        net.agents[0].node.invite_guardians(plan).await.unwrap();

        let deadline = std::time::Instant::now() + WAIT;
        loop {
            let report = sidecar.poll().await.unwrap();
            if report
                .events
                .iter()
                .any(|event| matches!(event, Event::GuardianInvited { .. }))
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "invitation did not arrive"
            );
        }
        sidecar.accept_guardian_role(plan).await.unwrap();
        net.agents[2]
            .poll_until(WAIT, |report, _| {
                report
                    .events
                    .iter()
                    .any(|event| matches!(event, Event::GuardianInvited { .. }))
            })
            .await
            .unwrap();
        net.agents[2].node.accept_guardian_role(plan).await.unwrap();
        net.agents[0]
            .poll_until(WAIT, |_, node| {
                node.get_recovery_plan_status(plan).unwrap().accepted.len() == 2
            })
            .await
            .unwrap();
        net.agents[0]
            .node
            .distribute_shares(plan, key.as_slice())
            .await
            .unwrap();

        loop {
            let report = sidecar.poll().await.unwrap();
            if report
                .events
                .iter()
                .any(|event| matches!(event, Event::ShareStored { .. }))
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline + WAIT,
                "share did not arrive"
            );
        }
        net.agents[2]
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
                    == 2
            })
            .await
            .unwrap();
        net.settle().await;

        let request_id = net.agents[0]
            .node
            .request_recovery(plan.plan_id, HOUR_MS)
            .await
            .unwrap();
        loop {
            sidecar.poll().await.unwrap();
            if !sidecar.pending_approvals().unwrap().is_empty() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline + WAIT + WAIT,
                "request did not arrive"
            );
        }
        sidecar.approve_recovery_request(request_id).await.unwrap();

        // One share of two is not enough.
        net.agents[0]
            .poll_until(WAIT, |_, node| {
                node.get_recovery_status(&request_id).unwrap().collected == 1
            })
            .await
            .unwrap();
        assert!(matches!(
            net.agents[0].node.complete_recovery(&request_id),
            Err(NodeError::Native(Error::Sss(_)))
        ));

        net.approve(&[2], request_id).await;
        net.await_ready(0, request_id).await;
        let recovered = net.agents[0].node.complete_recovery(&request_id).unwrap();
        assert_eq!(recovered.as_slice(), key.as_slice());

        drop(sidecar);
        net.shutdown().await;
    });
}
