//! Runs real [`SssNode`]s on real conductors.
//!
//! Each agent has its own [`SweetConductor`], and its own encrypted store in a
//! separate directory. Agents exchange messages only through `call_remote`
//! between conductors, and publish only to the DHT. Native secrets stay in this
//! test process, which in a deployment would be one sidecar per agent.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use holochain::prelude::{AgentPubKey, DnaFile};
use holochain::sweettest::{
    await_consistency, SweetCell, SweetConductor, SweetConductorBatch, SweetConductorHandle,
    SweetDnaFile, SweetZome,
};
use serde::{de::DeserializeOwned, Serialize};
use sss_holochain::sss_native::engine::{Event, PlanRef};
use sss_holochain::sss_native::keys::MasterKey;
use sss_holochain::sss_native::protocol::AgentId;
use sss_holochain::sss_native::store::SecureStore;
use sss_holochain::{CallError, NodeError, PollReport, SssNode, ZomeCaller};

/// Generous upper bound on one protocol step between conductors.
pub const WAIT: Duration = Duration::from_secs(60);

/// Upper bound on a delivery that needs one retry: a request lost in transit fails
/// only at Holochain's 60 second network timeout, and the retry follows.
pub const RETRIED_DELIVERY_WAIT: Duration = Duration::from_secs(150);

/// Upper bound on databases closing once their conductors have stopped. Holochain
/// leaves idle connections to sqlx's pool maintenance, which runs every 30 seconds
/// and closes those idle for 30, so closing takes up to 60 seconds. A test whose
/// runtime stopped sooner would never run that maintenance at all.
const RELEASE_WAIT: Duration = Duration::from_secs(120);

/// Calls the `sss` zome through a conductor, as a native sidecar's client would.
pub struct SweetCaller {
    conductor: SweetConductorHandle,
    zome: SweetZome,
}

impl ZomeCaller for SweetCaller {
    async fn call<I, O>(&self, function: &'static str, input: I) -> Result<O, CallError>
    where
        I: Serialize + fmt::Debug + Send + Sync + 'static,
        O: DeserializeOwned + fmt::Debug + 'static,
    {
        self.conductor
            .call_fallible(&self.zome, function, input)
            .await
            .map_err(|error| CallError(error.to_string()))
    }
}

/// The built DNA bundle.
pub fn dna_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../dnas/sss/workdir/sss.dna")
}

/// Loads the DNA, with a fresh network seed so runs cannot interfere.
pub async fn load_dna() -> DnaFile {
    SweetDnaFile::from_bundle(&dna_path())
        .await
        .expect("DNA bundle missing: run scripts/build-happ.sh")
}

/// One agent: conductor, cell, native store and node.
pub struct Agent {
    /// The cell, for consistency waits and direct inspection.
    pub cell: SweetCell,
    /// The agent's node.
    pub node: SssNode<SweetCaller>,
    /// The agent's key.
    pub agent_id: AgentId,
    /// Where this agent's store lives.
    pub store_path: PathBuf,
    /// The store's key. A real deployment holds this in a key service.
    pub master_key: [u8; 32],
}

impl Agent {
    /// Polls until `done` holds, or `timeout` elapses. Returns everything seen.
    pub async fn poll_until(
        &mut self,
        timeout: Duration,
        mut done: impl FnMut(&PollReport, &mut SssNode<SweetCaller>) -> bool,
    ) -> Result<PollReport, NodeError> {
        let deadline = Instant::now() + timeout;
        let mut combined = PollReport::default();
        loop {
            let report = self.node.poll().await?;
            let finished = done(&report, &mut self.node);
            combined.events.extend(report.events);
            combined.rejected.extend(report.rejected);
            combined.deferred = report.deferred;
            combined.sent += report.sent;
            combined.unsent = report.unsent;
            combined.deliveries.extend(report.deliveries);
            if finished {
                return Ok(combined);
            }
            if Instant::now() > deadline {
                panic!("poll_until timed out after {timeout:?}; last state: {combined:?}");
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

/// How many SQLite worker threads this process has. Linux only.
pub fn database_threads() -> usize {
    let Ok(tasks) = std::fs::read_dir("/proc/self/task") else {
        return 0;
    };
    tasks
        .flatten()
        .filter_map(|task| std::fs::read_to_string(task.path().join("comm")).ok())
        .filter(|name| name.starts_with("sqlx-sqlite"))
        .count()
}

/// Files under `roots` that this process has open.
fn open_files_under(roots: &[PathBuf]) -> Vec<PathBuf> {
    let Ok(descriptors) = std::fs::read_dir("/proc/self/fd") else {
        return Vec::new();
    };
    descriptors
        .flatten()
        .filter_map(|descriptor| std::fs::read_link(descriptor.path()).ok())
        .filter(|target| roots.iter().any(|root| target.starts_with(root)))
        .collect()
}

/// Waits until nothing under `roots` is open. Returns what remains on timeout.
async fn wait_for_release(roots: &[PathBuf]) -> Vec<PathBuf> {
    let deadline = Instant::now() + RELEASE_WAIT;
    loop {
        let held = open_files_under(roots);
        if held.is_empty() || Instant::now() > deadline {
            return held;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Stops `conductors` and waits until their databases are closed. Anything else
/// holding their cells or handles must be dropped first.
pub async fn shutdown_conductors(mut conductors: Vec<SweetConductor>) {
    let mut roots = Vec::with_capacity(conductors.len());
    for conductor in &mut conductors {
        roots.push(conductor.db_path().to_path_buf());
        if conductor.is_running() {
            conductor.try_shutdown().await.expect("conductor shutdown");
        }
    }
    drop(conductors);
    let started = Instant::now();
    let held = wait_for_release(&roots).await;
    // Reported, not asserted: a connection can rarely outlive this after a
    // conductor restart. `a_shut_down_network_leaves_no_database_threads` is the
    // strict check, and scripts/diag/run-test.sh records what is left at exit.
    println!(
        "databases released in {:?}, {} files still open",
        started.elapsed(),
        held.len()
    );
}

/// `count` agents on `count` separate conductors, with published encryption keys.
pub struct Network {
    /// Conductors, owned here so that a test can shut one down.
    pub conductors: SweetConductorBatch,
    /// One agent per conductor.
    pub agents: Vec<Agent>,
    /// Holds every agent's store directory.
    pub directory: tempfile::TempDir,
}

impl Network {
    /// Starts the network and waits for key bindings to propagate.
    pub async fn start(count: usize, app_name: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let mut conductors = SweetConductorBatch::standard(count).await;
        let dna = load_dna().await;
        let apps = conductors.setup_app(app_name, &[dna]).await.unwrap();
        let cells = apps.cells_flattened();

        let mut agents = Vec::with_capacity(count);
        for (index, cell) in cells.into_iter().enumerate() {
            let agent_directory = directory.path().join(format!("agent-{index}"));
            std::fs::create_dir(&agent_directory).unwrap();
            let store_path = agent_directory.join("sss.sqlite");
            let master_key = *sss_holochain::sss_native::generate_key();
            let store =
                SecureStore::open(&store_path, MasterKey::from_bytes(master_key).unwrap()).unwrap();
            let conductor: &SweetConductor = conductors.get(index).unwrap();
            let caller = SweetCaller {
                conductor: conductor.sweet_handle(),
                zome: cell.zome("sss"),
            };
            let mut node = SssNode::open(caller, store).await.unwrap();
            node.ensure_key_registered().await.unwrap();
            let agent_id = node.agent().clone();
            agents.push(Agent {
                cell,
                node,
                agent_id,
                store_path,
                master_key,
            });
        }
        let network = Self {
            conductors,
            agents,
            directory,
        };
        network.settle().await;
        network
    }

    /// Stops every conductor and waits until their databases are closed.
    ///
    /// `SweetConductor`'s `Drop` only spawns a shutdown on the test's runtime,
    /// which is dropped when the test returns, so without this a test leaves its
    /// conductors running until the process exits. Every test ends here, so that
    /// a process has no conductor threads left when its exit handlers run.
    pub async fn shutdown(self) {
        let Self {
            conductors,
            agents,
            directory,
        } = self;
        // Nodes and cells hold conductor handles and database connections.
        drop(agents);
        shutdown_conductors(conductors.into_inner()).await;
        drop(directory);
    }

    /// Waits for every listed agent's DHT view to converge.
    pub async fn settle(&self) {
        let cells: Vec<&SweetCell> = self.agents.iter().map(|agent| &agent.cell).collect();
        await_consistency(cells).await.unwrap();
    }

    /// Waits for the listed agents only, for when others are offline.
    pub async fn settle_among(&self, indices: &[usize]) {
        let cells: Vec<&SweetCell> = indices
            .iter()
            .map(|index| &self.agents[*index].cell)
            .collect();
        await_consistency(cells).await.unwrap();
    }

    /// Agent ids of `range`.
    pub fn ids(&self, range: std::ops::Range<usize>) -> Vec<AgentId> {
        self.agents[range]
            .iter()
            .map(|agent| agent.agent_id.clone())
            .collect()
    }

    /// Stops an agent's conductor for good, leaving its store on disk.
    pub async fn take_offline(&mut self, index: usize) {
        self.conductors[index].shutdown().await;
    }

    /// Starts a conductor stopped by [`Network::take_offline`], and reopens its
    /// agent's store.
    pub async fn bring_online(&mut self, index: usize) {
        self.conductors[index].startup().await;
        self.reconnect(index).await;
    }

    async fn reconnect(&mut self, index: usize) {
        let agent = &mut self.agents[index];
        let store = SecureStore::open(
            &agent.store_path,
            MasterKey::from_bytes(agent.master_key).unwrap(),
        )
        .unwrap();
        let caller = SweetCaller {
            conductor: self.conductors[index].sweet_handle(),
            zome: agent.cell.zome("sss"),
        };
        agent.node = SssNode::open(caller, store).await.unwrap();
    }

    /// Shuts an agent's conductor down, starts it again on the same database,
    /// and reopens the agent's native store: a full restart of one participant.
    pub async fn restart(&mut self, index: usize) {
        self.conductors[index].shutdown().await;
        self.bring_online(index).await;
    }

    /// Replaces an agent's native state with an empty store, as after losing a
    /// device's disk while keeping the agent key and source chain.
    pub async fn lose_native_state(&mut self, index: usize) {
        let agent = &mut self.agents[index];
        agent.store_path = agent.store_path.with_file_name("replacement.sqlite");
        agent.master_key = *sss_holochain::sss_native::generate_key();
        self.reconnect(index).await;
    }

    /// Runs enrolment and distribution with `agents[0]` as owner and the listed
    /// agents as guardians. Everyone involved must be online.
    pub async fn enrol(&mut self, guardians: &[usize], threshold: u16, secret: &[u8]) -> PlanRef {
        let ids: Vec<AgentId> = guardians
            .iter()
            .map(|i| self.agents[*i].agent_id.clone())
            .collect();
        let plan = self.agents[0]
            .node
            .create_recovery_plan(&ids, threshold, None, None)
            .await
            .unwrap();
        self.enrol_epoch(plan, guardians, secret).await;
        plan
    }

    /// Runs enrolment and distribution of an existing plan epoch.
    pub async fn enrol_epoch(&mut self, plan: PlanRef, guardians: &[usize], secret: &[u8]) {
        self.agents[0].node.invite_guardians(plan).await.unwrap();
        for index in guardians {
            self.agents[*index]
                .poll_until(WAIT, |report, _| {
                    report
                        .events
                        .iter()
                        .any(|event| matches!(event, Event::GuardianInvited { .. }))
                })
                .await
                .unwrap();
            self.agents[*index]
                .node
                .accept_guardian_role(plan)
                .await
                .unwrap();
        }
        let count = guardians.len();
        self.agents[0]
            .poll_until(WAIT, |_, node| {
                node.get_recovery_plan_status(plan).unwrap().accepted.len() == count
            })
            .await
            .unwrap();
        self.agents[0]
            .node
            .distribute_shares(plan, secret)
            .await
            .unwrap();
        for index in guardians {
            self.agents[*index]
                .poll_until(WAIT, |report, _| {
                    report
                        .events
                        .iter()
                        .any(|event| matches!(event, Event::ShareStored { .. }))
                })
                .await
                .unwrap();
        }
        self.agents[0]
            .poll_until(WAIT, |_, node| {
                node.get_recovery_plan_status(plan)
                    .unwrap()
                    .acknowledged
                    .len()
                    == count
            })
            .await
            .unwrap();
        self.settle().await;
    }

    /// Delivers the pending request to each listed guardian and approves it.
    pub async fn approve(&mut self, guardians: &[usize], request_id: [u8; 32]) {
        for index in guardians {
            self.agents[*index]
                .poll_until(WAIT, |report, _| {
                    report.events.iter().any(|event| {
                        matches!(event, Event::RecoveryRequested(pending) if pending.request_id == request_id)
                    })
                })
                .await
                .unwrap();
            self.agents[*index]
                .node
                .approve_recovery_request(request_id)
                .await
                .unwrap();
        }
    }

    /// Polls the requester until it can reconstruct.
    pub async fn await_ready(&mut self, requester: usize, request_id: [u8; 32]) {
        self.agents[requester]
            .poll_until(WAIT, |_, node| {
                node.get_recovery_status(&request_id).unwrap().ready()
            })
            .await
            .unwrap();
    }

    /// Everything a conductor holds for its cell, as msgpack: the source chain
    /// with private entries, and every DHT op in every lifecycle stage.
    ///
    /// Conductor databases are encrypted on disk, so raw files say nothing about
    /// their contents. This reads through Holochain's own state dump instead.
    pub async fn conductor_state(&self, index: usize) -> Vec<u8> {
        const PAGE: u32 = 256;
        let cell_id = self.agents[index].cell.cell_id();
        let mut state = Vec::new();
        let mut cursor = None;
        loop {
            let dump = self.conductors[index]
                .dump_full_cell_state(cell_id, cursor, Some(PAGE))
                .await
                .unwrap();
            let integration = &dump.integration_dump;
            let ops = integration.validation_limbo.len()
                + integration.integration_limbo.len()
                + integration.integrated.len();
            cursor = integration.dht_ops_cursor.clone();
            state.extend(holochain_serialized_bytes::encode(&dump).unwrap());
            if ops < PAGE as usize || cursor.is_none() {
                return state;
            }
        }
    }

    /// The Holochain key of an agent.
    pub fn pub_key(&self, index: usize) -> AgentPubKey {
        self.agents[index].cell.agent_pubkey().clone()
    }
}
