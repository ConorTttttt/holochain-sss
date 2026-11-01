//! Runs real [`SssNode`]s on real conductors.
//!
//! Each agent has its own [`SweetConductor`], and its own encrypted store in a
//! separate directory. Agents exchange messages only through `call_remote`
//! between conductors, and publish only to the DHT. Native secrets stay in this
//! test process, which in a deployment would be one sidecar per agent.

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::panic::{resume_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use futures::FutureExt;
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

/// Upper bound on each stage of stopping: conductors, then database workers, then
/// the runtime. Workers take up to 60 seconds; see [`with_conductors_within`].
const STOP_WAIT: Duration = Duration::from_secs(90);

/// Conductor tests in one process run in turn, because what they check at the end
/// is that the whole process has no database workers left.
static CONDUCTOR_TESTS: Mutex<()> = Mutex::new(());

/// What a [`Network`] leaves for [`with_conductors`] if it is dropped running,
/// which is what happens when a test panics.
static LEFT_RUNNING: Mutex<Vec<Remains>> = Mutex::new(Vec::new());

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
            combined.overflowed.extend(report.overflowed);
            combined.stalled = report.stalled;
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

/// The database files this process has open, for a report of what was left.
fn open_databases() -> Vec<String> {
    let Ok(descriptors) = std::fs::read_dir("/proc/self/fd") else {
        return Vec::new();
    };
    let mut names: Vec<String> = descriptors
        .flatten()
        .filter_map(|descriptor| std::fs::read_link(descriptor.path()).ok())
        .map(|target| target.display().to_string())
        .filter(|target| target.contains("/databases/") || target.contains("sqlite"))
        .collect();
    names.sort();
    names
}

/// Waits for this process's database workers to finish. Returns how many did not.
///
/// A worker closes its SQLite connection on its own thread, and SQLCipher releases
/// the file before it finishes cleaning up, so closed files prove nothing. The
/// thread having ended does.
async fn wait_for_database_workers(wait: Duration) -> usize {
    let deadline = Instant::now() + wait;
    loop {
        let remaining = database_threads();
        if remaining == 0 || Instant::now() > deadline {
            return remaining;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Runs `work` on a runtime of its own, then stops every conductor it left running
/// and returns only once nothing of theirs remains. Each conductor test and the
/// demonstration run inside this.
///
/// A panic in `work` is raised again afterwards, once cleanup is over. Otherwise
/// this panics if anything failed to stop within the limits.
pub fn with_conductors<T>(work: impl Future<Output = T>) -> T {
    with_conductors_within(STOP_WAIT, work)
}

/// [`with_conductors`], with `wait` as the limit on each stage of stopping.
pub fn with_conductors_within<T>(wait: Duration, work: impl Future<Output = T>) -> T {
    let _turn = CONDUCTOR_TESTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("test runtime");
    let (outcome, problems) = runtime.block_on(async {
        let outcome = AssertUnwindSafe(work).catch_unwind().await;
        let left = std::mem::take(&mut *lock(&LEFT_RUNNING));
        let mut problems = Vec::new();
        for remains in left {
            problems.extend(stop_conductors(remains.conductors.into_inner(), wait).await);
        }
        // A stopped conductor is never freed: its scheduler task and its network
        // handler each hold it, so its database pools stay open with nothing to
        // close them from outside. Only pool maintenance does, on this runtime, once
        // a connection has been idle for 30 seconds. So the runtime must outlive it.
        let unfinished = wait_for_database_workers(wait).await;
        if unfinished > 0 {
            problems.push(format!(
                "{unfinished} database workers did not finish, holding {:?}",
                open_databases()
            ));
        }
        (outcome, problems)
    });
    runtime.shutdown_timeout(wait);
    match outcome {
        Err(panic) => {
            for problem in &problems {
                eprintln!("incomplete shutdown after a failure: {problem}");
            }
            resume_unwind(panic)
        }
        Ok(value) => {
            assert!(problems.is_empty(), "incomplete shutdown: {problems:?}");
            value
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Stops each conductor still running. Returns what went wrong.
async fn stop_conductors(mut conductors: Vec<SweetConductor>, wait: Duration) -> Vec<String> {
    let mut problems = Vec::new();
    for conductor in &mut conductors {
        if conductor.is_running() {
            problems.extend(stop_conductor(conductor, wait).await);
        }
    }
    problems
}

/// Stops a running conductor. Returns what went wrong.
///
/// A conductor's shutdown leaves its Kitsune instance running, and that keeps using
/// the databases, so pool maintenance may never find those connections idle. So
/// its spaces are removed here. The peer metadata store is the one pool Holochain
/// exposes, so it is also closed, which refuses any new connection.
async fn stop_conductor(conductor: &mut SweetConductor, wait: Duration) -> Vec<String> {
    let mut problems = Vec::new();
    let network = conductor.holochain_p2p().clone();
    let spaces = conductor.get_spaces();
    let dnas: HashSet<_> = conductor
        .running_cell_ids()
        .iter()
        .map(|cell| cell.dna_hash().clone())
        .collect();
    let stores: Vec<_> = dnas
        .iter()
        .filter_map(|dna| spaces.peer_meta_store(dna).ok())
        .collect();
    match tokio::time::timeout(wait, conductor.try_shutdown()).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => problems.push(format!("conductor shutdown failed: {error}")),
        Err(_) => problems.push(format!("conductor still running after {wait:?}")),
    }
    let kitsune = network.test_kitsune();
    for space in kitsune.list_spaces() {
        match tokio::time::timeout(wait, kitsune.remove_space(space)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => problems.push(format!("network space not removed: {error}")),
            Err(_) => problems.push(format!("network space still there after {wait:?}")),
        }
    }
    for store in stores {
        if tokio::time::timeout(wait, store.raw_db_read().pool().close())
            .await
            .is_err()
        {
            problems.push(format!("peer metadata store still open after {wait:?}"));
        }
    }
    problems
}

struct Remains {
    conductors: SweetConductorBatch,
    _directory: tempfile::TempDir,
}

/// A [`Network`]'s conductors. Taken only when the network stops.
pub struct Conductors(Option<SweetConductorBatch>);

impl Deref for Conductors {
    type Target = SweetConductorBatch;

    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("network has stopped")
    }
}

impl DerefMut for Conductors {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.as_mut().expect("network has stopped")
    }
}

/// `count` agents on `count` separate conductors, with published encryption keys.
pub struct Network {
    /// Conductors, owned here so that a test can shut one down.
    pub conductors: Conductors,
    /// One agent per conductor.
    pub agents: Vec<Agent>,
    directory: Option<tempfile::TempDir>,
}

impl Drop for Network {
    fn drop(&mut self) {
        // `SweetConductor`'s own `Drop` only spawns a shutdown that nothing awaits.
        if let (Some(conductors), Some(directory)) =
            (self.conductors.0.take(), self.directory.take())
        {
            self.agents.clear();
            lock(&LEFT_RUNNING).push(Remains {
                conductors,
                _directory: directory,
            });
        }
    }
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
            conductors: Conductors(Some(conductors)),
            agents,
            directory: Some(directory),
        };
        network.settle().await;
        network
    }

    /// Takes charge of conductors a test set up itself, so that they stop with it.
    pub fn adopt(conductors: SweetConductorBatch) -> Self {
        Self {
            conductors: Conductors(Some(conductors)),
            agents: Vec::new(),
            directory: Some(tempfile::tempdir().unwrap()),
        }
    }

    /// Stops every conductor, waiting for each. [`with_conductors`] then finishes
    /// the job, because Holochain's shutdown does not release a conductor. Anything
    /// else holding a cell or handle must be dropped first.
    pub async fn shutdown(mut self) {
        // Nodes and cells hold conductor handles and database connections.
        self.agents.clear();
        let conductors = self.conductors.0.take().expect("network has stopped");
        let problems = stop_conductors(conductors.into_inner(), STOP_WAIT).await;
        assert!(problems.is_empty(), "incomplete shutdown: {problems:?}");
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
        let problems = stop_conductor(&mut self.conductors[index], STOP_WAIT).await;
        assert!(problems.is_empty(), "incomplete shutdown: {problems:?}");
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
        self.take_offline(index).await;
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
