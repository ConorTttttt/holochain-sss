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
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use futures::FutureExt;
use holochain::conductor::config::ConductorConfig;
use holochain::core::ribosome::inline_ribosome::InlineZomeStore;
use holochain::prelude::{AgentPubKey, DnaFile};
use holochain::sweettest::{
    await_consistency, DynSweetRendezvous, SweetCell, SweetConductor, SweetConductorConfig,
    SweetConductorHandle, SweetDnaFile, SweetLocalRendezvous, SweetZome,
};
use holochain::tracing::field::{Field, Visit};
use holochain::tracing::instrument::WithSubscriber;
use holochain::tracing::subscriber::Interest;
use holochain::tracing::{span, Event as TraceEvent, Metadata, Subscriber};
use holochain_state::test_utils::TestDir;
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

/// What every [`Network`] leaves for [`with_conductors`] when it goes, however it
/// goes. Nothing else may release a conductor or its directory, because that has to
/// wait for the workers using them.
static LEFT_BEHIND: Mutex<Vec<Remains>> = Mutex::new(Vec::new());

/// What the last [`with_conductors`] found and did.
static LAST_CLEANUP: Mutex<Option<Cleanup>> = Mutex::new(None);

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

/// Files under `directories` this process has open.
pub fn open_files_under(directories: &[PathBuf]) -> Vec<PathBuf> {
    let Ok(descriptors) = std::fs::read_dir("/proc/self/fd") else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = descriptors
        .flatten()
        .filter_map(|descriptor| std::fs::read_link(descriptor.path()).ok())
        .filter(|target| {
            directories
                .iter()
                .any(|directory| target.starts_with(directory))
        })
        .collect();
    files.sort();
    files
}

/// Waits for this process to close every file under `directories`. Returns those
/// still open. Not every database a conductor opens has a worker thread of its own:
/// those it opens while being built do not, so the threads alone can miss them.
async fn wait_for_files(directories: &[PathBuf], wait: Duration) -> Vec<PathBuf> {
    let deadline = Instant::now() + wait;
    loop {
        let open = open_files_under(directories);
        if open.is_empty() || Instant::now() > deadline {
            return open;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// What [`with_conductors`] found and did, for checking that it did so.
#[derive(Clone, Debug, Default)]
pub struct Cleanup {
    /// Conductors in its care, including any that were never fully set up.
    pub conductors: usize,
    /// How many of those were stopped by the end.
    pub stopped: usize,
    /// Whether every database directory still existed once the workers had finished,
    /// or the wait for them had ended.
    pub directories_intact: bool,
    /// Directories kept on disk for diagnosis, because cleanup did not complete.
    pub preserved: Vec<PathBuf>,
    /// What went wrong. Empty means complete.
    pub problems: Vec<String>,
}

/// What the last [`with_conductors`] on this process did.
pub fn last_cleanup() -> Cleanup {
    lock(&LAST_CLEANUP).clone().unwrap_or_default()
}

/// Runs `work` on a runtime of its own, then stops every conductor it created and
/// returns only once nothing of theirs remains. Each conductor test and the
/// demonstration run inside this.
///
/// The order matters, and each stage is limited by a timeout:
///
/// 1. Stop each conductor still running, then its network spaces, then the one
///    database pool Holochain exposes. See [`stop_conductor`].
/// 2. Wait for the SQLite workers, and for every file in the directories to close.
/// 3. Shut down the runtime.
/// 4. Release the database directories, or if anything above fell short, keep them
///    for diagnosis and say where they are.
///
/// A panic in `work` is raised again afterwards, once cleanup is over, and cleanup's
/// own problems are printed. Otherwise this panics if anything failed to stop within
/// the limits.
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
    let (outcome, remains, mut cleanup) = runtime.block_on(async {
        let outcome = AssertUnwindSafe(work).catch_unwind().await;
        let (remains, cleanup) = stop_everything(wait).await;
        (outcome, remains, cleanup)
    });
    runtime.shutdown_timeout(wait);
    release(remains, &mut cleanup);
    *lock(&LAST_CLEANUP) = Some(cleanup.clone());
    match outcome {
        Err(panic) => {
            for problem in &cleanup.problems {
                eprintln!("incomplete shutdown after a failure: {problem}");
            }
            resume_unwind(panic)
        }
        Ok(value) => {
            assert!(
                cleanup.problems.is_empty(),
                "incomplete shutdown: {:?}; kept for diagnosis: {:?}",
                cleanup.problems,
                cleanup.preserved
            );
            value
        }
    }
}

/// Stages 1 and 2 of [`with_conductors`]. Returns everything that must outlive them.
async fn stop_everything(wait: Duration) -> (Vec<Remains>, Cleanup) {
    let mut remains = std::mem::take(&mut *lock(&LEFT_BEHIND));
    let mut cleanup = Cleanup::default();
    for left in &mut remains {
        cleanup.problems.append(&mut left.problems);
        cleanup
            .problems
            .extend(stop_conductors(&mut left.conductors, wait).await);
        cleanup.conductors += left.conductors.len();
        cleanup.stopped += left
            .conductors
            .iter()
            .filter(|conductor| !conductor.is_running())
            .count();
    }
    // A stopped conductor is never freed: its scheduler task and its network
    // handler each hold it, so its database pools stay open with nothing to
    // close them from outside. Only pool maintenance does, on this runtime, once
    // a connection has been idle for 30 seconds. So the runtime must outlive it.
    let unfinished = wait_for_database_workers(wait).await;
    if unfinished > 0 {
        cleanup.problems.push(format!(
            "{unfinished} database workers did not finish, holding {:?}",
            open_databases()
        ));
    }
    let directories: Vec<PathBuf> = remains.iter().flat_map(Remains::directories).collect();
    let open = wait_for_files(&directories, wait).await;
    if !open.is_empty() {
        cleanup.problems.push(format!(
            "files still open in the database directories: {open:?}"
        ));
    }
    cleanup.directories_intact = directories.iter().all(|directory| directory.exists());
    (remains, cleanup)
}

/// Stage 4 of [`with_conductors`].
fn release(remains: Vec<Remains>, cleanup: &mut Cleanup) {
    if !cleanup.problems.is_empty() {
        for mut left in remains {
            cleanup.preserved.append(&mut left.preserve());
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Stops each conductor still running. Returns what went wrong.
async fn stop_conductors(conductors: &mut [SweetConductor], wait: Duration) -> Vec<String> {
    let mut problems = Vec::new();
    for conductor in conductors {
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
///
/// The conductor goes first because there is no way to stop its network activity
/// alone: removing a space from under a running cell only makes the cell fail. A
/// panic here is reported like any other problem, so that it cannot hide the failure
/// that cleanup is running after, or leave the other conductors running.
async fn stop_conductor(conductor: &mut SweetConductor, wait: Duration) -> Vec<String> {
    AssertUnwindSafe(try_stop_conductor(conductor, wait))
        .catch_unwind()
        .await
        .unwrap_or_else(|_| vec!["stopping a conductor panicked".into()])
}

async fn try_stop_conductor(conductor: &mut SweetConductor, wait: Duration) -> Vec<String> {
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

/// Everything of a [`Network`] that must outlive the workers using it.
struct Remains {
    conductors: Vec<SweetConductor>,
    directory: Option<tempfile::TempDir>,
    problems: Vec<String>,
}

impl Remains {
    fn directories(&self) -> Vec<PathBuf> {
        self.directory
            .iter()
            .map(tempfile::TempDir::path)
            .chain(self.conductors.iter().map(SweetConductor::db_path))
            .map(Path::to_path_buf)
            .collect()
    }

    /// Leaves the directories on disk. Returns where they are.
    fn preserve(&mut self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = self
            .conductors
            .iter_mut()
            .map(|conductor| conductor.persist_dbs().to_path_buf())
            .collect();
        paths.extend(self.directory.take().map(tempfile::TempDir::keep));
        paths
    }
}

/// A [`Network`]'s conductors. Taken only when the network goes.
pub struct Conductors(Option<Vec<SweetConductor>>);

impl Deref for Conductors {
    type Target = Vec<SweetConductor>;

    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("network has stopped")
    }
}

impl DerefMut for Conductors {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.as_mut().expect("network has stopped")
    }
}

/// A point in [`Network::try_start`], with the conductor it concerns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Inside Holochain's construction of that conductor, once its databases are
    /// open and its scheduler is running: Holochain logs that, and the log is made
    /// to panic. Nothing of what it built has been handed back yet.
    ConductorConstruction(usize),
    /// That conductor has been created.
    ConductorCreated(usize),
    /// Every conductor exists and the DNA is not loaded yet.
    DnaLoad,
    /// That conductor is about to have the app installed.
    AppSetup(usize),
    /// That conductor's agent is about to publish its key.
    KeyRegistration(usize),
    /// Everything is set up, and the network is about to settle.
    NetworkSettle,
}

/// A failure to inject into [`Network::try_start`].
#[derive(Clone, Copy, Debug)]
pub enum StartupFault {
    /// Return an error at this point.
    Fail(Stage),
    /// Panic at this point.
    Panic(Stage),
}

/// Why a [`Network`] did not start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartupError(pub String);

impl fmt::Display for StartupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "network failed to start: {}", self.0)
    }
}

impl std::error::Error for StartupError {}

fn startup_error(step: &str, error: impl fmt::Display) -> StartupError {
    StartupError(format!("{step}: {error}"))
}

/// The message Holochain logs once a conductor's scheduler task is running.
const SCHEDULER_STARTED: &str = "Conductor startup: scheduler task started.";

/// Panics at [`SCHEDULER_STARTED`], when attached to a conductor's construction.
struct PanicInsideConstruction;

struct Message(String);

impl Visit for Message {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl Subscriber for PanicInsideConstruction {
    fn register_callsite(&self, _: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }

    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}

    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}

    fn event(&self, event: &TraceEvent<'_>) {
        let mut message = Message(String::new());
        event.record(&mut message);
        if message.0 == SCHEDULER_STARTED {
            panic!("injected panic inside conductor construction");
        }
    }

    fn enter(&self, _: &span::Id) {}

    fn exit(&self, _: &span::Id) {}
}

fn panic_message(panic: &(dyn std::any::Any + Send)) -> String {
    panic
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| panic.downcast_ref::<&str>().map(ToString::to_string))
        .unwrap_or_else(|| "a panic with no message".into())
}

fn reach(stage: Stage, fault: Option<StartupFault>) -> Result<(), StartupError> {
    match fault {
        Some(StartupFault::Fail(at)) if at == stage => {
            Err(StartupError(format!("injected failure at {stage:?}")))
        }
        Some(StartupFault::Panic(at)) if at == stage => panic!("injected panic at {stage:?}"),
        _ => Ok(()),
    }
}

/// `count` agents on `count` separate conductors, with published encryption keys.
///
/// A network owns each conductor from the moment it exists. However it goes, by
/// [`Network::shutdown`], by failing to start, or by a panic, it leaves them to
/// [`with_conductors`], which alone can wait for what they leave running.
pub struct Network {
    /// Conductors, owned here so that a test can shut one down.
    pub conductors: Conductors,
    /// One agent per conductor.
    pub agents: Vec<Agent>,
    directory: Option<tempfile::TempDir>,
    rendezvous: DynSweetRendezvous,
    problems: Vec<String>,
}

impl Drop for Network {
    fn drop(&mut self) {
        // Nodes and cells hold conductor handles and database connections.
        self.agents.clear();
        // `SweetConductor`'s own `Drop` only spawns a shutdown that nothing awaits.
        lock(&LEFT_BEHIND).push(Remains {
            conductors: self.conductors.0.take().unwrap_or_default(),
            directory: self.directory.take(),
            problems: std::mem::take(&mut self.problems),
        });
    }
}

impl Network {
    /// Starts the network and waits for key bindings to propagate.
    pub async fn start(count: usize, app_name: &str) -> Self {
        match Self::try_start(count, app_name, None).await {
            Ok(network) => network,
            Err(error) => panic!("{error}"),
        }
    }

    /// [`Network::start`], reporting failure. `fault` injects one, to test what
    /// happens to whatever had been set up by then.
    pub async fn try_start(
        count: usize,
        app_name: &str,
        fault: Option<StartupFault>,
    ) -> Result<Self, StartupError> {
        let mut network = Self::empty().await?;
        for index in 0..count {
            network.add_conductor(fault).await?;
            reach(Stage::ConductorCreated(index), fault)?;
        }
        reach(Stage::DnaLoad, fault)?;
        let dna = load_dna().await;
        let mut cells = Vec::with_capacity(count);
        for index in 0..count {
            reach(Stage::AppSetup(index), fault)?;
            let app = network.conductors[index]
                .setup_app(app_name, [&dna])
                .await
                .map_err(|error| startup_error("app setup", error))?;
            cells.extend(app.into_cells());
        }
        for (index, cell) in cells.into_iter().enumerate() {
            reach(Stage::KeyRegistration(index), fault)?;
            network.add_agent(index, cell).await?;
        }
        reach(Stage::NetworkSettle, fault)?;
        network.settle().await;
        Ok(network)
    }

    /// `count` conductors with nothing installed, for a test to set up itself.
    pub async fn bare(count: usize) -> Self {
        let mut network = Self::empty().await.unwrap();
        for _ in 0..count {
            network.add_conductor(None).await.unwrap();
        }
        network
    }

    async fn empty() -> Result<Self, StartupError> {
        Ok(Self {
            conductors: Conductors(Some(Vec::new())),
            agents: Vec::new(),
            directory: Some(
                tempfile::tempdir().map_err(|error| startup_error("directory", error))?,
            ),
            rendezvous: SweetLocalRendezvous::new().await,
            problems: Vec::new(),
        })
    }

    /// Creates a conductor whose databases are in a directory of this network's,
    /// owned here before Holochain starts building it.
    ///
    /// `SweetConductor`'s own constructors create the directory themselves and hand
    /// it over only once the conductor is built. Building opens databases first, so
    /// a failure part of the way through would drop the directory under the workers
    /// using it. Here the conductor is put together stopped, kept, and only then
    /// built, by the `SweetConductor::startup` that a restart also uses. A failure
    /// inside leaves whatever it opened to [`with_conductors`], like any other.
    async fn add_conductor(&mut self, fault: Option<StartupFault>) -> Result<(), StartupError> {
        let index = self.conductors.len();
        let network_directory = self.directory.as_ref().expect("network has stopped");
        let directory = network_directory.path().join(format!("conductor-{index}"));
        std::fs::create_dir(&directory)
            .map_err(|error| startup_error("conductor directory", error))?;
        let mut config: ConductorConfig = SweetConductorConfig::rendezvous(true)
            .apply_rendezvous(&self.rendezvous)
            .into();
        config.tracing_scope = Some(directory.display().to_string());
        config.data_root_path = Some(directory.clone().into());
        let injected = match fault {
            Some(StartupFault::Fail(stage) | StartupFault::Panic(stage)) => {
                stage == Stage::ConductorConstruction(index)
            }
            None => false,
        };
        self.conductors.push(SweetConductor::from((
            None,
            // Never removes the directory: the network's own does that.
            TestDir::Perm(directory),
            holochain_keystore::test_keystore(),
            Arc::new(config),
            InlineZomeStore::default(),
            Some(self.rendezvous.clone()),
        )));
        let conductor = self.conductors.last_mut().expect("just added");
        let started = if injected {
            AssertUnwindSafe(conductor.startup().with_subscriber(PanicInsideConstruction))
                .catch_unwind()
                .await
        } else {
            AssertUnwindSafe(conductor.startup()).catch_unwind().await
        };
        match started {
            Ok(()) => Ok(()),
            Err(panic) if injected && matches!(fault, Some(StartupFault::Panic(_))) => {
                resume_unwind(panic)
            }
            Err(panic) => Err(startup_error(
                "conductor construction",
                panic_message(panic.as_ref()),
            )),
        }
    }

    async fn add_agent(&mut self, index: usize, cell: SweetCell) -> Result<(), StartupError> {
        let directory = self.directory.as_ref().expect("network has stopped");
        let agent_directory = directory.path().join(format!("agent-{index}"));
        std::fs::create_dir(&agent_directory)
            .map_err(|error| startup_error("agent directory", error))?;
        let store_path = agent_directory.join("sss.sqlite");
        let master_key = *sss_holochain::sss_native::generate_key();
        let key = MasterKey::from_bytes(master_key)
            .map_err(|error| startup_error("master key", error))?;
        let store =
            SecureStore::open(&store_path, key).map_err(|error| startup_error("store", error))?;
        let caller = SweetCaller {
            conductor: self.conductors[index].sweet_handle(),
            zome: cell.zome("sss"),
        };
        let mut node = SssNode::open(caller, store)
            .await
            .map_err(|error| startup_error("node", error))?;
        node.ensure_key_registered()
            .await
            .map_err(|error| startup_error("key registration", error))?;
        let agent_id = node.agent().clone();
        self.agents.push(Agent {
            cell,
            node,
            agent_id,
            store_path,
            master_key,
        });
        Ok(())
    }

    /// Stops every conductor, waiting for each. [`with_conductors`] then finishes
    /// the job, because Holochain's shutdown does not release a conductor, and it
    /// reports anything that went wrong here. Anything else holding a cell or handle
    /// must be dropped first.
    pub async fn shutdown(mut self) {
        // Nodes and cells hold conductor handles and database connections.
        self.agents.clear();
        let problems = stop_conductors(&mut self.conductors, STOP_WAIT).await;
        self.problems.extend(problems);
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
