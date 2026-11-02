//! That stopping conductors leaves nothing of theirs running, however a test ends.
//!
//! Alone in its test binary, because thread counts are per process. These tests
//! also take turns with each other, for the checks after `with_conductors` returns.

use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sss_integration::{
    database_threads, last_cleanup, open_files_under, with_conductors, with_conductors_within,
    Network, Stage, StartupError, StartupFault,
};

static TURN: Mutex<()> = Mutex::new(());

fn message(panic: Box<dyn std::any::Any + Send>) -> String {
    panic
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| panic.downcast_ref::<&str>().map(ToString::to_string))
        .unwrap_or_default()
}

fn database_directories(net: &Network) -> Vec<PathBuf> {
    net.conductors
        .iter()
        .map(|conductor| conductor.db_path().to_path_buf())
        .collect()
}

/// Everything created was stopped, and released only after its workers finished.
fn assert_complete(conductors: usize) {
    let cleanup = last_cleanup();
    assert_eq!(cleanup.conductors, conductors, "{cleanup:?}");
    assert_eq!(cleanup.stopped, conductors, "{cleanup:?}");
    assert!(cleanup.directories_intact, "{cleanup:?}");
    assert!(cleanup.problems.is_empty(), "{cleanup:?}");
    assert!(cleanup.preserved.is_empty(), "{cleanup:?}");
}

/// A start that fails at `stage`, leaving `created` conductors.
fn start_fails_at(stage: Stage, created: usize) {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let error = with_conductors(async {
        Network::try_start(3, "sss-failing", Some(StartupFault::Fail(stage)))
            .await
            .err()
            .expect("the injected failure must surface")
    });
    assert_eq!(
        error,
        StartupError(format!("injected failure at {stage:?}"))
    );
    assert_eq!(database_threads(), 0);
    assert_complete(created);
}

fn start_panics_at(stage: Stage, created: usize) {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let failure = catch_unwind(|| {
        with_conductors(async {
            let _ = Network::try_start(2, "sss-panicking", Some(StartupFault::Panic(stage))).await;
        })
    })
    .expect_err("the panic must reach the caller");
    assert_eq!(message(failure), format!("injected panic at {stage:?}"));
    assert_eq!(database_threads(), 0);
    assert_complete(created);
}

#[test]
fn a_start_failing_part_way_through_creating_conductors_stops_those_created() {
    start_fails_at(Stage::ConductorCreated(1), 2);
}

#[test]
fn a_start_failing_before_the_dna_is_installed_stops_every_conductor() {
    start_fails_at(Stage::DnaLoad, 3);
}

#[test]
fn a_start_failing_during_app_setup_stops_every_conductor() {
    start_fails_at(Stage::AppSetup(1), 3);
}

#[test]
fn a_start_failing_during_key_registration_stops_every_conductor() {
    start_fails_at(Stage::KeyRegistration(1), 3);
}

#[test]
fn a_panic_while_creating_conductors_stops_those_created() {
    start_panics_at(Stage::ConductorCreated(0), 1);
}

#[test]
fn a_panic_during_app_setup_stops_every_conductor() {
    start_panics_at(Stage::AppSetup(1), 2);
}

#[test]
fn a_panic_during_key_registration_stops_every_conductor() {
    start_panics_at(Stage::KeyRegistration(0), 2);
}

#[test]
fn a_panic_just_before_settling_stops_every_conductor() {
    start_panics_at(Stage::NetworkSettle, 2);
}

/// A real conductor's directory, with a worker that will not finish: the database
/// must still be there for that worker, and for whoever diagnoses it afterwards.
#[test]
fn a_worker_outlasting_cleanup_keeps_the_directories_and_is_reported() {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let (finish, finished) = mpsc::channel::<()>();
    let (running, started) = mpsc::channel();
    let worker = std::thread::Builder::new()
        .name("sqlx-sqlite-held".into())
        .spawn(move || {
            running.send(()).unwrap();
            finished.recv()
        })
        .unwrap();
    started.recv().unwrap();
    // Long enough for the conductor's own workers, which take up to 60 seconds.
    let failure = catch_unwind(|| {
        with_conductors_within(Duration::from_secs(75), async {
            let net = Network::start(1, "sss-held").await;
            net.shutdown().await;
        })
    })
    .expect_err("an unfinished worker must not pass as a complete shutdown");
    assert!(
        message(failure).contains("1 database workers did not finish"),
        "the failure must say what was left"
    );
    let cleanup = last_cleanup();
    assert_eq!(cleanup.stopped, 1, "{cleanup:?}");
    assert!(cleanup.directories_intact, "{cleanup:?}");
    assert_eq!(cleanup.preserved.len(), 2, "{cleanup:?}");
    for directory in &cleanup.preserved {
        assert!(
            directory.exists(),
            "{directory:?} must be kept for diagnosis"
        );
    }
    drop(finish);
    worker.join().unwrap().unwrap_err();
    assert_eq!(database_threads(), 0);
    for directory in &cleanup.preserved {
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[test]
fn a_shut_down_network_leaves_no_database_threads() {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let directories = with_conductors(async {
        let net = Network::start(3, "sss-shutdown").await;
        // The positive control: a count that cannot see these threads proves nothing.
        assert!(database_threads() > 0, "running conductors must be counted");
        let directories = database_directories(&net);
        net.shutdown().await;
        // Stopped, but a worker may still be finishing: nothing may be released yet.
        for directory in &directories {
            assert!(directory.exists(), "released before its workers finished");
        }
        directories
    });
    assert_eq!(database_threads(), 0);
    assert_complete(3);
    for directory in &directories {
        assert!(!directory.exists(), "{directory:?} was never released");
    }
}

#[test]
fn a_restarted_conductor_leaves_no_database_threads() {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    with_conductors(async {
        let mut net = Network::start(2, "sss-restart").await;
        net.restart(1).await;
        net.shutdown().await;
    });
    assert_eq!(database_threads(), 0);
    assert_complete(2);
}

#[test]
fn a_failed_test_still_stops_its_conductors_and_still_fails() {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let failure = catch_unwind(|| {
        with_conductors(async {
            let _net = Network::start(2, "sss-failure").await;
            assert!(database_threads() > 0, "running conductors must be counted");
            panic!("the deliberate failure");
        })
    })
    .expect_err("the failure must reach the caller");
    assert_eq!(message(failure), "the deliberate failure");
    assert_eq!(database_threads(), 0);
    assert_complete(2);
}

/// A worker with no database file open, as SQLCipher's cleanup would look.
#[test]
fn a_worker_that_has_not_finished_is_a_failure_with_no_files_open() {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let (finish, finished) = mpsc::channel::<()>();
    let (running, started) = mpsc::channel();
    let worker = std::thread::Builder::new()
        .name("sqlx-sqlite-held".into())
        .spawn(move || {
            running.send(()).unwrap();
            finished.recv()
        })
        .unwrap();
    // A thread has its name by the time its closure runs.
    started.recv().unwrap();
    let failure = catch_unwind(|| with_conductors_within(Duration::from_millis(300), async {}))
        .expect_err("an unfinished worker must not pass as a complete shutdown");
    assert!(
        message(failure).contains("1 database workers did not finish"),
        "the failure must say what was left"
    );
    drop(finish);
    worker.join().unwrap().unwrap_err();
}

/// What was open in a conductor's database directory at a panic, and whether the
/// directory was there.
#[derive(Debug)]
struct AtPanic {
    open: Vec<PathBuf>,
    directory_exists: bool,
}

/// Runs `work`, noting at each panic what of conductor `at`'s databases was open.
/// The panic Holochain raises inside its constructor is the moment in question.
fn watching_panics<T>(at: usize, work: impl FnOnce() -> T) -> (T, Vec<AtPanic>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let hook_seen = seen.clone();
    let previous = Arc::new(std::panic::take_hook());
    let chained = previous.clone();
    std::panic::set_hook(Box::new(move |info| {
        let suffix = format!("conductor-{at}");
        let descriptors = std::fs::read_dir("/proc/self/fd")
            .into_iter()
            .flatten()
            .flatten();
        let mut directories: Vec<PathBuf> = descriptors
            .filter_map(|descriptor| std::fs::read_link(descriptor.path()).ok())
            .filter_map(|target| {
                target
                    .ancestors()
                    .find(|ancestor| ancestor.ends_with(&suffix))
                    .map(Path::to_path_buf)
            })
            .collect();
        directories.dedup();
        hook_seen.lock().unwrap().push(AtPanic {
            open: open_files_under(&directories),
            directory_exists: directories.iter().all(|directory| directory.exists()),
        });
        chained(info);
    }));
    let outcome = catch_unwind(AssertUnwindSafe(work));
    drop(std::panic::take_hook());
    std::panic::set_hook(Box::new(move |info| previous(info)));
    let seen = std::mem::take(&mut *seen.lock().unwrap());
    match outcome {
        Ok(value) => (value, seen),
        Err(panic) => resume_unwind(panic),
    }
}

/// The positive control: Holochain's constructor failed with databases of this
/// conductor open, in the directory this network owns, so the failure fell in the
/// interval that a wrapper around the finished conductor could not protect. A count
/// of worker threads cannot show this: the databases a constructor opens have none.
fn assert_failed_with_databases_open(seen: &[AtPanic]) {
    assert!(
        seen.iter()
            .any(|panic| !panic.open.is_empty() && panic.directory_exists),
        "the constructor must have failed with a database open: {seen:?}"
    );
}

/// A start that fails inside Holochain's construction of conductor `at`.
async fn construction_fails(count: usize, at: usize) -> StartupError {
    Network::try_start(
        count,
        "sss-construction",
        Some(StartupFault::Fail(Stage::ConductorConstruction(at))),
    )
    .await
    .err()
    .expect("the failure inside the constructor must surface")
}

fn assert_construction_failure(error: &StartupError) {
    assert!(
        error.0.starts_with("conductor construction: "),
        "the original failure must be the one reported: {error}"
    );
}

#[test]
fn a_conductor_failing_inside_its_constructor_keeps_its_databases_until_they_close() {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let (error, seen) = watching_panics(0, || with_conductors(construction_fails(1, 0)));
    assert_construction_failure(&error);
    assert_failed_with_databases_open(&seen);
    assert_eq!(database_threads(), 0);
    assert_complete(1);
}

#[test]
fn a_network_failing_inside_its_last_conductor_constructor_stops_the_others() {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let (error, seen) = watching_panics(2, || with_conductors(construction_fails(3, 2)));
    assert_construction_failure(&error);
    assert_failed_with_databases_open(&seen);
    assert_eq!(database_threads(), 0);
    assert_complete(3);
}

#[test]
fn a_panic_inside_a_conductor_constructor_keeps_its_databases_until_they_close() {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let (failure, seen) = watching_panics(1, || {
        catch_unwind(|| {
            with_conductors(async {
                let _ = Network::try_start(
                    2,
                    "sss-construction-panic",
                    Some(StartupFault::Panic(Stage::ConductorConstruction(1))),
                )
                .await;
            })
        })
        .expect_err("Holochain's own panic must reach the caller")
    });
    assert_eq!(
        message(failure),
        "injected panic inside conductor construction"
    );
    assert_failed_with_databases_open(&seen);
    assert_eq!(database_threads(), 0);
    assert_complete(2);
}

/// As above, with a worker that does not finish: the databases are kept for it and
/// for diagnosis, and both failures are reported.
#[test]
fn a_constructor_failure_whose_cleanup_cannot_finish_keeps_everything_and_says_so() {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let (finish, finished) = mpsc::channel::<()>();
    let (running, started) = mpsc::channel();
    let worker = std::thread::Builder::new()
        .name("sqlx-sqlite-held".into())
        .spawn(move || {
            running.send(()).unwrap();
            finished.recv()
        })
        .unwrap();
    started.recv().unwrap();
    let failure = catch_unwind(|| {
        with_conductors_within(Duration::from_secs(75), async {
            let error = construction_fails(1, 0).await;
            panic!("{error}");
        })
    })
    .expect_err("the failure must reach the caller");
    assert!(
        message(failure).contains("conductor construction: "),
        "the original failure must be the one raised"
    );
    let cleanup = last_cleanup();
    assert!(
        cleanup
            .problems
            .iter()
            .any(|problem| problem.contains("1 database workers did not finish")),
        "{cleanup:?}"
    );
    assert!(cleanup.directories_intact, "{cleanup:?}");
    assert!(!cleanup.preserved.is_empty(), "{cleanup:?}");
    for directory in &cleanup.preserved {
        assert!(
            directory.exists(),
            "{directory:?} must be kept for diagnosis"
        );
    }
    let databases = cleanup
        .preserved
        .iter()
        .find(|directory| directory.ends_with("conductor-0"))
        .expect("the conductor's own directory must be among those kept");
    assert!(
        databases.join("databases").join("conductor.db").exists(),
        "the constructor's databases must still be there"
    );
    drop(finish);
    worker.join().unwrap().unwrap_err();
    assert_eq!(database_threads(), 0);
    for directory in &cleanup.preserved {
        let _ = std::fs::remove_dir_all(directory);
    }
}
