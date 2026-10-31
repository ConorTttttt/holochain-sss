//! That stopping conductors leaves nothing of theirs running, however a test ends.
//!
//! Alone in its test binary, because thread counts are per process. These tests
//! also take turns with each other, for the checks after `with_conductors` returns.

use std::panic::catch_unwind;
use std::sync::mpsc;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use sss_integration::{database_threads, with_conductors, with_conductors_within, Network};

static TURN: Mutex<()> = Mutex::new(());

fn message(panic: Box<dyn std::any::Any + Send>) -> String {
    panic
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| panic.downcast_ref::<&str>().map(ToString::to_string))
        .unwrap_or_default()
}

#[test]
fn a_shut_down_network_leaves_no_database_threads() {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    with_conductors(async {
        let net = Network::start(3, "sss-shutdown").await;
        // The positive control: a count that cannot see these threads proves nothing.
        assert!(database_threads() > 0, "running conductors must be counted");
        net.shutdown().await;
    });
    assert_eq!(database_threads(), 0);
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
