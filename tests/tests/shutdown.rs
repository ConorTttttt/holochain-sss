//! That a stopped network leaves nothing running.
//!
//! Alone in its test binary, because thread counts are per process: another test
//! running alongside would be counted too.

use std::time::{Duration, Instant};

use sss_integration::{database_threads, Network};

#[tokio::test(flavor = "multi_thread")]
async fn a_shut_down_network_leaves_no_database_threads() {
    let net = Network::start(3, "sss-shutdown").await;
    // The positive control: a count that cannot see these threads proves nothing.
    assert!(database_threads() > 0, "running conductors must be counted");

    net.shutdown().await;

    let deadline = Instant::now() + Duration::from_secs(60);
    while database_threads() > 0 {
        assert!(
            Instant::now() < deadline,
            "{} database threads outlived shutdown",
            database_threads()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
