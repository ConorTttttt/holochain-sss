//! Encrypted storage: restart, corruption, wrong key, rollback and interruption.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use rusqlite::{params, Connection};
use sss_core::{generate_plan_id, split_secret, PlanParams, SecretShare, SplitOutput};
use sss_native::keys::{DevKeyFile, MasterKey, MasterKeySource};
use sss_native::protocol::{AgentId, MessageContext, MessageKind, ID_LEN, PROTOCOL_VERSION};
use sss_native::store::{MessageSlot, PutShare, SecureStore};
use sss_native::Error;

const CRASH_ENV: &str = "SSS_TEST_CRASH_DB";
const CRASH_MASTER: [u8; 32] = [0x42; 32];

fn guardian() -> AgentId {
    AgentId::new([7; ID_LEN])
}

fn split_epoch(plan_id: [u8; 32], epoch: u64) -> SplitOutput {
    split_secret(
        sss_native::generate_key().as_slice(),
        &PlanParams {
            plan_id,
            epoch,
            threshold: 2,
            share_count: 3,
            context: [1; 32],
        },
    )
    .unwrap()
}

fn open(path: &Path, master: [u8; 32]) -> SecureStore {
    SecureStore::open(path, MasterKey::from_bytes(master).unwrap()).unwrap()
}

fn put(store: &mut SecureStore, share: &SecretShare) -> sss_native::Result<PutShare> {
    store.transaction(|tx| tx.put_share(&guardian(), &[9; 32], share))
}

fn read(
    store: &mut SecureStore,
    plan_id: &[u8; 32],
    epoch: u64,
) -> sss_native::Result<Option<SecretShare>> {
    store.transaction(|tx| tx.get_share(plan_id, epoch, &guardian()))
}

fn context(sequence: u64) -> MessageContext {
    MessageContext {
        protocol_version: PROTOCOL_VERSION,
        kind: MessageKind::ShareDelivery,
        plan_id: [1; 32],
        epoch: 1,
        sequence,
        request_id: [0; 32],
        sender: AgentId::new([2; ID_LEN]),
        recipient: AgentId::new([3; ID_LEN]),
    }
}

#[test]
fn share_survives_restart() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store.sqlite");
    let output = split_epoch(generate_plan_id(), 1);
    {
        let mut store = open(&path, [1; 32]);
        assert_eq!(
            put(&mut store, &output.shares[0]).unwrap(),
            PutShare::Stored
        );
    }
    let mut reopened = open(&path, [1; 32]);
    let loaded = read(&mut reopened, output.plan.plan_id(), 1)
        .unwrap()
        .unwrap();
    assert_eq!(*loaded.to_bytes(), *output.shares[0].to_bytes());
    output.plan.verify_share(&loaded).unwrap();
}

#[test]
fn wrong_master_key_cannot_open_the_store() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store.sqlite");
    drop(open(&path, [1; 32]));
    assert!(matches!(
        SecureStore::open(&path, MasterKey::from_bytes([2; 32]).unwrap()),
        Err(Error::WrongMasterKey)
    ));
}

#[test]
fn zero_master_key_is_refused() {
    assert!(matches!(
        MasterKey::from_bytes([0; 32]),
        Err(Error::MasterKey(_))
    ));
}

#[test]
fn share_bytes_never_reach_the_disk_in_plaintext() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store.sqlite");
    let output = split_epoch(generate_plan_id(), 1);
    let encoded = output.shares[0].to_bytes();
    let value = &encoded[encoded.len() - 32..];
    {
        let mut store = open(&path, [1; 32]);
        put(&mut store, &output.shares[0]).unwrap();
        for entry in std::fs::read_dir(directory.path()).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            assert!(!bytes.windows(32).any(|window| window == value));
        }
    }
}

#[test]
fn store_file_is_private_to_its_owner() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store.sqlite");
    drop(open(&path, [1; 32]));
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o077, 0, "mode {mode:o}");
}

#[test]
fn corrupted_ciphertext_is_detected() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store.sqlite");
    let output = split_epoch(generate_plan_id(), 1);
    let mut store = open(&path, [1; 32]);
    put(&mut store, &output.shares[0]).unwrap();
    drop(store);

    let connection = Connection::open(&path).unwrap();
    let mut ciphertext: Vec<u8> = connection
        .query_row("SELECT ciphertext FROM shares", [], |row| row.get(0))
        .unwrap();
    ciphertext[0] ^= 1;
    connection
        .execute("UPDATE shares SET ciphertext = ?1", params![ciphertext])
        .unwrap();
    drop(connection);

    let mut store = open(&path, [1; 32]);
    assert!(matches!(
        read(&mut store, output.plan.plan_id(), 1),
        Err(Error::StoreCorrupted)
    ));
}

#[test]
fn a_row_moved_to_another_plan_or_index_fails_to_decrypt() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store.sqlite");
    let output = split_epoch(generate_plan_id(), 1);
    let mut store = open(&path, [1; 32]);
    put(&mut store, &output.shares[0]).unwrap();
    drop(store);

    let other_plan = generate_plan_id();
    let connection = Connection::open(&path).unwrap();
    connection
        .execute(
            "UPDATE shares SET plan_id = ?1",
            params![other_plan.as_slice()],
        )
        .unwrap();
    drop(connection);
    let mut store = open(&path, [1; 32]);
    assert!(matches!(
        read(&mut store, &other_plan, 1),
        Err(Error::StoreCorrupted)
    ));
    drop(store);

    let connection = Connection::open(&path).unwrap();
    connection
        .execute(
            "UPDATE shares SET plan_id = ?1, share_index = 2",
            params![output.plan.plan_id().as_slice()],
        )
        .unwrap();
    drop(connection);
    let mut store = open(&path, [1; 32]);
    assert!(matches!(
        read(&mut store, output.plan.plan_id(), 1),
        Err(Error::StoreCorrupted)
    ));
}

#[test]
fn a_row_relabelled_to_another_guardian_fails_to_decrypt() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store.sqlite");
    let output = split_epoch(generate_plan_id(), 1);
    let mut store = open(&path, [1; 32]);
    put(&mut store, &output.shares[0]).unwrap();
    drop(store);

    let other = AgentId::new([8; ID_LEN]);
    let connection = Connection::open(&path).unwrap();
    connection
        .execute(
            "UPDATE shares SET guardian = ?1",
            params![other.as_bytes().as_slice()],
        )
        .unwrap();
    drop(connection);

    let mut store = open(&path, [1; 32]);
    let result = store.transaction(|tx| tx.get_share(output.plan.plan_id(), 1, &other));
    assert!(matches!(result, Err(Error::StoreCorrupted)));
}

#[test]
fn duplicate_storage_is_idempotent_and_a_conflicting_share_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = open(&directory.path().join("store.sqlite"), [1; 32]);
    let output = split_epoch(generate_plan_id(), 1);
    assert_eq!(
        put(&mut store, &output.shares[0]).unwrap(),
        PutShare::Stored
    );
    assert_eq!(
        put(&mut store, &output.shares[0]).unwrap(),
        PutShare::AlreadyStored
    );
    assert!(matches!(
        put(&mut store, &output.shares[1]),
        Err(Error::ShareConflict)
    ));
}

#[test]
fn epoch_replacement_erases_the_old_share_and_refuses_rollback() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store.sqlite");
    let plan_id = generate_plan_id();
    let first = split_epoch(plan_id, 1);
    let second = split_epoch(plan_id, 2);
    let mut store = open(&path, [1; 32]);
    put(&mut store, &first.shares[0]).unwrap();
    put(&mut store, &second.shares[0]).unwrap();
    assert!(read(&mut store, &plan_id, 1).unwrap().is_none());
    assert!(read(&mut store, &plan_id, 2).unwrap().is_some());

    assert!(matches!(
        put(&mut store, &first.shares[0]),
        Err(Error::StaleEpoch)
    ));
    drop(store);

    // The floor is durable.
    let mut store = open(&path, [1; 32]);
    assert!(matches!(
        put(&mut store, &first.shares[0]),
        Err(Error::StaleEpoch)
    ));
    assert_eq!(
        store.transaction(|tx| tx.epoch_floor(&plan_id)).unwrap(),
        Some(2)
    );
}

#[test]
fn replay_ledger_survives_restart_and_detects_conflicts() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store.sqlite");
    let mut store = open(&path, [1; 32]);
    assert_eq!(
        store
            .transaction(|tx| tx.record_message(&context(1), &[1; 32]))
            .unwrap(),
        MessageSlot::New
    );
    drop(store);
    let mut store = open(&path, [1; 32]);
    assert_eq!(
        store
            .transaction(|tx| tx.record_message(&context(1), &[1; 32]))
            .unwrap(),
        MessageSlot::Duplicate
    );
    assert!(matches!(
        store.transaction(|tx| tx.record_message(&context(1), &[2; 32])),
        Err(Error::ReplayConflict)
    ));
    assert_eq!(
        store
            .transaction(|tx| tx.record_message(&context(2), &[1; 32]))
            .unwrap(),
        MessageSlot::New
    );
}

#[test]
fn sequence_numbers_are_monotonic_across_restart() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store.sqlite");
    let plan_id = [1; 32];
    let peer = guardian();
    let mut store = open(&path, [1; 32]);
    assert_eq!(
        store
            .transaction(|tx| tx.next_sequence(&plan_id, &peer))
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .transaction(|tx| tx.next_sequence(&plan_id, &peer))
            .unwrap(),
        2
    );
    drop(store);
    let mut store = open(&path, [1; 32]);
    assert_eq!(
        store
            .transaction(|tx| tx.next_sequence(&plan_id, &peer))
            .unwrap(),
        3
    );
}

#[test]
fn failed_transaction_rolls_back_every_write() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = open(&directory.path().join("store.sqlite"), [1; 32]);
    let output = split_epoch(generate_plan_id(), 1);
    let result: sss_native::Result<()> = store.transaction(|tx| {
        tx.put_share(&guardian(), &[9; 32], &output.shares[0])?;
        tx.record_message(&context(1), &[1; 32])?;
        Err(Error::WrongState("injected failure"))
    });
    assert!(result.is_err());
    assert!(read(&mut store, output.plan.plan_id(), 1)
        .unwrap()
        .is_none());
    assert_eq!(
        store
            .transaction(|tx| tx.record_message(&context(1), &[1; 32]))
            .unwrap(),
        MessageSlot::New
    );
}

/// The child half of the next test. Inert unless the environment selects it.
#[test]
fn crash_during_transaction_child() {
    let Ok(path) = std::env::var(CRASH_ENV) else {
        return;
    };
    let mut store = open(Path::new(&path), CRASH_MASTER);
    let output = split_epoch([0x11; 32], 1);
    let _: sss_native::Result<()> = store.transaction(|tx| {
        tx.put_share(&guardian(), &[9; 32], &output.shares[0])?;
        std::process::abort();
    });
}

#[test]
fn process_abort_mid_transaction_leaves_a_consistent_store() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store.sqlite");
    drop(open(&path, CRASH_MASTER));

    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "crash_during_transaction_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CRASH_ENV, &path)
        .output()
        .unwrap()
        .status;
    assert!(!status.success(), "the child must have aborted");

    let mut store = open(&path, CRASH_MASTER);
    assert!(read(&mut store, &[0x11; 32], 1).unwrap().is_none());
    assert_eq!(
        store.transaction(|tx| tx.epoch_floor(&[0x11; 32])).unwrap(),
        None
    );
    // And it remains writable.
    let output = split_epoch([0x11; 32], 1);
    assert_eq!(
        put(&mut store, &output.shares[0]).unwrap(),
        PutShare::Stored
    );
}

#[test]
fn dev_key_file_persists_and_refuses_loose_permissions() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("dev.masterkey");
    let source = DevKeyFile::new(&path);
    let first = source.load().unwrap();
    let second = source.load().unwrap();

    let store_path = directory.path().join("store.sqlite");
    drop(SecureStore::open(&store_path, first).unwrap());
    SecureStore::open(&store_path, second).unwrap();

    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o077, 0);

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(source.load(), Err(Error::MasterKey(_))));
}

#[test]
fn dev_key_file_refuses_wrong_lengths_and_symlinks() {
    let directory = tempfile::tempdir().unwrap();
    let short = directory.path().join("short.masterkey");
    std::fs::write(&short, [1u8; 31]).unwrap();
    std::fs::set_permissions(&short, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        DevKeyFile::new(&short).load(),
        Err(Error::MasterKey(_))
    ));

    let link = directory.path().join("link.masterkey");
    std::os::unix::fs::symlink(&short, &link).unwrap();
    assert!(matches!(
        DevKeyFile::new(&link).load(),
        Err(Error::MasterKey(_))
    ));
}
