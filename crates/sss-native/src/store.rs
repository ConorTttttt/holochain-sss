//! Encrypted, transactional local storage.
//!
//! The schema's durability rules follow `holochain-mpc-runtime`: SQLite in WAL
//! mode with `synchronous=FULL`, `BEGIN IMMEDIATE` transactions, and
//! XChaCha20Poly1305 under an injected master key. That crate is not a dependency
//! because it is bound to `holochain-mpc-core` and to write-once FROST group
//! shares, whereas shares here are replaced as epochs advance.
//!
//! Values are bound by associated data to the row that holds them, so a row
//! copied elsewhere in the file fails to decrypt. SQLite cannot detect the whole
//! file being restored from an old copy; see `docs/SECURITY.md`.

use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use sss_core::SecretShare;
use sss_protocol::{AgentId, MessageContext};
use zeroize::Zeroizing;

use crate::keys::MasterKey;
use crate::{Error, Result};

const CANARY_PLAINTEXT: &[u8] = b"holochain-sss store v1";
const CANARY_AAD: &[u8] = b"holochain-sss/v1/store/canary";
const SHARE_DOMAIN: &[u8] = b"holochain-sss/v1/store/share\0";
const RECORD_DOMAIN: &[u8] = b"holochain-sss/v1/store/record\0";

/// Outcome of [`Tx::put_share`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PutShare {
    /// The share was stored. Older epochs of the plan have been erased.
    Stored,
    /// An identical share was already present.
    AlreadyStored,
}

/// Outcome of [`Tx::record_message`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageSlot {
    /// First delivery. The caller should act on the message.
    New,
    /// Exact redelivery. The caller must not act on it again.
    Duplicate,
}

/// A row of the `shares` table: index, plan digest, nonce and ciphertext.
type ShareRow = (u16, Vec<u8>, Vec<u8>, Vec<u8>);
/// A decrypted record: its id and value.
type Record = (Vec<u8>, Zeroizing<Vec<u8>>);

/// The encrypted store. See the module documentation.
pub struct SecureStore {
    connection: Connection,
    key: MasterKey,
}

/// An open `BEGIN IMMEDIATE` transaction.
pub struct Tx<'a> {
    transaction: Transaction<'a>,
    key: &'a MasterKey,
}

impl SecureStore {
    /// Opens or creates a store at `path`.
    ///
    /// Fails with [`Error::WrongMasterKey`] if `key` did not create this store.
    pub fn open(path: &Path, key: MasterKey) -> Result<Self> {
        // SQLite would create the file with the umask's permissions.
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(Error::MasterKey("store file cannot be created")),
        }
        let connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(10))?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (
               name TEXT PRIMARY KEY, nonce BLOB NOT NULL, ciphertext BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS shares (
               plan_id BLOB NOT NULL, epoch INTEGER NOT NULL, guardian BLOB NOT NULL,
               share_index INTEGER NOT NULL, plan_digest BLOB NOT NULL,
               nonce BLOB NOT NULL, ciphertext BLOB NOT NULL,
               PRIMARY KEY (plan_id, epoch));
             CREATE TABLE IF NOT EXISTS epoch_floor (
               plan_id BLOB PRIMARY KEY, epoch INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS records (
               namespace TEXT NOT NULL, id BLOB NOT NULL,
               nonce BLOB NOT NULL, ciphertext BLOB NOT NULL,
               PRIMARY KEY (namespace, id));
             CREATE TABLE IF NOT EXISTS messages (
               plan_id BLOB NOT NULL, sender BLOB NOT NULL, recipient BLOB NOT NULL,
               kind INTEGER NOT NULL, sequence INTEGER NOT NULL, digest BLOB NOT NULL,
               PRIMARY KEY (plan_id, sender, recipient, kind, sequence));
             CREATE TABLE IF NOT EXISTS sequences (
               plan_id BLOB NOT NULL, recipient BLOB NOT NULL, next INTEGER NOT NULL,
               PRIMARY KEY (plan_id, recipient));
             CREATE TABLE IF NOT EXISTS counters (
               name TEXT PRIMARY KEY, value INTEGER NOT NULL);",
        )?;
        let mut store = Self { connection, key };
        store.check_canary()?;
        Ok(store)
    }

    /// Fails unless this store was created with the same master key.
    fn check_canary(&mut self) -> Result<()> {
        let existing: Option<(Vec<u8>, Vec<u8>)> = self
            .connection
            .query_row(
                "SELECT nonce, ciphertext FROM meta WHERE name = 'canary'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match existing {
            Some((nonce, ciphertext)) => decrypt(&self.key, CANARY_AAD, &nonce, &ciphertext)
                .map_err(|_| Error::WrongMasterKey)
                .and_then(|plaintext| {
                    if plaintext.as_slice() == CANARY_PLAINTEXT {
                        Ok(())
                    } else {
                        Err(Error::WrongMasterKey)
                    }
                }),
            None => {
                let (nonce, ciphertext) = encrypt(&self.key, CANARY_AAD, CANARY_PLAINTEXT)?;
                self.connection.execute(
                    "INSERT INTO meta (name, nonce, ciphertext) VALUES ('canary', ?1, ?2)",
                    params![nonce.as_slice(), ciphertext],
                )?;
                Ok(())
            }
        }
    }

    /// Runs `body` in one transaction. It commits on `Ok`, and rolls back on
    /// `Err`, on panic, and if the process dies first.
    pub fn transaction<T>(&mut self, body: impl FnOnce(&Tx<'_>) -> Result<T>) -> Result<T> {
        let Self { connection, key } = self;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let tx = Tx { transaction, key };
        let value = body(&tx)?;
        tx.transaction.commit()?;
        Ok(value)
    }
}

fn encrypt(key: &MasterKey, aad: &[u8], plaintext: &[u8]) -> Result<(XNonce, Vec<u8>)> {
    let cipher = XChaCha20Poly1305::new(key.expose().into());
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Crypto)?;
    Ok((nonce, ciphertext))
}

fn decrypt(
    key: &MasterKey,
    aad: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if nonce.len() != 24 {
        return Err(Error::StoreCorrupted);
    }
    XChaCha20Poly1305::new(key.expose().into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::StoreCorrupted)
}

fn to_sql_integer(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| Error::WrongState("value exceeds the storable range"))
}

fn share_aad(
    plan_id: &[u8; 32],
    epoch: u64,
    guardian: &AgentId,
    share_index: u16,
    plan_digest: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(SHARE_DOMAIN.len() + 113);
    aad.extend_from_slice(SHARE_DOMAIN);
    aad.extend_from_slice(plan_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(guardian.as_bytes());
    aad.extend_from_slice(&share_index.to_be_bytes());
    aad.extend_from_slice(plan_digest);
    aad
}

fn record_aad(namespace: &str, id: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(RECORD_DOMAIN.len() + namespace.len() + id.len() + 1);
    aad.extend_from_slice(RECORD_DOMAIN);
    aad.extend_from_slice(namespace.as_bytes());
    aad.push(0);
    aad.extend_from_slice(id);
    aad
}

impl Tx<'_> {
    /// Stores a guardian's share for its epoch, and erases older epochs of the
    /// plan in the same transaction.
    ///
    /// The epoch must not be below the plan's floor, and a second, different
    /// share for the same epoch is refused.
    pub fn put_share(
        &self,
        guardian: &AgentId,
        plan_digest: &[u8; 32],
        share: &SecretShare,
    ) -> Result<PutShare> {
        let plan_id = share.plan_id();
        let epoch = to_sql_integer(share.epoch())?;
        if let Some(floor) = self.epoch_floor(plan_id)? {
            if share.epoch() < floor {
                return Err(Error::StaleEpoch);
            }
        }
        if let Some(existing) = self.get_share(plan_id, share.epoch(), guardian)? {
            return if existing.to_bytes() == share.to_bytes() {
                Ok(PutShare::AlreadyStored)
            } else {
                Err(Error::ShareConflict)
            };
        }
        let aad = share_aad(
            plan_id,
            share.epoch(),
            guardian,
            share.share_index(),
            plan_digest,
        );
        let (nonce, ciphertext) = encrypt(self.key, &aad, &share.to_bytes())?;
        self.transaction.execute(
            "INSERT INTO shares
             (plan_id, epoch, guardian, share_index, plan_digest, nonce, ciphertext)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                plan_id.as_slice(),
                epoch,
                guardian.as_bytes().as_slice(),
                share.share_index(),
                plan_digest.as_slice(),
                nonce.as_slice(),
                ciphertext,
            ],
        )?;
        self.transaction.execute(
            "DELETE FROM shares WHERE plan_id = ?1 AND epoch < ?2",
            params![plan_id.as_slice(), epoch],
        )?;
        self.transaction.execute(
            "INSERT INTO epoch_floor (plan_id, epoch) VALUES (?1, ?2)
             ON CONFLICT (plan_id) DO UPDATE SET epoch = MAX(epoch, excluded.epoch)",
            params![plan_id.as_slice(), epoch],
        )?;
        Ok(PutShare::Stored)
    }

    /// Loads and decrypts a share.
    pub fn get_share(
        &self,
        plan_id: &[u8; 32],
        epoch: u64,
        guardian: &AgentId,
    ) -> Result<Option<SecretShare>> {
        let row: Option<ShareRow> = self
            .transaction
            .query_row(
                "SELECT share_index, plan_digest, nonce, ciphertext FROM shares
                 WHERE plan_id = ?1 AND epoch = ?2 AND guardian = ?3",
                params![
                    plan_id.as_slice(),
                    to_sql_integer(epoch)?,
                    guardian.as_bytes().as_slice()
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let Some((share_index, plan_digest, nonce, ciphertext)) = row else {
            return Ok(None);
        };
        let plan_digest: [u8; 32] = plan_digest
            .as_slice()
            .try_into()
            .map_err(|_| Error::StoreCorrupted)?;
        let aad = share_aad(plan_id, epoch, guardian, share_index, &plan_digest);
        let bytes = decrypt(self.key, &aad, &nonce, &ciphertext)?;
        let share = SecretShare::from_bytes(&bytes).map_err(|_| Error::StoreCorrupted)?;
        if share.plan_id() != plan_id
            || share.epoch() != epoch
            || share.share_index() != share_index
        {
            return Err(Error::StoreCorrupted);
        }
        Ok(Some(share))
    }

    /// The highest epoch ever stored for a plan. Survives share replacement.
    pub fn epoch_floor(&self, plan_id: &[u8; 32]) -> Result<Option<u64>> {
        let floor: Option<i64> = self
            .transaction
            .query_row(
                "SELECT epoch FROM epoch_floor WHERE plan_id = ?1",
                params![plan_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(floor.map(|value| value as u64))
    }

    /// Writes an encrypted record, replacing any previous value.
    pub fn put_record(&self, namespace: &str, id: &[u8], value: &[u8]) -> Result<()> {
        let (nonce, ciphertext) = encrypt(self.key, &record_aad(namespace, id), value)?;
        self.transaction.execute(
            "INSERT INTO records (namespace, id, nonce, ciphertext) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (namespace, id) DO UPDATE
             SET nonce = excluded.nonce, ciphertext = excluded.ciphertext",
            params![namespace, id, nonce.as_slice(), ciphertext],
        )?;
        Ok(())
    }

    /// Reads and decrypts a record.
    pub fn get_record(&self, namespace: &str, id: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .transaction
            .query_row(
                "SELECT nonce, ciphertext FROM records WHERE namespace = ?1 AND id = ?2",
                params![namespace, id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        row.map(|(nonce, ciphertext)| {
            decrypt(self.key, &record_aad(namespace, id), &nonce, &ciphertext)
        })
        .transpose()
    }

    /// All records in a namespace, ordered by id.
    pub fn list_records(&self, namespace: &str) -> Result<Vec<Record>> {
        let mut statement = self.transaction.prepare(
            "SELECT id, nonce, ciphertext FROM records WHERE namespace = ?1 ORDER BY id",
        )?;
        let rows = statement.query_map(params![namespace], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, nonce, ciphertext) = row?;
            let value = decrypt(self.key, &record_aad(namespace, &id), &nonce, &ciphertext)?;
            out.push((id, value));
        }
        Ok(out)
    }

    /// Removes a record.
    pub fn delete_record(&self, namespace: &str, id: &[u8]) -> Result<()> {
        self.transaction.execute(
            "DELETE FROM records WHERE namespace = ?1 AND id = ?2",
            params![namespace, id],
        )?;
        Ok(())
    }

    /// Claims a message's replay slot. Run this in the same transaction as the
    /// message's effects, so the two are atomic.
    pub fn record_message(
        &self,
        context: &MessageContext,
        digest: &[u8; 32],
    ) -> Result<MessageSlot> {
        let plan_id = context.plan_id.as_slice();
        let sender = context.sender.as_bytes().as_slice();
        let recipient = context.recipient.as_bytes().as_slice();
        let kind = context.kind as u8;
        let sequence = to_sql_integer(context.sequence)?;
        let existing: Option<Vec<u8>> = self
            .transaction
            .query_row(
                "SELECT digest FROM messages
                 WHERE plan_id = ?1 AND sender = ?2 AND recipient = ?3 AND kind = ?4 AND sequence = ?5",
                params![plan_id, sender, recipient, kind, sequence],
                |row| row.get(0),
            )
            .optional()?;
        match existing {
            Some(stored) if stored == digest => Ok(MessageSlot::Duplicate),
            Some(_) => Err(Error::ReplayConflict),
            None => {
                self.transaction.execute(
                    "INSERT INTO messages (plan_id, sender, recipient, kind, sequence, digest)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        plan_id,
                        sender,
                        recipient,
                        kind,
                        sequence,
                        digest.as_slice()
                    ],
                )?;
                Ok(MessageSlot::New)
            }
        }
    }

    /// Allocates the next per-recipient sequence number, starting at 1.
    pub fn next_sequence(&self, plan_id: &[u8; 32], recipient: &AgentId) -> Result<u64> {
        let next: i64 = self.transaction.query_row(
            "INSERT INTO sequences (plan_id, recipient, next) VALUES (?1, ?2, 1)
             ON CONFLICT (plan_id, recipient) DO UPDATE SET next = next + 1
             RETURNING next",
            params![plan_id.as_slice(), recipient.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        Ok(next as u64)
    }

    /// Reads a named counter, defaulting to zero.
    pub fn counter(&self, name: &str) -> Result<u64> {
        let value: Option<i64> = self
            .transaction
            .query_row(
                "SELECT value FROM counters WHERE name = ?1",
                params![name],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value.unwrap_or(0) as u64)
    }

    /// Writes a named counter.
    pub fn set_counter(&self, name: &str, value: u64) -> Result<()> {
        self.transaction.execute(
            "INSERT INTO counters (name, value) VALUES (?1, ?2)
             ON CONFLICT (name) DO UPDATE SET value = excluded.value",
            params![name, to_sql_integer(value)?],
        )?;
        Ok(())
    }
}
