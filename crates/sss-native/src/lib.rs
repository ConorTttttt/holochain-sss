//! The trusted native side of `holochain-sss`.
//!
//! Plaintext shares and keys exist only in this crate's process. Zomes see
//! ciphertext and non-secret coordination data.
//!
//! - [`channel`]: sealed messages between pinned X25519 keys.
//! - [`store`]: encrypted, transactional persistence.
//! - [`keys`]: master-key provisioning.
//! - [`engine`]: the owner, guardian and requester state machines. The engine
//!   performs no I/O, so it runs identically over a simulated network and over a
//!   conductor. Network effects are queued in an encrypted outbox.
//! - [`vault`]: example use of a recovered key.

#![forbid(unsafe_code)]

pub mod channel;
pub mod engine;
mod error;
pub mod keys;
pub mod store;
pub mod vault;

pub use error::{Disposition, Error, Wait};
pub use sss_core::{generate_key, KEY_LEN};
pub use sss_protocol as protocol;
pub use zeroize::Zeroizing;

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;
