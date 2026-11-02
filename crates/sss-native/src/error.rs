use std::fmt;

use serde::{Deserialize, Serialize};
use sss_core::SssError;
use sss_protocol::ProtocolError;

/// What an inbox driver must do with a message that failed.
///
/// See [`Error::disposition`]. A sender drops a packet once the recipient's
/// conductor has stored it, so only [`Disposition::Reject`] may end its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// The message is invalid here and always will be. Finish with it.
    Reject,
    /// The message may become valid once something else arrives. Keep it, and carry
    /// on with later messages.
    Hold,
    /// This node failed, not the message. Nothing may be concluded about this or
    /// any later message, so stop here until the fault clears.
    Stop,
}

/// What a kept message is waiting for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Wait {
    /// A key binding for the sender. Until then the packet cannot be opened, so
    /// nothing is known about what it contains. Or, for a recovery request that
    /// has been opened, the particular binding it cites.
    SenderKey,
    /// The invitation to a plan this node has not heard of.
    Plan,
    /// A human's decision on the invitation this message follows.
    Acceptance,
    /// The owner's share, without which a recovery request cannot be acted on.
    Share,
    /// The share for an epoch beyond the newest one held here.
    Epoch,
}

impl fmt::Display for Wait {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SenderKey => "the sender's key binding",
            Self::Plan => "an invitation to the plan",
            Self::Acceptance => "a decision on the invitation",
            Self::Share => "the owner's share",
            Self::Epoch => "the share for a newer epoch",
        })
    }
}

/// Errors from native operations. No variant carries secret material.
#[derive(Debug)]
pub enum Error {
    /// Sharing or reconstruction failed.
    Sss(SssError),
    /// Protocol data was malformed.
    Protocol(ProtocolError),
    /// The database failed.
    Storage(rusqlite::Error),
    /// A local state record could not be decoded.
    StateEncoding,
    /// Master key does not open this store, or the store's key check is corrupt.
    WrongMasterKey,
    /// Stored data failed authentication.
    StoreCorrupted,
    /// Master key is missing, malformed or insecurely stored.
    MasterKey(&'static str),
    /// The share's epoch is below the store's rollback floor.
    StaleEpoch,
    /// A different share already exists for this plan and epoch.
    ShareConflict,
    /// A key is all zeros or has low order.
    WeakPublicKey,
    /// Encryption or decryption failed.
    Crypto,
    /// A packet is not addressed to any key held here.
    WrongRecipient,
    /// No author-signed binding authorizes the packet's sender key. The DHT may
    /// simply not have delivered it yet, so this one is worth retrying.
    SenderKeyUnavailable,
    /// The sender key disagrees with a binding or a pinned key.
    UntrustedSenderKey,
    /// The decrypted context disagrees with the delivery.
    ContextMismatch(&'static str),
    /// A sender reused a message slot for different content.
    ReplayConflict,
    /// No such plan is known locally.
    UnknownPlan,
    /// No such recovery request is known locally.
    UnknownRequest,
    /// The agent is not authorized for this operation.
    NotAuthorized,
    /// Too few guardians have accepted for shares to be distributed.
    EnrolmentIncomplete {
        /// Acceptances so far.
        accepted: usize,
        /// The manifest's enrolment policy.
        required: usize,
    },
    /// The operation does not apply in the current state, and never will.
    WrongState(&'static str),
    /// A valid message arrived before something it depends on. Nothing was applied.
    Awaiting {
        /// What it depends on.
        wait: Wait,
        /// The plan it belongs to.
        plan_id: [u8; 32],
        /// When the message lapses by its own authenticated terms, if it does.
        deadline_ms: Option<u64>,
    },
    /// The recovery request lifetime is invalid or has elapsed.
    RequestExpired,
    /// This guardian already answered this request.
    AlreadyAnswered,
    /// Too many packets await delivery. Delivering or expiring them frees room.
    OutboxFull,
}

impl Error {
    /// How a message that failed with this error must be treated. The match is
    /// exhaustive so that a new variant has to be classified.
    pub fn disposition(&self) -> Disposition {
        match self {
            Self::Storage(_)
            | Self::StateEncoding
            | Self::WrongMasterKey
            | Self::StoreCorrupted
            | Self::MasterKey(_)
            | Self::OutboxFull => Disposition::Stop,
            Self::SenderKeyUnavailable | Self::Awaiting { .. } => Disposition::Hold,
            Self::Sss(_)
            | Self::Protocol(_)
            | Self::UnknownPlan
            | Self::WrongState(_)
            | Self::StaleEpoch
            | Self::ShareConflict
            | Self::WeakPublicKey
            | Self::Crypto
            | Self::WrongRecipient
            | Self::UntrustedSenderKey
            | Self::ContextMismatch(_)
            | Self::ReplayConflict
            | Self::UnknownRequest
            | Self::NotAuthorized
            | Self::EnrolmentIncomplete { .. }
            | Self::RequestExpired
            | Self::AlreadyAnswered => Disposition::Reject,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sss(error) => write!(f, "{error}"),
            Self::Protocol(error) => write!(f, "{error}"),
            Self::Storage(error) => write!(f, "storage error: {error}"),
            Self::StateEncoding => write!(f, "local state record could not be decoded"),
            Self::WrongMasterKey => write!(f, "master key does not open this store"),
            Self::StoreCorrupted => write!(f, "stored data failed authentication"),
            Self::MasterKey(reason) => write!(f, "master key unavailable: {reason}"),
            Self::StaleEpoch => write!(f, "epoch is below the store's rollback floor"),
            Self::ShareConflict => write!(f, "a different share exists for this plan and epoch"),
            Self::WeakPublicKey => write!(f, "public key is zero or has low order"),
            Self::Crypto => write!(f, "encryption or decryption failed"),
            Self::WrongRecipient => write!(f, "packet is not addressed to a key held here"),
            Self::SenderKeyUnavailable => write!(f, "sender key binding not available yet"),
            Self::UntrustedSenderKey => write!(f, "sender key is not bound to the sender"),
            Self::ContextMismatch(reason) => write!(f, "message context mismatch: {reason}"),
            Self::ReplayConflict => write!(f, "message slot reused with different content"),
            Self::UnknownPlan => write!(f, "unknown plan"),
            Self::UnknownRequest => write!(f, "unknown recovery request"),
            Self::NotAuthorized => write!(f, "agent is not authorized"),
            Self::EnrolmentIncomplete { accepted, required } => {
                write!(f, "{accepted} guardians accepted, {required} required")
            }
            Self::WrongState(reason) => write!(f, "wrong state: {reason}"),
            Self::Awaiting { wait, .. } => write!(f, "waiting for {wait}"),
            Self::RequestExpired => write!(f, "recovery request lifetime invalid or elapsed"),
            Self::AlreadyAnswered => write!(f, "request already answered"),
            Self::OutboxFull => write!(f, "outbox is full"),
        }
    }
}

impl std::error::Error for Error {}

impl From<SssError> for Error {
    fn from(error: SssError) -> Self {
        Self::Sss(error)
    }
}

impl From<ProtocolError> for Error {
    fn from(error: ProtocolError) -> Self {
        Self::Protocol(error)
    }
}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        Self::Storage(error)
    }
}
