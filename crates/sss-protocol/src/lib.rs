//! Wire vocabulary shared by the native client and the Holochain zomes.
//!
//! This crate compiles to WASM, so it must stay free of randomness and of secret
//! handling. Secret-bearing payloads pass through it only as borrowed slices of a
//! buffer owned, and zeroized, by native code.

#![forbid(unsafe_code)]

pub mod api;
mod codec;
mod ids;
mod manifest;
mod message;
mod packet;

pub use ids::{ActionId, AgentId, ID_LEN};
pub use manifest::{GuardianCandidate, GuardianEntry, PlanManifest};
pub use message::{
    decode_digest, MessageContext, MessageKind, RecoveryRequestBody, ShareDeliveryBody, CONTEXT_LEN,
};
pub use packet::{SealedPacket, MAX_CIPHERTEXT, MIN_CIPHERTEXT, PACKET_VERSION};

/// Version bound into every sealed message.
pub const PROTOCOL_VERSION: u16 = 1;
/// Largest roster. GF(256) has 255 nonzero evaluation points.
pub const MAX_GUARDIANS: usize = 255;
/// Largest number of agents allowed to request recovery of one plan.
pub const MAX_REQUESTERS: usize = 16;
/// Longest lifetime a guardian accepts on a recovery request: seven days.
pub const MAX_REQUEST_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Clock skew tolerated between a requester and a guardian: five minutes.
pub const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;

/// Failure to decode or validate protocol data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    /// Bytes do not follow the format.
    Malformed(&'static str),
    /// A version field is not supported.
    UnsupportedVersion,
    /// Decoded values break a protocol rule.
    Invalid(&'static str),
}

impl core::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Malformed(reason) => write!(f, "malformed data: {reason}"),
            Self::UnsupportedVersion => write!(f, "unsupported protocol version"),
            Self::Invalid(reason) => write!(f, "invalid data: {reason}"),
        }
    }
}

impl std::error::Error for ProtocolError {}
