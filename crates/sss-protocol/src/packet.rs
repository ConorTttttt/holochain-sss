use serde::{Deserialize, Serialize};

/// Format version of [`SealedPacket`].
pub const PACKET_VERSION: u16 = 1;
/// The authentication tag alone is 16 bytes.
pub const MIN_CIPHERTEXT: usize = 16;
/// Large enough for a full 255-guardian share delivery.
pub const MAX_CIPHERTEXT: usize = 64 * 1024;

/// An X25519 + XSalsa20Poly1305 ciphertext.
///
/// Everything here is untrusted. In particular `sender_key` is only a claim, used
/// to select a key that must then be verified against an author-signed binding;
/// the zome that carries a packet cannot read or authenticate it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedPacket {
    /// Packet format version.
    pub version: u16,
    /// Claimed sender X25519 public key.
    pub sender_key: [u8; 32],
    /// Intended recipient X25519 public key.
    pub recipient_key: [u8; 32],
    /// Fresh random nonce.
    pub nonce: [u8; 24],
    /// Encrypted [`crate::MessageContext`] and payload.
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

impl SealedPacket {
    /// Checks shape only. Says nothing about authenticity.
    pub fn structurally_valid(&self) -> bool {
        self.version == PACKET_VERSION
            && self.sender_key != [0; 32]
            && self.recipient_key != [0; 32]
            && (MIN_CIPHERTEXT..=MAX_CIPHERTEXT).contains(&self.ciphertext.len())
    }
}
