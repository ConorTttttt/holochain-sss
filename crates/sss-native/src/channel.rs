//! Sealed messages: X25519 + XSalsa20Poly1305 via `crypto_box`.
//!
//! This is the same primitive as `holochain-mpc-security::sealed` and libsodium's
//! `crypto_box`. That module cannot be reused directly because its API is typed
//! by FROST ceremonies. The construction has no associated data, so the
//! [`MessageContext`] is encrypted as a plaintext prefix, returned to the caller,
//! and compared there before the payload is acted on.

use crypto_box::aead::{generic_array::GenericArray, Aead, AeadCore, OsRng};
use crypto_box::{PublicKey, SalsaBox, SecretKey};
use curve25519_dalek::montgomery::MontgomeryPoint;
use curve25519_dalek::scalar::Scalar;
use sss_protocol::{MessageContext, SealedPacket, CONTEXT_LEN, MAX_CIPHERTEXT, PACKET_VERSION};
use zeroize::Zeroizing;

use crate::{Error, Result};

/// An X25519 secret. Neither `Clone` nor `Debug`. `crypto_box::SecretKey`
/// zeroizes itself on drop.
pub struct ChannelKey {
    secret: SecretKey,
}

/// Rejects keys that force a predictable shared secret.
///
/// Multiplying by the cofactor sends exactly the low-order points to zero.
pub fn validate_public_key(key: &[u8; 32]) -> Result<()> {
    let point = MontgomeryPoint(*key);
    if *key == [0; 32] || (point * Scalar::from(8u8)).0 == [0; 32] {
        return Err(Error::WeakPublicKey);
    }
    Ok(())
}

impl ChannelKey {
    /// Generates a key from the operating-system CSPRNG.
    pub fn generate() -> Self {
        Self {
            secret: SecretKey::generate(&mut OsRng),
        }
    }

    /// Restores a key from authenticated storage.
    pub fn from_secret_bytes(secret: &[u8; 32]) -> Result<Self> {
        if secret.iter().all(|byte| *byte == 0) {
            return Err(Error::Crypto);
        }
        Ok(Self {
            secret: SecretKey::from_bytes(*secret),
        })
    }

    /// Secret bytes, for authenticated storage only.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.secret.to_bytes())
    }

    /// The public half.
    pub fn public_key(&self) -> [u8; 32] {
        *self.secret.public_key().as_bytes()
    }

    /// Seals `payload` and its context to `recipient_key`.
    ///
    /// `recipient_key` must come from a pinned, author-signed binding or from a
    /// request authenticated by one, never from an unauthenticated message.
    pub fn seal(
        &self,
        context: &MessageContext,
        payload: &[u8],
        recipient_key: &[u8; 32],
    ) -> Result<SealedPacket> {
        validate_public_key(recipient_key)?;
        // The tag adds 16 bytes.
        if CONTEXT_LEN + payload.len() + 16 > MAX_CIPHERTEXT {
            return Err(Error::Crypto);
        }
        let mut plaintext = Zeroizing::new(Vec::with_capacity(CONTEXT_LEN + payload.len()));
        plaintext.extend_from_slice(&context.to_bytes());
        plaintext.extend_from_slice(payload);
        let cipher = SalsaBox::new(&PublicKey::from(*recipient_key), &self.secret);
        let nonce = SalsaBox::generate_nonce(&mut OsRng);
        let ciphertext = cipher
            .encrypt(&nonce, plaintext.as_slice())
            .map_err(|_| Error::Crypto)?;
        Ok(SealedPacket {
            version: PACKET_VERSION,
            sender_key: self.public_key(),
            recipient_key: *recipient_key,
            nonce: nonce.into(),
            ciphertext,
        })
    }

    /// Opens a packet sealed by `trusted_sender_key`.
    ///
    /// The caller selects `trusted_sender_key` from a verified binding. The
    /// packet's own `sender_key` must match it but is never a source of trust.
    /// The returned context must be compared with the delivery's real metadata.
    pub fn open(
        &self,
        trusted_sender_key: &[u8; 32],
        packet: &SealedPacket,
    ) -> Result<(MessageContext, Zeroizing<Vec<u8>>)> {
        if !packet.structurally_valid() {
            return Err(Error::Crypto);
        }
        if packet.recipient_key != self.public_key() {
            return Err(Error::WrongRecipient);
        }
        if packet.sender_key != *trusted_sender_key {
            return Err(Error::UntrustedSenderKey);
        }
        validate_public_key(trusted_sender_key)?;
        let cipher = SalsaBox::new(&PublicKey::from(*trusted_sender_key), &self.secret);
        let nonce = GenericArray::from_slice(&packet.nonce);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(nonce, packet.ciphertext.as_slice())
                .map_err(|_| Error::Crypto)?,
        );
        let (context, payload) = MessageContext::split_plaintext(&plaintext)?;
        Ok((context, Zeroizing::new(payload.to_vec())))
    }
}
