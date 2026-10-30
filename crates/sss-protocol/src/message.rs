use crate::codec::{put_blob, Reader};
use crate::{ActionId, AgentId, ProtocolError, ID_LEN, MAX_CIPHERTEXT, PROTOCOL_VERSION};

const CONTEXT_MAGIC: &[u8; 8] = b"HSSSMSG1";
/// Encoded length of a [`MessageContext`].
pub const CONTEXT_LEN: usize = 8 + 2 + 1 + 32 + 8 + 8 + 32 + ID_LEN + ID_LEN;

/// Protocol step carried by a sealed message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum MessageKind {
    /// Owner to guardian: proposes a manifest.
    Invite = 1,
    /// Guardian to owner: accepts a manifest digest.
    Accept = 2,
    /// Guardian to owner: declines a manifest digest.
    Decline = 3,
    /// Owner to guardian: delivers a share.
    ShareDelivery = 4,
    /// Guardian to owner: confirms the share was persisted.
    ShareAck = 5,
    /// Requester to guardian: asks for a share.
    RecoveryRequest = 6,
    /// Guardian to requester: releases a share to the request's destination key.
    RecoveryResponse = 7,
    /// Guardian to requester: refuses a request.
    RecoveryDecline = 8,
}

impl MessageKind {
    fn from_u8(value: u8) -> Result<Self, ProtocolError> {
        Ok(match value {
            1 => Self::Invite,
            2 => Self::Accept,
            3 => Self::Decline,
            4 => Self::ShareDelivery,
            5 => Self::ShareAck,
            6 => Self::RecoveryRequest,
            7 => Self::RecoveryResponse,
            8 => Self::RecoveryDecline,
            _ => return Err(ProtocolError::Malformed("unknown message kind")),
        })
    }
}

/// Everything a message is bound to.
///
/// XSalsa20Poly1305 as used by `crypto_box` has no associated data, so this is
/// encrypted as a prefix of the plaintext and compared after decryption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageContext {
    /// Protocol version.
    pub protocol_version: u16,
    /// Protocol step.
    pub kind: MessageKind,
    /// Recovery plan.
    pub plan_id: [u8; 32],
    /// Share epoch.
    pub epoch: u64,
    /// Sender's per-recipient counter, starting at 1.
    pub sequence: u64,
    /// Recovery request, or zero for enrolment messages.
    pub request_id: [u8; 32],
    /// Sending agent.
    pub sender: AgentId,
    /// Receiving agent.
    pub recipient: AgentId,
}

impl MessageContext {
    /// Fixed-length canonical encoding.
    pub fn to_bytes(&self) -> [u8; CONTEXT_LEN] {
        let mut out = Vec::with_capacity(CONTEXT_LEN);
        out.extend_from_slice(CONTEXT_MAGIC);
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        out.push(self.kind as u8);
        out.extend_from_slice(&self.plan_id);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(self.sender.as_bytes());
        out.extend_from_slice(self.recipient.as_bytes());
        let mut fixed = [0u8; CONTEXT_LEN];
        fixed.copy_from_slice(&out);
        fixed
    }

    /// Splits decrypted plaintext into its context and payload.
    pub fn split_plaintext(plaintext: &[u8]) -> Result<(Self, &[u8]), ProtocolError> {
        if plaintext.len() < CONTEXT_LEN {
            return Err(ProtocolError::Malformed("message shorter than its context"));
        }
        let (head, payload) = plaintext.split_at(CONTEXT_LEN);
        let mut reader = Reader::new(head);
        if reader.take(CONTEXT_MAGIC.len())? != CONTEXT_MAGIC {
            return Err(ProtocolError::Malformed("context magic"));
        }
        let protocol_version = reader.u16()?;
        if protocol_version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let context = Self {
            protocol_version,
            kind: MessageKind::from_u8(reader.u8()?)?,
            plan_id: reader.array()?,
            epoch: reader.u64()?,
            sequence: reader.u64()?,
            request_id: reader.array()?,
            sender: AgentId::new(reader.array()?),
            recipient: AgentId::new(reader.array()?),
        };
        reader.finish()?;
        Ok((context, payload))
    }
}

/// A share delivery, as slices of a decrypted buffer.
#[derive(Clone, Copy)]
pub struct ShareDeliveryBody<'a> {
    /// Encoded manifest.
    pub manifest: &'a [u8],
    /// Encoded `sss_core::RecoveryPlan`.
    pub plan: &'a [u8],
    /// Encoded `sss_core::SecretShare`. Secret.
    pub share: &'a [u8],
}

impl core::fmt::Debug for ShareDeliveryBody<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ShareDeliveryBody(<redacted>)")
    }
}

impl<'a> ShareDeliveryBody<'a> {
    /// Encodes into `out`, which the caller owns and must zeroize.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        put_blob(out, self.manifest);
        put_blob(out, self.plan);
        put_blob(out, self.share);
    }

    /// Length of the encoding, so `out` can be reserved up front and the secret
    /// is not left behind by a reallocation.
    pub fn encoded_len(&self) -> usize {
        12 + self.manifest.len() + self.plan.len() + self.share.len()
    }

    /// Decodes, borrowing from `bytes`.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, ProtocolError> {
        if bytes.len() > MAX_CIPHERTEXT {
            return Err(ProtocolError::Malformed("share delivery too large"));
        }
        let mut reader = Reader::new(bytes);
        let body = Self {
            manifest: reader.blob()?,
            plan: reader.blob()?,
            share: reader.blob()?,
        };
        reader.finish()?;
        Ok(body)
    }
}

/// Public parameters of a recovery request.
///
/// The whole structure travels inside a packet sealed by the requester's static
/// key, so `destination_key` cannot be replaced by anyone without that key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryRequestBody {
    /// Fresh X25519 key that shares must be sealed to.
    pub destination_key: [u8; 32],
    /// Digest of the `sss_core::RecoveryPlan` being recovered.
    pub plan_digest: [u8; 32],
    /// Requester's key binding action.
    pub requester_binding: ActionId,
    /// When the request was created, in milliseconds since the Unix epoch.
    pub issued_at_ms: u64,
    /// When the request lapses.
    pub expires_at_ms: u64,
}

impl RecoveryRequestBody {
    const LEN: usize = 32 + 32 + ID_LEN + 8 + 8;

    /// Fixed-length canonical encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        out.extend_from_slice(&self.destination_key);
        out.extend_from_slice(&self.plan_digest);
        out.extend_from_slice(self.requester_binding.as_bytes());
        out.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        out.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        out
    }

    /// Decodes a request body.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut reader = Reader::new(bytes);
        let body = Self {
            destination_key: reader.array()?,
            plan_digest: reader.array()?,
            requester_binding: ActionId::new(reader.array()?),
            issued_at_ms: reader.u64()?,
            expires_at_ms: reader.u64()?,
        };
        reader.finish()?;
        Ok(body)
    }
}

/// Decodes the 32-byte digest carried by accept, decline and acknowledgement bodies.
pub fn decode_digest(bytes: &[u8]) -> Result<[u8; 32], ProtocolError> {
    bytes
        .try_into()
        .map_err(|_| ProtocolError::Malformed("digest must be 32 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> MessageContext {
        MessageContext {
            protocol_version: PROTOCOL_VERSION,
            kind: MessageKind::RecoveryResponse,
            plan_id: [1; 32],
            epoch: 2,
            sequence: 3,
            request_id: [4; 32],
            sender: AgentId::new([5; ID_LEN]),
            recipient: AgentId::new([6; ID_LEN]),
        }
    }

    #[test]
    fn context_round_trips_and_payload_is_preserved() {
        let mut plaintext = context().to_bytes().to_vec();
        plaintext.extend_from_slice(b"payload");
        let (decoded, payload) = MessageContext::split_plaintext(&plaintext).unwrap();
        assert_eq!(decoded, context());
        assert_eq!(payload, b"payload");
    }

    #[test]
    fn context_rejects_bad_version_magic_kind_and_short_input() {
        let good = context().to_bytes();
        assert!(MessageContext::split_plaintext(&good[..CONTEXT_LEN - 1]).is_err());
        let mut magic = good;
        magic[0] ^= 1;
        assert!(MessageContext::split_plaintext(&magic).is_err());
        let mut version = good;
        version[9] = 2;
        assert_eq!(
            MessageContext::split_plaintext(&version).unwrap_err(),
            ProtocolError::UnsupportedVersion
        );
        let mut kind = good;
        kind[10] = 0;
        assert!(MessageContext::split_plaintext(&kind).is_err());
    }

    #[test]
    fn share_delivery_round_trips_and_rejects_trailing_bytes() {
        let body = ShareDeliveryBody {
            manifest: b"m",
            plan: b"pp",
            share: b"sss",
        };
        let mut bytes = Vec::with_capacity(body.encoded_len());
        body.encode_into(&mut bytes);
        assert_eq!(bytes.len(), body.encoded_len());
        let decoded = ShareDeliveryBody::decode(&bytes).unwrap();
        assert_eq!(decoded.manifest, b"m");
        assert_eq!(decoded.plan, b"pp");
        assert_eq!(decoded.share, b"sss");
        bytes.push(0);
        assert!(ShareDeliveryBody::decode(&bytes).is_err());
    }

    #[test]
    fn share_delivery_debug_is_redacted() {
        let body = ShareDeliveryBody {
            manifest: b"m",
            plan: b"p",
            share: b"SECRET",
        };
        assert!(!format!("{body:?}").contains("83"));
    }

    #[test]
    fn request_body_round_trips() {
        let body = RecoveryRequestBody {
            destination_key: [1; 32],
            plan_digest: [2; 32],
            requester_binding: ActionId::new([3; ID_LEN]),
            issued_at_ms: 4,
            expires_at_ms: 5,
        };
        assert_eq!(
            RecoveryRequestBody::from_bytes(&body.to_bytes()).unwrap(),
            body
        );
        assert!(RecoveryRequestBody::from_bytes(&body.to_bytes()[1..]).is_err());
    }
}
