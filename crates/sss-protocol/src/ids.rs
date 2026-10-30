use core::fmt;

use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use crate::ProtocolError;

/// Raw length of a Holochain hash: three prefix bytes, 32 digest bytes and four
/// location bytes.
pub const ID_LEN: usize = 39;

macro_rules! id39 {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "ByteBuf", into = "ByteBuf")]
        pub struct $name([u8; ID_LEN]);

        impl $name {
            /// Wraps 39 raw bytes.
            pub fn new(bytes: [u8; ID_LEN]) -> Self {
                Self(bytes)
            }

            /// Wraps a slice, which must hold exactly 39 bytes.
            pub fn from_slice(bytes: &[u8]) -> Result<Self, ProtocolError> {
                bytes
                    .try_into()
                    .map(Self)
                    .map_err(|_| ProtocolError::Malformed("identifier must be 39 bytes"))
            }

            /// The 39 raw bytes.
            pub fn as_bytes(&self) -> &[u8; ID_LEN] {
                &self.0
            }
        }

        impl TryFrom<ByteBuf> for $name {
            type Error = ProtocolError;
            fn try_from(bytes: ByteBuf) -> Result<Self, ProtocolError> {
                Self::from_slice(&bytes)
            }
        }

        impl From<$name> for ByteBuf {
            fn from(id: $name) -> ByteBuf {
                ByteBuf::from(id.0.to_vec())
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}(", stringify!($name))?;
                for byte in &self.0[3..11] {
                    write!(f, "{byte:02x}")?;
                }
                write!(f, "…)")
            }
        }
    };
}

id39!(
    /// A Holochain `AgentPubKey` as raw bytes.
    AgentId
);
id39!(
    /// A Holochain `ActionHash` as raw bytes.
    ActionId
);
