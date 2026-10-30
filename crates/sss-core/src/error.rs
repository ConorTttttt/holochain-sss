use std::fmt;

/// Errors from sharing and reconstruction. No variant carries secret material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SssError {
    /// Threshold is below 2 or above the share count.
    InvalidThreshold,
    /// Share count is zero or above [`crate::MAX_SHARES`].
    InvalidShareCount,
    /// Secret is not a 32-byte key, or is all zeros.
    InvalidSecret,
    /// Plan parameters or encoding are invalid.
    InvalidPlan(&'static str),
    /// Fewer valid shares than the plan's threshold.
    InsufficientShares {
        /// Number of shares supplied.
        have: usize,
        /// The plan's threshold.
        need: usize,
    },
    /// Two shares carry the same index.
    DuplicateShare {
        /// The repeated index.
        share_index: u16,
    },
    /// Share encoding is invalid.
    MalformedShare,
    /// Share belongs to a different plan.
    IncorrectRecoveryPlan,
    /// Share belongs to a different epoch.
    IncorrectEpoch,
    /// Format version or algorithm is not supported.
    UnsupportedVersion,
    /// A share does not match its commitment in the plan.
    ShareAuthenticationFailed {
        /// The index of the rejected share.
        share_index: u16,
    },
    /// The reconstructed key does not match the plan's verifier.
    AuthenticationFailed,
    /// The underlying library failed.
    ReconstructionFailed,
}

impl fmt::Display for SssError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidThreshold => write!(f, "threshold must be between 2 and the share count"),
            Self::InvalidShareCount => write!(f, "share count must be between 2 and 255"),
            Self::InvalidSecret => write!(f, "secret must be a nonzero 32-byte key"),
            Self::InvalidPlan(reason) => write!(f, "invalid recovery plan: {reason}"),
            Self::InsufficientShares { have, need } => {
                write!(f, "{have} valid shares supplied, {need} required")
            }
            Self::DuplicateShare { share_index } => write!(f, "duplicate share {share_index}"),
            Self::MalformedShare => write!(f, "malformed share"),
            Self::IncorrectRecoveryPlan => write!(f, "share belongs to a different recovery plan"),
            Self::IncorrectEpoch => write!(f, "share belongs to a different epoch"),
            Self::UnsupportedVersion => write!(f, "unsupported format version or algorithm"),
            Self::ShareAuthenticationFailed { share_index } => {
                write!(f, "share {share_index} does not match its commitment")
            }
            Self::AuthenticationFailed => write!(f, "reconstructed key failed authentication"),
            Self::ReconstructionFailed => write!(f, "reconstruction failed"),
        }
    }
}

impl std::error::Error for SssError {}
