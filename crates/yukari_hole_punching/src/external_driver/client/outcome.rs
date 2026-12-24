//! What the driver does after it tried to start a pair.

use core::time::Duration;

use sakuya_connection_multipath::paths::{ClaimNextAndAddError, claim::OpenPathError};
use yukari_connection::capabilities::{BeginPairAndProbeError, PairedPath};

pub(super) enum PairOutcome<I> {
    Started(PairedPath<I>),
    QuotaBlocked(Duration),
    Blocked,
    Skipped,
    /// The peer forbids additional paths to this address for as long as the
    /// connection lives.
    HandshakeAddressForbidden,
    /// Only the initial path can use this address from this local end, until
    /// it has migrated there, moved to another local end or ended.
    MigrationRequired,
    Failed,
    Closed,
}

impl<I, C> From<Result<PairedPath<I>, BeginPairAndProbeError<C>>> for PairOutcome<I> {
    fn from(result: Result<PairedPath<I>, BeginPairAndProbeError<C>>) -> Self {
        match result {
            Ok(path) => Self::Started(path),
            Err(BeginPairAndProbeError::NotEnabled) => Self::Closed,
            Err(BeginPairAndProbeError::QuotaExhausted { source }) => {
                Self::QuotaBlocked(source.retry_after())
            }
            Err(BeginPairAndProbeError::ClaimAndAdd { source }) => match source {
                ClaimNextAndAddError::ConnectionClosed { .. }
                | ClaimNextAndAddError::Claim {
                    source: OpenPathError::NotNegotiated { .. },
                } => Self::Closed,
                ClaimNextAndAddError::Claim {
                    source: OpenPathError::Blocked { .. },
                } => Self::Blocked,
                ClaimNextAndAddError::HandshakeAddressForbidden { .. } => {
                    Self::HandshakeAddressForbidden
                }
                ClaimNextAndAddError::PreferredAddressRequiresMigration { .. } => {
                    Self::MigrationRequired
                }
                ClaimNextAndAddError::Claim {
                    source: OpenPathError::ConnectionIdsExhausted { .. },
                }
                | ClaimNextAndAddError::AddLink { .. } => Self::Failed,
            },
            Err(
                BeginPairAndProbeError::CandidateNotFound { .. }
                | BeginPairAndProbeError::CandidateMismatch { .. }
                | BeginPairAndProbeError::CandidateWithdrawnBlocked { .. }
                | BeginPairAndProbeError::AddressFiltered { .. },
            ) => Self::Skipped,
            Err(BeginPairAndProbeError::LinkPeerMismatch { .. }) => Self::Failed,
        }
    }
}
