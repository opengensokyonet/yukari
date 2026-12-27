//! What the driver does after it tried to start a pair.

use sakuya_connection_multipath::paths::{ClaimNextAndAddError, claim::OpenPathError};
use yukari_connection::{
    capabilities::{BeginPairAndProbeError, PairedPath},
    quota::QuotaExhaustedError,
};

pub(super) enum PairOutcome<I> {
    Started(PairedPath<I>),
    QuotaBlocked(QuotaExhaustedError),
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
            Err(BeginPairAndProbeError::QuotaExhausted { source }) => Self::QuotaBlocked(source),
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

#[test]
fn quota_outcomes_preserve_the_rejecting_limit_and_measurements() {
    use crate::test_support::{TestInstant, connection_error, target_error};
    use core::time::Duration;
    use yukari_connection::quota::test_util::check_full_target_table;

    let connection = connection_error();
    let target = target_error(Duration::from_secs(9));
    let full = check_full_target_table(Duration::from_secs(1)).unwrap_err();
    assert!(matches!(connection, QuotaExhaustedError::Connection { .. }));
    assert!(matches!(
        target,
        QuotaExhaustedError::UnvalidatedTarget { .. }
    ));
    assert!(matches!(full, QuotaExhaustedError::TargetTableFull { .. }));

    for (source, available, required, seconds) in [
        (connection, 1024, 1536, 5),
        (target, 0, 512, 9),
        (full, 0, 512, 14),
    ] {
        let result = Err(BeginPairAndProbeError::<()>::QuotaExhausted { source });
        let PairOutcome::QuotaBlocked(error) = PairOutcome::<TestInstant>::from(result) else {
            panic!("quota refusal lost: {source:?}");
        };
        assert_eq!(error, source);
        assert_eq!(error.available(), available);
        assert_eq!(error.required(), required);
        assert_eq!(error.retry_after(), Duration::from_secs(seconds));
    }
}
