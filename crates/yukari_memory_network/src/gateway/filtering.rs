//! Filtering behavior (RFC 4787 section 5).

use core::{net::SocketAddr, time::Duration};

/// Which datagrams from outside a gateway lets in to an address it holds
/// state for (RFC 4787 section 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FilteringBehavior {
    /// Any datagram that comes to the address.
    EndpointIndependent,
    /// A datagram from an IP address that the inside endpoint has sent to.
    AddressDependent,
    /// A datagram from an address and port that the inside endpoint has sent
    /// to.
    AddressAndPortDependent,
}

/// An outside endpoint that an inside endpoint has sent to, and when the
/// permit was last used: by a datagram out to it, or by one let in through it
/// where inbound refreshes.
#[derive(Debug, Clone, Copy)]
pub(super) struct Permit {
    pub(super) remote: SocketAddr,
    pub(super) last_active: Duration,
}

impl FilteringBehavior {
    /// Whether a datagram from `remote` is let in, given the permits that
    /// have not expired.
    pub(super) fn admits(self, permits: &[Permit], remote: SocketAddr) -> bool {
        self == Self::EndpointIndependent || permits.iter().any(|p| self.covers(p, remote))
    }

    /// Whether `permit` is what lets a datagram from `remote` in: always
    /// false when filtering does not depend on the remote.
    pub(super) fn covers(self, permit: &Permit, remote: SocketAddr) -> bool {
        match self {
            Self::EndpointIndependent => false,
            Self::AddressDependent => permit.remote.ip() == remote.ip(),
            Self::AddressAndPortDependent => permit.remote == remote,
        }
    }
}
