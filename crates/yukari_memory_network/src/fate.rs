//! What became of each datagram.

use core::{net::SocketAddr, time::Duration};

/// Why a datagram did not arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DropReason {
    /// No host answers at the destination, or the datagram came to the end
    /// of the network without finding it.
    NoRoute,
    /// A gateway that translates addresses holds no mapping for the
    /// destination port, or could not make one.
    NoMapping,
    /// A gateway's filtering does not let the datagram in.
    Filtered,
    /// The destination is the external address of the gateway that the
    /// datagram came out through, and that gateway does not loop such
    /// datagrams back (RFC 4787 section 6).
    HairpinUnsupported,
    /// The datagram is larger than the path carries.
    PathMtuExceeded,
    /// A connection on the way is down.
    Disconnected,
    /// A connection on the way lost the datagram at random.
    RandomLoss,
}

/// How a datagram ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// The datagram reached the socket at `arrived_at`, with `source_seen`
    /// as its source there.
    Delivered {
        /// The source address the receiver sees.
        source_seen: SocketAddr,
        /// The address the datagram arrived at, in the realm of its host.
        arrived_at: SocketAddr,
    },
    /// The datagram was dropped.
    Dropped(DropReason),
}

/// The record of one datagram: when and from where it was sent, to where,
/// and how it ended.
///
/// The addresses are those the sender used, before any gateway changed
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fate {
    /// When the datagram was sent, on the network's clock since the network
    /// was made.
    pub sent_at: Duration,
    /// The sender's address.
    pub source: SocketAddr,
    /// The destination the sender gave.
    pub destination: SocketAddr,
    /// How the datagram ended.
    pub outcome: Outcome,
}
