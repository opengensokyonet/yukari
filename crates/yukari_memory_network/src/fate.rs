//! What became of each datagram.

use core::{net::SocketAddr, time::Duration};

/// Why a datagram did not arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DropCause {
    /// No host answers at the destination, or the datagram came to the end
    /// of the network without finding it. A socket that was dropped, or a
    /// host address that was removed, while the datagram was on its way
    /// counts as no host answering.
    NoRoute,
    /// A gateway that translates addresses holds no mapping for the
    /// destination port.
    NoMapping,
    /// A gateway that translates addresses has no external port left to
    /// make a mapping with.
    PortsExhausted,
    /// A gateway's filtering does not let the datagram in.
    Filtered,
    /// The destination is the external address of the gateway that the
    /// datagram came out through, and that gateway does not loop such
    /// datagrams back (RFC 4787 section 6).
    HairpinUnsupported,
    /// The datagram's payload is larger than a connection on its way
    /// carries ([`Impairment::max_payload`](crate::Impairment::max_payload)).
    MaxPayloadExceeded,
    /// A connection on the way is down.
    Disconnected,
    /// A connection on the way lost the datagram at random.
    RandomLoss,
    /// A forwarder would send on a datagram that forwarders had sent on 16
    /// times in a row already, as forwarders that send to each other would
    /// forever; it does not, and the datagram it would have sent has this
    /// fate.
    ForwardLimitExceeded,
}

/// How a datagram ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DatagramOutcome {
    /// The datagram came to the socket, or the forwarder, at `destination_seen`,
    /// with `source_seen` as its source there. It has this fate at the time
    /// it comes, when the socket that listens at the address then has it in
    /// its queue; a datagram that finds nothing listening has been dropped
    /// ([`DropCause::NoRoute`]) instead.
    Delivered {
        /// The source address the receiver sees.
        source_seen: SocketAddr,
        /// The destination address the receiver sees: the address the
        /// datagram arrived at, in the realm of its host.
        destination_seen: SocketAddr,
    },
    /// The datagram was dropped.
    Dropped(DropCause),
}

/// The record of one datagram: when and from where it was sent, to where,
/// and how it ended. A datagram has one once it ended, which is later than
/// it was sent when connections on its way delay it.
///
/// The addresses are those the sender used, before any gateway changed
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatagramFate {
    /// When the datagram was sent, on the network's clock since the network
    /// was made.
    pub sent_at: Duration,
    /// The sender's address.
    pub source: SocketAddr,
    /// The destination the sender gave.
    pub destination: SocketAddr,
    /// How the datagram ended.
    pub outcome: DatagramOutcome,
}
