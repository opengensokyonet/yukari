//! A network in memory with NAT and firewall gateways, for tests: it is not
//! for production use.
//!
//! The network is a set of [realms](RealmId), each with one [IP
//! version](IpVersion). A [gateway](GatewayBehavior) joins an inside realm to
//! an outside one and either translates addresses as an IPv4 NAT does or
//! only filters, as a stateful firewall; gateways nest, so a host can be
//! behind a carrier-grade NAT behind a home router. A host has an address
//! in each realm it is in, and its [sockets](Socket) send datagrams that
//! cross realms through the gateways between them. A [forwarder](Forwarder)
//! on a host passes datagrams between two sides.
//!
//! The behaviors follow RFC 4787 (UDP through NATs: mapping, port
//! allocation, refresh, filtering and hairpinning) and, for a firewall that
//! does not translate, RFC 6092 (an inbound datagram needs a datagram out
//! first).
//!
//! The network runs on the clock it is made with (any
//! [`MonotonicClock`](nitori_clock::MonotonicClock)), and a datagram goes on
//! hop by hop in time with it: it is received once the delays of the
//! connections it crossed have passed, and what a gateway or a
//! [forwarder](Forwarder) holds, and what a connection does to it, changes
//! when the datagram gets there, so that a hole that a datagram makes in a
//! NAT is not there before that datagram is. A gateway is at the inside end
//! of its connection to the outside realm, so a datagram going out makes or
//! refreshes what the gateway holds before that connection can delay or drop
//! it. Gateways forget by that clock
//! what has been idle. A datagram has its [fate](DatagramFate) when it ends, not when
//! it is sent. All randomness follows from the seed, so that, with tokio's
//! time paused on a current-thread runtime, a run that does the same things
//! meets the same fates.
//!
//! A socket becomes a [link binding](SocketLinkBinding) of `sakuya_link`
//! with [`Socket::into_link_binding`]: a [link](SocketLink) for each peer
//! address, taken as peers appear or set up on request. A
//! [`SocketExternalAddressSource`] reports the external address of such a
//! socket toward an observer, and when it no longer holds, as the gateways
//! on the way hold it.
//!
//! Each socket link reports [`SOCKET_LINK_MAX_DATAGRAM_SIZE`] for its
//! local send limit. Ending the binding releases the port immediately
//! and stops its links and address sources. A datagram still in flight
//! goes to the listener present at arrival, if any.
//!
//! Connections between hosts and realms and between gateways and their
//! outside realm have an [`Impairment`] and can go down; see
//! [`Network::set_impairment`] and [`Network::set_connected`].

use core::net::SocketAddr;

mod external_address;
mod fate;
mod forwarder;
mod gateway;
mod host;
mod impairment;
mod network;
mod random;
mod realm;
mod socket;
mod socket_link;
mod wait;

pub use self::{
    external_address::{
        ExternalAddressWatchError, NextExternalAddressChange, SocketExternalAddressSource,
    },
    fate::{DatagramFate, DatagramOutcome, DropCause},
    forwarder::{FORWARDER_REGISTRATION_PAYLOAD, Forwarder},
    gateway::{
        FilteringBehavior, GatewayBehavior, GatewayBehaviorError, GatewayId, Hairpinning,
        MappingBehavior, MappingRefresh, OutboundError, PortAssignment, Translation,
        UnknownGatewayError,
    },
    host::{AddHostAddressError, HostId, RemoveHostAddressError, UnknownHostError},
    impairment::{
        Attachment, AttachmentError, Impairment, Probability, ProbabilityError, RandomLoss,
    },
    network::{AddGatewayError, Network, SetGatewayBehaviorError},
    realm::{AddressVersionMismatchError, IpVersion, RealmAddress, RealmId, UnknownRealmError},
    socket::{
        AddressRemovedError, BindError, Datagram, ExternalAddressError, RecvError, SendError,
        Socket,
    },
    socket_link::{
        BindingEndedError, SOCKET_LINK_ACCEPT_BACKLOG, SOCKET_LINK_MAX_DATAGRAM_SIZE, SocketLink,
        SocketLinkAccept, SocketLinkBinding, SocketLinkConnectError, SocketLinkEnded,
        SocketLinkRecv, SocketLinkSendError,
    },
};

/// Ignore per-datagram IPv6 flow information when identifying an endpoint.
/// Keep the scope ID when matching addresses.
fn endpoint_key(mut address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = &mut address {
        v6.set_flowinfo(0);
    }
    address
}
