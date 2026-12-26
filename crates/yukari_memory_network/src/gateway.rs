//! Gateways: the NATs and firewalls between a realm and the realm outside
//! it.
//!
//! A gateway joins an inside realm to an outside realm of the same IP
//! version, and has an address in the outside one. It either translates
//! addresses as an IPv4 NAT does ([`Translation::Nat44`]) or leaves them
//! alone and only filters ([`Translation::None`]); in both cases it admits a
//! datagram from outside only as its [filtering](FilteringBehavior) allows
//! given what the inside has sent out, and forgets what has been idle too
//! long.

mod filtering;
mod mapping;

use core::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use snafu::{Snafu, ensure};

use self::mapping::{Binding, Table};
pub use self::{
    filtering::FilteringBehavior,
    mapping::{MappingBehavior, PortAssignment},
};
use crate::{
    endpoint_key,
    impairment::AttachmentState,
    random::{Place, SplitMix64},
    realm::{IpVersion, RealmId},
};

/// A gateway of a network.
///
/// It is the index of the gateway in the network that made it, and nothing
/// binds it to that network: an id of one network given to another points at
/// whatever has that index there, and what a call does with it is not
/// defined. The network does not check which network made an id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GatewayId(pub(crate) u32);

/// A gateway is not one of the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(
    display("no gateway {gateway:?} in the network"),
    visibility(pub(crate))
)]
pub struct UnknownGatewayError {
    /// The gateway asked for.
    pub gateway: GatewayId,
}

/// Whether a gateway sends a datagram from an inside endpoint to that
/// endpoint's own outside address when its destination is the gateway's
/// external address (RFC 4787 section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Hairpinning {
    /// It does, with the external address and port of the sender's mapping
    /// as the source.
    Supported,
    /// It drops the datagram.
    Unsupported,
}

/// What refreshes the idle timeout of a mapping (RFC 4787 section 4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MappingRefresh {
    /// A datagram from inside.
    OutboundOnly,
    /// A datagram from inside, or one that comes in and is let through.
    OutboundAndInbound,
}

/// Whether and how a gateway changes addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Translation {
    /// It changes nothing, as a stateful firewall: the inside addresses are
    /// reachable from outside under the gateway's filtering.
    None,
    /// IPv4 network address and port translation to the gateway's external
    /// address.
    Nat44 {
        /// When a mapping is reused (RFC 4787 section 4.1).
        mapping: MappingBehavior,
        /// How the port of a mapping is chosen (RFC 4787 section 4.2).
        port_assignment: PortAssignment,
        /// What happens to a datagram to the gateway's own external address
        /// (RFC 4787 section 6).
        hairpinning: Hairpinning,
    },
}

/// How a gateway behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GatewayBehavior {
    /// Whether it translates addresses.
    pub translation: Translation,
    /// What it lets in from outside.
    pub filtering: FilteringBehavior,
    /// What refreshes a mapping.
    pub refresh: MappingRefresh,
    /// How long a mapping, or the pinhole of a firewall, lasts without being
    /// refreshed.
    pub mapping_timeout: Duration,
    /// How long the note that an inside endpoint sent to an outside
    /// endpoint lasts without being refreshed.
    pub filtering_timeout: Duration,
}

/// A behavior a gateway cannot have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(module(gateway_behavior_error), visibility(pub(crate)))]
pub enum GatewayBehaviorError {
    /// NAT44 is for IPv4 realms.
    #[snafu(display("NAT44 needs IPv4 realms"))]
    Nat44OnIpv6,
    /// A mapping that lasts no time holds nothing.
    #[snafu(display("the mapping timeout is zero"))]
    ZeroMappingTimeout,
    /// A note that lasts no time admits nothing.
    #[snafu(display("the filtering timeout is zero"))]
    ZeroFilteringTimeout,
}

impl GatewayBehavior {
    /// Checks that a gateway between realms of `version` can behave so.
    pub(crate) fn check(&self, version: IpVersion) -> Result<(), GatewayBehaviorError> {
        use gateway_behavior_error::*;
        ensure!(
            version == IpVersion::V4 || self.translation == Translation::None,
            Nat44OnIpv6Snafu
        );
        ensure!(!self.mapping_timeout.is_zero(), ZeroMappingTimeoutSnafu);
        ensure!(!self.filtering_timeout.is_zero(), ZeroFilteringTimeoutSnafu);
        Ok(())
    }
}

/// A datagram that a gateway cannot send out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(module(outbound_error), visibility(pub(crate)))]
pub enum OutboundError {
    /// The destination is the gateway's own external address and the
    /// gateway does not hairpin.
    #[snafu(display("the gateway does not loop datagrams to its own external address back"))]
    HairpinUnsupported,
    /// Every external port is in use.
    #[snafu(display("the gateway has no external port left"))]
    PortsExhausted,
}

/// Why a gateway does not let a datagram in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InboundRefusal {
    NoMapping,
    Filtered,
}

/// What a gateway holds for a datagram it would send out.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HeldOutbound {
    /// The source the datagram has outside.
    pub(crate) source: SocketAddr,
    /// When the mapping expires if nothing refreshes it.
    pub(crate) valid_until: Duration,
}

/// The state of one gateway.
#[derive(Debug, Clone)]
pub(crate) struct GatewayState {
    pub(crate) inner: RealmId,
    pub(crate) outer: RealmId,
    pub(crate) external_ip: IpAddr,
    behavior: GatewayBehavior,
    table: Table,
    pub(crate) uplink: AttachmentState,
}

impl GatewayState {
    pub(crate) fn new(
        seed: u64,
        index: u32,
        inner: RealmId,
        outer: RealmId,
        external_ip: IpAddr,
        behavior: GatewayBehavior,
    ) -> Self {
        let index = u64::from(index);
        Self {
            inner,
            outer,
            external_ip,
            behavior,
            table: Table::new(SplitMix64::for_place(seed, Place::GatewayPorts, index, 0)),
            uplink: AttachmentState::new(SplitMix64::for_place(
                seed,
                Place::GatewayUplink,
                index,
                0,
            )),
        }
    }

    /// Whether the gateway translates addresses, so that its external
    /// address is where datagrams to the inside come in.
    pub(crate) fn translates(&self) -> bool {
        matches!(self.behavior.translation, Translation::Nat44 { .. })
    }

    /// Holds nothing, as after a restart.
    pub(crate) fn clear(&mut self) {
        self.table.clear();
    }

    /// Behaves as `behavior` from now on, holding nothing.
    pub(crate) fn set_behavior(&mut self, behavior: GatewayBehavior) {
        self.behavior = behavior;
        self.table.clear();
    }

    /// Holds a mapping on every external port that a NAT hands out, as one
    /// that was busy for long would.
    #[cfg(test)]
    pub(crate) fn hold_every_external_port(&mut self, now: Duration) {
        let internal = SocketAddr::from(([10, 255, 255, 255], 1));
        for port in 1024..=u16::MAX {
            let binding = Binding::new(internal, mapping::RemoteScope::Any, port, now);
            self.table.insert(binding);
        }
    }

    fn purge(&mut self, now: Duration) {
        self.table.purge(
            now,
            self.behavior.mapping_timeout,
            self.behavior.filtering_timeout,
        );
    }

    /// Lets a datagram from the inside endpoint `source` to `destination`
    /// out at `now`, making or refreshing what the gateway holds for it;
    /// the source it has outside.
    pub(crate) fn outbound(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        now: Duration,
    ) -> Result<SocketAddr, OutboundError> {
        self.purge(now);
        match self.behavior.translation {
            Translation::None => {
                let destination = endpoint_key(destination);
                match self.table.find_by_internal(source) {
                    Some(binding) => binding.touch(destination, now),
                    None => {
                        let mut binding =
                            Binding::new(source, mapping::RemoteScope::Any, source.port(), now);
                        binding.touch(destination, now);
                        self.table.insert(binding);
                    }
                }
                Ok(source)
            }
            Translation::Nat44 {
                mapping,
                port_assignment,
                hairpinning,
            } => {
                use outbound_error::*;
                ensure!(
                    hairpinning == Hairpinning::Supported || destination.ip() != self.external_ip,
                    HairpinUnsupportedSnafu
                );
                let scope = mapping.scope(destination);
                let port = match self.table.find_outbound(source, scope) {
                    Some(binding) => {
                        binding.touch(destination, now);
                        binding.external_port
                    }
                    None => {
                        let port = self.table.allocate(port_assignment, source);
                        let port = port.ok_or(OutboundError::PortsExhausted)?;
                        let mut binding = Binding::new(source, scope, port, now);
                        binding.touch(destination, now);
                        self.table.insert(binding);
                        port
                    }
                };
                Ok(SocketAddr::new(self.external_ip, port))
            }
        }
    }

    /// What `outbound` would give if it made nothing new: the source a
    /// datagram from the inside endpoint `source` to `destination` has
    /// outside, when the gateway holds the mapping, or for a firewall the
    /// pinhole, that it would use, and when that expires if nothing
    /// refreshes it. `None` when it holds none, or would not send the
    /// datagram out.
    pub(crate) fn held_outbound(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        now: Duration,
    ) -> Option<HeldOutbound> {
        self.purge(now);
        let timeout = self.behavior.mapping_timeout;
        let (address, last_active) = match self.behavior.translation {
            Translation::None => (source, self.table.find_by_internal(source)?.last_active),
            Translation::Nat44 {
                mapping,
                hairpinning,
                ..
            } => {
                if hairpinning == Hairpinning::Unsupported && destination.ip() == self.external_ip {
                    return None;
                }
                let binding = self
                    .table
                    .find_outbound(source, mapping.scope(destination))?;
                (
                    SocketAddr::new(self.external_ip, binding.external_port),
                    binding.last_active,
                )
            }
        };
        Some(HeldOutbound {
            source: address,
            valid_until: last_active.saturating_add(timeout),
        })
    }

    /// Lets a datagram from the outside endpoint `source` to `destination`
    /// in at `now`, if it is let in: the destination it has inside. For a
    /// translating gateway `destination` is an external address and port;
    /// for the other it is the inside endpoint.
    pub(crate) fn inbound(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        now: Duration,
    ) -> Result<SocketAddr, InboundRefusal> {
        self.purge(now);
        let (binding, missing) = match self.behavior.translation {
            Translation::None => (
                self.table.find_by_internal(endpoint_key(destination)),
                InboundRefusal::Filtered,
            ),
            Translation::Nat44 { .. } => (
                self.table.find_by_external_port(destination.port()),
                InboundRefusal::NoMapping,
            ),
        };
        let binding = binding.ok_or(missing)?;
        if !self.behavior.filtering.admits(&binding.permits, source) {
            return Err(InboundRefusal::Filtered);
        }
        if self.behavior.refresh == MappingRefresh::OutboundAndInbound {
            binding.refresh(self.behavior.filtering, source, now);
        }
        Ok(match self.behavior.translation {
            Translation::None => destination,
            Translation::Nat44 { .. } => binding.internal,
        })
    }
}
