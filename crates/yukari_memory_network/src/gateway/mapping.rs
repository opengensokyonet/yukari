//! Mapping behavior and port allocation (RFC 4787 sections 4.1 and 4.2),
//! and the table of what a gateway holds.

use core::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use super::filtering::{FilteringBehavior, Permit};
use crate::random::SplitMix64;

/// When a gateway reuses one external port for several destinations
/// (RFC 4787 section 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MappingBehavior {
    /// One mapping for an inside endpoint, whatever it sends to.
    EndpointIndependent,
    /// One mapping for each IP address the inside endpoint sends to.
    AddressDependent,
    /// One mapping for each address and port the inside endpoint sends to.
    AddressAndPortDependent,
}

/// How a gateway picks the external port of a new mapping (RFC 4787
/// section 4.2).
///
/// Every kind keeps the range of the inside port, as RFC 4787 section 4.2.1
/// requirement 3 asks: for an inside port below 1024 the external port is
/// from 1 to 1023, and for one from 1024 on it is from 1024 to 65535.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortAssignment {
    /// The inside endpoint's own port when it is free. When it is not, a
    /// port from the same range: for an inside port from 1024 on, as
    /// [`Sequential`] gives; for a lower one, the next free port after it
    /// from 1 to 1023, wrapping round.
    ///
    /// [`Sequential`]: Self::Sequential
    Preserving,
    /// The next free port of the range of the inside port after the last
    /// one given from that range, wrapping round: from 1024 on, counting up
    /// from 1024, for an inside port from 1024 on, and from 1 to 1023,
    /// counting up from 1, for a lower one. Each range has its own count.
    Sequential,
    /// A port drawn at random from the range of the inside port, 1 to 1023
    /// or 1024 to 65535, the next free one after it when it is taken,
    /// wrapping round in the range.
    Random,
}

/// What a mapping is for, besides its inside endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RemoteScope {
    Any,
    Address(IpAddr),
    Endpoint(SocketAddr),
}

impl MappingBehavior {
    pub(super) fn scope(self, remote: SocketAddr) -> RemoteScope {
        match self {
            Self::EndpointIndependent => RemoteScope::Any,
            Self::AddressDependent => RemoteScope::Address(remote.ip()),
            Self::AddressAndPortDependent => RemoteScope::Endpoint(remote),
        }
    }
}

/// A mapping of a NAT, or a pinhole of a firewall (whose external port is
/// the inside port).
#[derive(Debug, Clone)]
pub(super) struct Binding {
    pub(super) internal: SocketAddr,
    pub(super) scope: RemoteScope,
    pub(super) external_port: u16,
    pub(super) last_active: Duration,
    pub(super) permits: Vec<Permit>,
}

impl Binding {
    pub(super) fn new(
        internal: SocketAddr,
        scope: RemoteScope,
        external_port: u16,
        now: Duration,
    ) -> Self {
        Self {
            internal,
            scope,
            external_port,
            last_active: now,
            permits: Vec::new(),
        }
    }

    /// Notes a datagram from `remote` let in at `now`: the mapping and the
    /// permits that let it in live on, and no outside endpoint gains a permit
    /// by it.
    pub(super) fn refresh(
        &mut self,
        filtering: FilteringBehavior,
        remote: SocketAddr,
        now: Duration,
    ) {
        self.last_active = self.last_active.max(now);
        for permit in &mut self.permits {
            if filtering.covers(permit, remote) {
                permit.last_active = permit.last_active.max(now);
            }
        }
    }

    /// Notes activity at `now`, and that the inside endpoint has sent to
    /// `remote`.
    pub(super) fn touch(&mut self, remote: SocketAddr, now: Duration) {
        self.last_active = self.last_active.max(now);
        match self.permits.iter_mut().find(|p| p.remote == remote) {
            Some(permit) => permit.last_active = permit.last_active.max(now),
            None => self.permits.push(Permit {
                remote,
                last_active: now,
            }),
        }
    }
}

/// A range of external ports, the one an external port is kept to when it
/// is allocated for an inside port of the range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortRange {
    /// The system ports, 1 to 1023.
    System,
    /// The other ports, 1024 to 65535.
    Other,
}

impl PortRange {
    fn of(port: u16) -> Self {
        if port < 1024 {
            Self::System
        } else {
            Self::Other
        }
    }

    fn first(self) -> u16 {
        match self {
            Self::System => 1,
            Self::Other => 1024,
        }
    }

    fn last(self) -> u16 {
        match self {
            Self::System => 1023,
            Self::Other => u16::MAX,
        }
    }

    fn len(self) -> u32 {
        u32::from(self.last()) - u32::from(self.first()) + 1
    }
}

/// What a gateway holds, and where its port allocation stands.
#[derive(Debug, Clone)]
pub(super) struct Table {
    bindings: Vec<Binding>,
    /// The next port that sequential allocation tries, in the system ports.
    next_system: u16,
    /// The same, in the other ports.
    next_other: u16,
    random: SplitMix64,
}

fn alive(last: Duration, timeout: Duration, now: Duration) -> bool {
    now < last.saturating_add(timeout)
}

impl Table {
    pub(super) fn new(random: SplitMix64) -> Self {
        Self {
            bindings: Vec::new(),
            next_system: PortRange::System.first(),
            next_other: PortRange::Other.first(),
            random,
        }
    }

    pub(super) fn clear(&mut self) {
        self.bindings.clear();
    }

    /// Drops what has been idle for its timeout.
    pub(super) fn purge(&mut self, now: Duration, mapping: Duration, filtering: Duration) {
        self.bindings.retain(|b| alive(b.last_active, mapping, now));
        for binding in &mut self.bindings {
            binding
                .permits
                .retain(|p| alive(p.last_active, filtering, now));
        }
    }

    pub(super) fn find_outbound(
        &mut self,
        internal: SocketAddr,
        scope: RemoteScope,
    ) -> Option<&mut Binding> {
        self.bindings
            .iter_mut()
            .find(|b| b.internal == internal && b.scope == scope)
    }

    pub(super) fn find_by_external_port(&mut self, port: u16) -> Option<&mut Binding> {
        self.bindings.iter_mut().find(|b| b.external_port == port)
    }

    pub(super) fn find_by_internal(&mut self, internal: SocketAddr) -> Option<&mut Binding> {
        self.bindings.iter_mut().find(|b| b.internal == internal)
    }

    pub(super) fn insert(&mut self, binding: Binding) {
        self.bindings.push(binding);
    }

    fn in_use(&self, port: u16) -> bool {
        self.bindings.iter().any(|b| b.external_port == port)
    }

    /// The first free port of `range` at or after `start`, wrapping round
    /// in the range.
    fn first_free_from(&self, range: PortRange, start: u16) -> Option<u16> {
        let first = u32::from(range.first());
        let offset = u32::from(start.clamp(range.first(), range.last())) - first;
        (0..range.len())
            .map(|step| {
                let port = first + (offset + step) % range.len();
                u16::try_from(port).expect("a port of a range is below 65536")
            })
            .find(|&port| !self.in_use(port))
    }

    /// The first free system port after `after`, wrapping round; `after` is
    /// below 1024.
    fn free_system_port_after(&self, after: u16) -> Option<u16> {
        let range = PortRange::System;
        (after + 1..=range.last())
            .chain(range.first()..=after)
            .find(|&port| !self.in_use(port))
    }

    /// The next free port of `range` after the last one given by sequence
    /// from it.
    fn allocate_sequential(&mut self, range: PortRange) -> Option<u16> {
        let next = match range {
            PortRange::System => self.next_system,
            PortRange::Other => self.next_other,
        };
        let port = self.first_free_from(range, next)?;
        let after = if port == range.last() {
            range.first()
        } else {
            port + 1
        };
        match range {
            PortRange::System => self.next_system = after,
            PortRange::Other => self.next_other = after,
        }
        Some(port)
    }

    /// A free external port for a new mapping of `internal`, `None` when
    /// there is none.
    pub(super) fn allocate(
        &mut self,
        allocation: PortAssignment,
        internal: SocketAddr,
    ) -> Option<u16> {
        let range = PortRange::of(internal.port());
        match allocation {
            PortAssignment::Preserving if !self.in_use(internal.port()) => Some(internal.port()),
            PortAssignment::Preserving if range == PortRange::System => {
                self.free_system_port_after(internal.port())
            }
            PortAssignment::Preserving | PortAssignment::Sequential => {
                self.allocate_sequential(range)
            }
            PortAssignment::Random => {
                let drawn = u64::from(range.first()) + self.random.below(u64::from(range.len()));
                self.first_free_from(
                    range,
                    u16::try_from(drawn).expect("a drawn port is below 65536"),
                )
            }
        }
    }
}
