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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortAllocation {
    /// The inside endpoint's own port when it is free. When it is not, a
    /// port from the same range, as RFC 4787 section 4.2.1 requirement 3
    /// asks: for an inside port from 1024 on, as [`Sequential`] gives; for a
    /// lower one, the next free port after it from 1 to 1023, wrapping
    /// round.
    ///
    /// [`Sequential`]: Self::Sequential
    Preserving,
    /// The next free port from 1024 on, after the last one given, wrapping
    /// round.
    Sequential,
    /// A port drawn at random from 1024 to 65535, the next free one after it
    /// when it is taken.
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

const FIRST_ALLOCATED_PORT: u16 = 1024;
const ALLOCATED_PORTS: u32 = 65_536 - FIRST_ALLOCATED_PORT as u32;
/// The system ports, a range of their own for a port that keeps its range
/// when it is taken.
const SYSTEM_PORTS: core::ops::RangeInclusive<u16> = 1..=1023;

/// What a gateway holds, and where its port allocation stands.
#[derive(Debug, Clone)]
pub(super) struct Table {
    bindings: Vec<Binding>,
    next_sequential: u16,
    random: SplitMix64,
}

fn alive(last: Duration, timeout: Duration, now: Duration) -> bool {
    now < last.saturating_add(timeout)
}

impl Table {
    pub(super) fn new(random: SplitMix64) -> Self {
        Self {
            bindings: Vec::new(),
            next_sequential: FIRST_ALLOCATED_PORT,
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

    /// The first free allocated port at or after `start`, wrapping round.
    fn first_free_from(&self, start: u16) -> Option<u16> {
        let offset = u32::from(start.max(FIRST_ALLOCATED_PORT)) - u32::from(FIRST_ALLOCATED_PORT);
        (0..ALLOCATED_PORTS)
            .map(|step| {
                let port = u32::from(FIRST_ALLOCATED_PORT) + (offset + step) % ALLOCATED_PORTS;
                u16::try_from(port).expect("an allocated port is below 65536")
            })
            .find(|&port| !self.in_use(port))
    }

    /// The first free system port after `after`, wrapping round; `after` is
    /// below 1024.
    fn free_system_port_after(&self, after: u16) -> Option<u16> {
        let (first, last) = (*SYSTEM_PORTS.start(), *SYSTEM_PORTS.end());
        (after + 1..=last)
            .chain(first..=after)
            .find(|&port| !self.in_use(port))
    }

    /// The next free port after the last one given by sequence.
    fn allocate_sequential(&mut self) -> Option<u16> {
        let port = self.first_free_from(self.next_sequential)?;
        self.next_sequential = port.checked_add(1).unwrap_or(FIRST_ALLOCATED_PORT);
        Some(port)
    }

    /// A free external port for a new mapping of `internal`, `None` when
    /// there is none.
    pub(super) fn allocate(
        &mut self,
        allocation: PortAllocation,
        internal: SocketAddr,
    ) -> Option<u16> {
        match allocation {
            PortAllocation::Preserving if !self.in_use(internal.port()) => Some(internal.port()),
            PortAllocation::Preserving if internal.port() < FIRST_ALLOCATED_PORT => {
                self.free_system_port_after(internal.port())
            }
            PortAllocation::Preserving | PortAllocation::Sequential => self.allocate_sequential(),
            PortAllocation::Random => {
                let drawn =
                    u64::from(FIRST_ALLOCATED_PORT) + self.random.below(u64::from(ALLOCATED_PORTS));
                self.first_free_from(u16::try_from(drawn).expect("a drawn port is below 65536"))
            }
        }
    }
}
