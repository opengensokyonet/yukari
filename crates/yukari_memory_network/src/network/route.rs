//! Where a datagram goes: what an address in a realm leads to, and what the
//! gateways on the way to an address hold for a socket's datagrams.

use core::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use snafu::ResultExt;

use super::State;
use crate::{
    host::HostId,
    realm::{RealmAddress, RealmId},
    socket::{ExternalAddressError, external_address_error},
};

/// How many realms a datagram, or a look at its way, may pass before it
/// counts as lost.
pub(super) const MAX_HOPS: usize = 32;

/// Where a datagram starts: a host in a realm.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Origin {
    pub(crate) host: HostId,
    pub(crate) realm: RealmId,
}

/// What an address in a realm leads to.
pub(super) enum Target {
    Host(HostId),
    /// A translating gateway, by its index.
    Translating(usize),
    /// A non-translating gateway with the address behind it, by its index.
    Filtering(usize),
}

impl State {
    /// Whether the realm holds `ip`: a host has it, or a gateway outside it
    /// leads to it.
    fn holds(&self, realm: RealmId, ip: IpAddr) -> bool {
        let address = RealmAddress { realm, ip };
        self.hosts.iter().any(|h| h.addresses.contains(&address))
            || self.gateways.iter().any(|g| {
                g.outer == realm
                    && if g.translates() {
                        g.external_ip == ip
                    } else {
                        self.holds(g.inner, ip)
                    }
            })
    }

    pub(super) fn resolve(&self, realm: RealmId, ip: IpAddr) -> Option<Target> {
        let address = RealmAddress { realm, ip };
        if let Some(host) = self
            .hosts
            .iter()
            .position(|h| h.addresses.contains(&address))
        {
            let host = u32::try_from(host).expect("fewer than 2^32 hosts");
            return Some(Target::Host(HostId(host)));
        }
        let translating = self
            .gateways
            .iter()
            .position(|g| g.outer == realm && g.translates() && g.external_ip == ip);
        if let Some(gateway) = translating {
            return Some(Target::Translating(gateway));
        }
        self.gateways
            .iter()
            .position(|g| g.outer == realm && !g.translates() && self.holds(g.inner, ip))
            .map(Target::Filtering)
    }

    /// The gateway that has `realm` as its inside, by its index.
    pub(super) fn uplink_of(&self, realm: RealmId) -> Option<usize> {
        self.gateways.iter().position(|g| g.inner == realm)
    }

    /// The source address that a datagram from `source` to `destination`
    /// would have in the realm where `destination` is found, making or
    /// refreshing what the gateways on the way hold as sending it would, all
    /// at `now`: the datagram is taken to take no time, so the gateways do
    /// not wait for it as they do for a sent datagram. It delivers nothing
    /// and no connection touches it.
    pub(crate) fn probe(
        &mut self,
        origin: Origin,
        now: Duration,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Result<SocketAddr, ExternalAddressError> {
        let mut realm = origin.realm;
        let mut source = source;
        loop {
            if self.resolve(realm, destination.ip()).is_some() {
                return Ok(source);
            }
            let index = self
                .uplink_of(realm)
                .ok_or(ExternalAddressError::ObserverUnreachable {
                    observer: destination,
                })?;
            let gateway = &mut self.gateways[index];
            source = gateway
                .outbound(source, destination, now)
                .context(external_address_error::OutboundSnafu)?;
            realm = gateway.outer;
        }
    }

    /// What `probe` would give, without making or refreshing anything: the
    /// source address of a datagram from `source` to `destination` if every
    /// gateway on the way holds what it needs to send it out as it is, and
    /// until when. `None` when one does not, or when `destination` is
    /// nowhere, or when a gateway would not send it out.
    pub(crate) fn peek(
        &mut self,
        origin: Origin,
        now: Duration,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Option<Mapped> {
        let mut realm = origin.realm;
        let mut source = source;
        let mut valid_until: Option<Duration> = None;
        for _ in 0..MAX_HOPS {
            if self.resolve(realm, destination.ip()).is_some() {
                return Some(Mapped {
                    address: source,
                    valid_until,
                });
            }
            let index = self.uplink_of(realm)?;
            let gateway = &mut self.gateways[index];
            let held = gateway.held_outbound(source, destination, now)?;
            source = held.source;
            valid_until =
                Some(valid_until.map_or(held.valid_until, |until| until.min(held.valid_until)));
            realm = gateway.outer;
        }
        None
    }
}

/// What a socket's datagrams to an observer are held to have as their
/// source, and for how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Mapped {
    /// The source address at the observer.
    pub(crate) address: SocketAddr,
    /// When, on the network's clock since it was made, the first mapping
    /// on the way expires if nothing refreshes it; `None` when no gateway is
    /// on the way.
    pub(crate) valid_until: Option<Duration>,
}

/// What a look at the gateways on the way to an observer finds, as the
/// network is at its time.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Peek {
    /// What the gateways hold, if they hold what a datagram needs.
    pub(crate) mapped: Option<Mapped>,
    /// When the next hop of a datagram on its way happens, which may change
    /// what the gateways hold.
    pub(crate) next_event: Option<Duration>,
}
