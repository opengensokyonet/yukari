//! How a datagram travels: out of its realm through gateways, across
//! realms, and in through gateways to a socket.
//!
//! A datagram is looked for in the realm it is in: a host with the
//! destination address gets it; a translating gateway whose external address
//! it is lets it in, and so does a non-translating gateway with the address
//! somewhere behind it. Otherwise the datagram goes out through the gateway
//! that has the realm as its inside, and the search goes on in the realm
//! outside; none of that realm, none gets it.

use core::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use bytes::Bytes;
use std::collections::VecDeque;

use super::{PortOwner, State};
use crate::{
    fate::{DropReason, Fate, Outcome},
    gateway::{InboundRefusal, OutboundError},
    host::HostId,
    realm::{RealmAddress, RealmId},
    socket::{Datagram, ExternalAddressError},
};

/// How many realms a datagram may pass before it counts as lost.
const MAX_HOPS: usize = 32;

impl From<InboundRefusal> for DropReason {
    fn from(refusal: InboundRefusal) -> Self {
        match refusal {
            InboundRefusal::NoMapping => Self::NoMapping,
            InboundRefusal::Filtered => Self::Filtered,
        }
    }
}

impl From<OutboundError> for DropReason {
    fn from(error: OutboundError) -> Self {
        match error {
            OutboundError::HairpinUnsupported => Self::HairpinUnsupported,
            OutboundError::PortsExhausted => Self::NoMapping,
        }
    }
}

/// Where a datagram starts: a host in a realm.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Origin {
    pub(crate) host: HostId,
    pub(crate) realm: RealmId,
}

/// A datagram on its way out of a host.
struct Departure {
    origin: Origin,
    depart: Duration,
    source: SocketAddr,
    destination: SocketAddr,
    payload: Bytes,
}

/// What an address in a realm leads to.
enum Target {
    Host(HostId),
    /// A translating gateway, by its index.
    Translating(usize),
    /// A non-translating gateway with the address behind it, by its index.
    Filtering(usize),
}

/// Where a datagram came to.
struct Landing {
    realm: RealmId,
    source: SocketAddr,
    destination: SocketAddr,
    delay: Duration,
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

    fn resolve(&self, realm: RealmId, ip: IpAddr) -> Option<Target> {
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
    fn uplink_of(&self, realm: RealmId) -> Option<usize> {
        self.gateways.iter().position(|g| g.inner == realm)
    }

    fn cross_host(
        &mut self,
        host: HostId,
        realm: RealmId,
        len: usize,
    ) -> Result<Duration, DropReason> {
        self.hosts
            .get_mut(host.0 as usize)
            .and_then(|h| h.links.get_mut(&realm))
            .ok_or(DropReason::NoRoute)?
            .cross(len)
    }

    /// Sends `payload` from the address `source`, which `origin` has, to
    /// `destination` at `depart`, and what a forwarder sends on. Each
    /// datagram gets its fate.
    pub(crate) fn send(
        &mut self,
        origin: Origin,
        depart: Duration,
        source: SocketAddr,
        destination: SocketAddr,
        payload: Bytes,
    ) {
        let mut pending = VecDeque::from([Departure {
            origin,
            depart,
            source,
            destination,
            payload,
        }]);
        while let Some(departure) = pending.pop_front() {
            let (outcome, forwarded) = match self.journey(&departure) {
                Ok(landing) => self.land(&departure, landing),
                Err(reason) => (Outcome::Dropped(reason), None),
            };
            self.fates.push(Fate {
                sent_at: departure.depart,
                source: departure.source,
                destination: departure.destination,
                outcome,
            });
            pending.extend(forwarded);
        }
        self.wake_watchers();
    }

    /// Where the datagram comes to, with gateways having done what they do.
    fn journey(&mut self, departure: &Departure) -> Result<Landing, DropReason> {
        let len = departure.payload.len();
        let mut realm = departure.origin.realm;
        let mut source = departure.source;
        let mut destination = departure.destination;
        let mut delay = self.cross_host(departure.origin.host, realm, len)?;
        for _ in 0..MAX_HOPS {
            match self.resolve(realm, destination.ip()) {
                Some(Target::Host(host)) => {
                    delay = delay.saturating_add(self.cross_host(host, realm, len)?);
                    return Ok(Landing {
                        realm,
                        source,
                        destination,
                        delay,
                    });
                }
                Some(Target::Translating(index) | Target::Filtering(index)) => {
                    let gateway = &mut self.gateways[index];
                    delay = delay.saturating_add(gateway.uplink.cross(len)?);
                    let at = departure.depart.saturating_add(delay);
                    destination = gateway.inbound(source, destination, at)?;
                    realm = gateway.inner;
                }
                None => {
                    let index = self.uplink_of(realm).ok_or(DropReason::NoRoute)?;
                    let gateway = &mut self.gateways[index];
                    delay = delay.saturating_add(gateway.uplink.cross(len)?);
                    let at = departure.depart.saturating_add(delay);
                    source = gateway.outbound(source, destination, at)?;
                    realm = gateway.outer;
                }
            }
        }
        Err(DropReason::NoRoute)
    }

    /// Gives the datagram to what listens where it came to; the datagram a
    /// forwarder sends on, if one does.
    fn land(&mut self, departure: &Departure, landing: Landing) -> (Outcome, Option<Departure>) {
        let due = departure.depart.saturating_add(landing.delay);
        let Some(entry) = self.ports.get_mut(&(landing.realm, landing.destination)) else {
            return (Outcome::Dropped(DropReason::NoRoute), None);
        };
        let delivered = Outcome::Delivered {
            source_seen: landing.source,
            arrived_at: landing.destination,
        };
        match &mut entry.owner {
            PortOwner::Socket(queue) => {
                let datagram = Datagram {
                    source: landing.source,
                    payload: departure.payload.clone(),
                };
                queue.push(due, datagram);
                (delivered, None)
            }
            PortOwner::Forwarder(forwarder) => {
                let forwarded =
                    forwarder
                        .receive(landing.source, &departure.payload)
                        .map(|destination| Departure {
                            origin: Origin {
                                host: entry.host,
                                realm: landing.realm,
                            },
                            depart: due,
                            source: landing.destination,
                            destination,
                            payload: departure.payload.clone(),
                        });
                (delivered, forwarded)
            }
        }
    }

    /// The source address that a datagram from `source` to `destination`
    /// would have in the realm where `destination` is found, making or
    /// refreshing what the gateways on the way hold as sending it would. It
    /// delivers nothing and no connection touches it.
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
                .map_err(|error| ExternalAddressError::Outbound { source: error })?;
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
