//! Datagrams on their way: each hop is an event at its own time.
//!
//! A datagram is looked for in the realm it is in: a host with the
//! destination address gets it; a translating gateway whose external address
//! it is lets it in, and so does a non-translating gateway with the address
//! somewhere behind it. Otherwise the datagram goes out through the gateway
//! that has the realm as its inside, and the search goes on in the realm
//! outside; none of that realm, none gets it.
//!
//! A gateway is the inside end of its connection to the realm outside: a
//! datagram that comes in crosses the connection, and then the gateway lets
//! it in; a datagram that goes out passes the gateway first, which makes or
//! refreshes what it holds for it, and then crosses the connection. A
//! datagram to the gateway's own external address that the gateway loops back
//! does not cross the connection at all.
//!
//! The way is a chain of events. Leaving the host, crossing a connection,
//! passing a gateway (out or in) and coming to a socket or a forwarder are
//! each one, with the time it happens and a number that orders the events of
//! one time by when they were made. What a gateway holds, what a forwarder
//! knows, and what a connection does to the datagram (delay, loss, size
//! limit, being down) are looked at or changed only when the event happens,
//! at its time. [`State::advance`] makes the events due, so that every look
//! at the network sees it as it is at the clock's time.

use core::{net::SocketAddr, time::Duration};

use bytes::Bytes;

use super::{
    Origin, PortOwner, State,
    route::{MAX_HOPS, Target},
};
use crate::{
    fate::{DatagramFate, DatagramOutcome, DropCause},
    gateway::{InboundRefusal, OutboundError},
    host::HostId,
    realm::RealmId,
    socket::Datagram,
};

/// How many forwarders may send a datagram on, one after the other, before
/// the next one is not sent.
const MAX_FORWARDS: u8 = 16;

impl From<InboundRefusal> for DropCause {
    fn from(refusal: InboundRefusal) -> Self {
        match refusal {
            InboundRefusal::NoMapping => Self::NoMapping,
            InboundRefusal::Filtered => Self::Filtered,
        }
    }
}

impl From<OutboundError> for DropCause {
    fn from(error: OutboundError) -> Self {
        match error {
            OutboundError::HairpinUnsupported => Self::HairpinUnsupported,
            OutboundError::PortsExhausted => Self::PortsExhausted,
        }
    }
}

/// A datagram on its way, with what is needed to give it its fate.
pub(super) struct Flight {
    sent_at: Duration,
    /// The addresses as the sender gave them, for the fate.
    sender_source: SocketAddr,
    sender_destination: SocketAddr,
    /// The addresses as the gateways passed so far have left them.
    source: SocketAddr,
    destination: SocketAddr,
    payload: Bytes,
    /// How many realms it was in.
    realms: usize,
    /// How many forwarders sent it, or the datagram it comes from, on.
    forwards: u8,
}

/// What happens to a datagram at a time.
pub(super) enum Hop {
    /// It is at its sender's host, about to cross the host's connection to
    /// the realm.
    Sent { host: HostId, realm: RealmId },
    /// It is in the realm, out of the connection it came through.
    EnteredRealm { realm: RealmId },
    /// It is at the gateway, by its index, from the inside, before the
    /// gateway's connection to the realm outside, and goes out.
    ReachedGatewayFromInside { gateway: usize },
    /// It is at the gateway, by its index, from the outside, across the
    /// gateway's connection (or, for a loop through the gateway, with no
    /// connection to cross), and goes in.
    ReachedGatewayFromOutside { gateway: usize },
    /// It is at the host that has its destination address in the realm,
    /// out of the host's connection.
    ReachedHost { realm: RealmId },
}

/// An event: a hop of a datagram.
pub(super) struct Event {
    flight: Flight,
    hop: Hop,
}

impl State {
    /// When the next hop that is not made yet happens.
    pub(crate) fn next_event_time(&self) -> Option<Duration> {
        self.events.keys().next().map(|(at, _)| *at)
    }

    fn schedule(&mut self, at: Duration, flight: Flight, hop: Hop) {
        let order = self.next_event;
        self.next_event += 1;
        self.events.insert((at, order), Event { flight, hop });
    }

    /// Makes every hop that happens at `now` or before, in the order of
    /// their times, and wakes the watchers if there was one.
    pub(crate) fn advance(&mut self, now: Duration) {
        self.now = now;
        let mut moved = false;
        while let Some(entry) = self.events.first_entry()
            && entry.key().0 <= now
        {
            let ((at, _), event) = entry.remove_entry();
            self.make(at, event);
            moved = true;
        }
        if moved {
            self.wake_watchers();
        }
    }

    /// Sends `payload` from the address `source`, which `origin` has, to
    /// `destination`, now. The datagram is on its way when this returns, or
    /// has ended already if nothing on the way takes time.
    pub(crate) fn send(
        &mut self,
        origin: Origin,
        source: SocketAddr,
        destination: SocketAddr,
        payload: Bytes,
    ) {
        let now = self.now;
        self.launch(origin, now, source, destination, payload, 0);
        self.advance(now);
        self.wake_watchers();
    }

    fn launch(
        &mut self,
        origin: Origin,
        at: Duration,
        source: SocketAddr,
        destination: SocketAddr,
        payload: Bytes,
        forwards: u8,
    ) {
        let flight = Flight {
            sent_at: at,
            sender_source: source,
            sender_destination: destination,
            source,
            destination,
            payload,
            realms: 0,
            forwards,
        };
        let hop = Hop::Sent {
            host: origin.host,
            realm: origin.realm,
        };
        self.schedule(at, flight, hop);
    }

    fn end(&mut self, flight: &Flight, outcome: DatagramOutcome) {
        self.fates.push(DatagramFate {
            sent_at: flight.sent_at,
            source: flight.sender_source,
            destination: flight.sender_destination,
            outcome,
        });
    }

    fn drop_flight(&mut self, flight: &Flight, reason: DropCause) {
        self.end(flight, DatagramOutcome::Dropped(reason));
    }

    /// The delay of the datagram crossing the connection of `host` to
    /// `realm`.
    fn cross_host(
        &mut self,
        host: HostId,
        realm: RealmId,
        len: usize,
    ) -> Result<Duration, DropCause> {
        self.hosts
            .get_mut(host.0 as usize)
            .and_then(|h| h.attachments.get_mut(&realm))
            .ok_or(DropCause::NoRoute)?
            .cross(len)
    }

    fn make(&mut self, at: Duration, event: Event) {
        let Event { mut flight, hop } = event;
        let len = flight.payload.len();
        match hop {
            Hop::Sent { host, realm } => match self.cross_host(host, realm, len) {
                Ok(delay) => {
                    let hop = Hop::EnteredRealm { realm };
                    self.schedule(at.saturating_add(delay), flight, hop);
                }
                Err(reason) => self.drop_flight(&flight, reason),
            },
            Hop::EnteredRealm { realm } => self.enter_realm(at, flight, realm),
            Hop::ReachedGatewayFromInside { gateway } => {
                let state = &mut self.gateways[gateway];
                match state.outbound(flight.source, flight.destination, at) {
                    Ok(source) => {
                        flight.source = source;
                        if state.translates() && flight.destination.ip() == state.external_ip {
                            // a loop through the gateway: it stays inside
                            // and does not cross the connection outside
                            let hop = Hop::ReachedGatewayFromOutside { gateway };
                            self.schedule(at, flight, hop);
                        } else {
                            let outer = state.outer;
                            match state.uplink.cross(len) {
                                Ok(delay) => {
                                    let hop = Hop::EnteredRealm { realm: outer };
                                    self.schedule(at.saturating_add(delay), flight, hop);
                                }
                                Err(reason) => self.drop_flight(&flight, reason),
                            }
                        }
                    }
                    Err(error) => self.drop_flight(&flight, error.into()),
                }
            }
            Hop::ReachedGatewayFromOutside { gateway } => {
                let state = &mut self.gateways[gateway];
                match state.inbound(flight.source, flight.destination, at) {
                    Ok(destination) => {
                        flight.destination = destination;
                        let hop = Hop::EnteredRealm { realm: state.inner };
                        self.schedule(at, flight, hop);
                    }
                    Err(refusal) => self.drop_flight(&flight, refusal.into()),
                }
            }
            Hop::ReachedHost { realm } => self.reach_host(at, &flight, realm),
        }
    }

    /// The datagram in `realm` goes on toward its destination, across the
    /// connection of the host or the gateway that is the next step.
    fn enter_realm(&mut self, at: Duration, mut flight: Flight, realm: RealmId) {
        let len = flight.payload.len();
        flight.realms += 1;
        if flight.realms > MAX_HOPS {
            self.drop_flight(&flight, DropCause::NoRoute);
            return;
        }
        let step = match self.resolve(realm, flight.destination.ip()) {
            Some(Target::Host(host)) => self
                .cross_host(host, realm, len)
                .map(|delay| (delay, Hop::ReachedHost { realm })),
            Some(Target::Translating(gateway) | Target::Filtering(gateway)) => self.gateways
                [gateway]
                .uplink
                .cross(len)
                .map(|delay| (delay, Hop::ReachedGatewayFromOutside { gateway })),
            None => match self.uplink_of(realm) {
                // the gateway is the inside end of its connection: the
                // datagram is at it as soon as it is in the realm
                Some(gateway) => Ok((Duration::ZERO, Hop::ReachedGatewayFromInside { gateway })),
                None => Err(DropCause::NoRoute),
            },
        };
        match step {
            Ok((delay, hop)) => self.schedule(at.saturating_add(delay), flight, hop),
            Err(reason) => self.drop_flight(&flight, reason),
        }
    }

    /// The datagram comes to what listens at its destination in `realm`: a
    /// socket gets it, a forwarder sends it on.
    fn reach_host(&mut self, at: Duration, flight: &Flight, realm: RealmId) {
        let Some(entry) = self.ports.get_mut(&(realm, flight.destination)) else {
            // nothing listens any more: the socket was dropped or the
            // address removed while the datagram was on its way
            self.drop_flight(flight, DropCause::NoRoute);
            return;
        };
        let host = entry.host;
        let onward = match &mut entry.owner {
            PortOwner::Socket(queue) => {
                queue.push(Datagram {
                    source: flight.source,
                    payload: flight.payload.clone(),
                });
                None
            }
            PortOwner::Forwarder(forwarder) => forwarder.receive(flight.source, &flight.payload),
        };
        self.end(
            flight,
            DatagramOutcome::Delivered {
                source_seen: flight.source,
                destination_seen: flight.destination,
            },
        );
        if let Some(destination) = onward {
            self.forward(at, flight, Origin { host, realm }, destination);
        }
    }

    /// The forwarder at the destination of `flight` sends its datagram on to
    /// `destination`, a datagram of its own with a fate of its own.
    fn forward(&mut self, at: Duration, flight: &Flight, from: Origin, destination: SocketAddr) {
        let source = flight.destination;
        if flight.forwards >= MAX_FORWARDS {
            let sent = Flight {
                sent_at: at,
                sender_source: source,
                sender_destination: destination,
                source,
                destination,
                payload: flight.payload.clone(),
                realms: 0,
                forwards: flight.forwards,
            };
            self.drop_flight(&sent, DropCause::ForwardLimitExceeded);
            return;
        }
        let payload = flight.payload.clone();
        self.launch(from, at, source, destination, payload, flight.forwards + 1);
    }
}

#[cfg(test)]
mod tests;
