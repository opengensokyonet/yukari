//! The forwarder: a node on a realm that passes datagrams between two
//! sides, whatever they are, without reading them.

use core::net::SocketAddr;
use std::sync::Arc;

use nitori_clock::MonotonicClock;

use crate::{
    host::HostId,
    network::{PortOwner, Shared},
    realm::RealmId,
};

/// The payload of the datagram that makes its sender the accepting side of a
/// forwarder.
pub const FORWARDER_REGISTRATION_PAYLOAD: &[u8] = b"yukari-forwarder-registration";

/// What a forwarder knows of its two sides.
///
/// A datagram with the registration payload makes its source the accepting
/// side. A datagram from any other source than that goes on, as it is, to the
/// accepting side, and its source becomes the connecting side. A datagram
/// from the accepting side goes on to the connecting side most recently
/// seen. It forwards nothing it cannot send to a side.
#[derive(Debug, Clone, Default)]
pub(crate) struct ForwarderState {
    entity: Option<SocketAddr>,
    client: Option<SocketAddr>,
}

impl ForwarderState {
    /// A forwarder that knows its two sides already.
    #[cfg(test)]
    pub(crate) fn with_sides(entity: SocketAddr, client: SocketAddr) -> Self {
        Self {
            entity: Some(entity),
            client: Some(client),
        }
    }

    /// What to do with `payload` that came from `source`: the address to
    /// send it on to.
    pub(crate) fn receive(&mut self, source: SocketAddr, payload: &[u8]) -> Option<SocketAddr> {
        if payload == FORWARDER_REGISTRATION_PAYLOAD {
            self.entity = Some(source);
            return None;
        }
        if self.entity == Some(source) {
            return self.client;
        }
        self.client = Some(source);
        self.entity
    }
}

/// A forwarder at one socket address of a host; its sockets are gone when
/// it is dropped.
#[must_use = "dropping the forwarder releases its bound port"]
pub struct Forwarder<C: MonotonicClock> {
    pub(crate) shared: Arc<Shared<C>>,
    pub(crate) realm: RealmId,
    pub(crate) host: HostId,
    pub(crate) local: SocketAddr,
    pub(crate) id: u64,
}

impl<C: MonotonicClock> Forwarder<C> {
    /// The address clients send to, in the realm of the host.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The host the forwarder runs on.
    pub fn host(&self) -> HostId {
        self.host
    }

    fn side(&self, side: impl FnOnce(&ForwarderState) -> Option<SocketAddr>) -> Option<SocketAddr> {
        self.shared.with(|state| {
            let entry = state.ports.get(&(self.realm, self.local))?;
            match &entry.owner {
                PortOwner::Forwarder(forwarder) if entry.id == self.id => side(forwarder),
                _ => None,
            }
        })
    }

    /// The address of the entity, the side that accepts the connection, as the
    /// forwarder sees it, once a datagram with the
    /// [registration payload](FORWARDER_REGISTRATION_PAYLOAD) came from it.
    pub fn entity(&self) -> Option<SocketAddr> {
        self.side(|forwarder| forwarder.entity)
    }

    /// The address of the client, the connecting side, that sent last, as the
    /// forwarder sees it.
    pub fn client(&self) -> Option<SocketAddr> {
        self.side(|forwarder| forwarder.client)
    }
}

impl<C: MonotonicClock> Drop for Forwarder<C> {
    fn drop(&mut self) {
        self.shared.with_on_drop(|state| {
            let key = (self.realm, self.local);
            if state.ports.get(&key).is_some_and(|e| e.id == self.id) {
                state.ports.remove(&key);
            }
        })
    }
}
