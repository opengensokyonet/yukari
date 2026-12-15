//! Sockets: where hosts send and receive datagrams.

use core::{
    future::poll_fn,
    net::SocketAddr,
    task::{Poll, Waker},
    time::Duration,
};
use std::sync::Arc;

use bytes::Bytes;
use nitori_clock::MonotonicClock;
use snafu::{ResultExt, Snafu, ensure};

use crate::{
    external_address::ExternalAddressWatchError,
    forwarder::{Forwarder, ForwarderState},
    gateway::OutboundError,
    host::{HostId, UnknownHostError},
    network::{Network, Origin, Peek, PortEntry, PortOwner, Shared, SocketQueue, State},
    realm::{IpVersion, RealmAddress, RealmId},
    wait::DueSleep,
};

/// A datagram a socket received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    /// The source address as the receiver sees it, after the gateways on
    /// the way.
    pub source: SocketAddr,
    /// The content.
    pub payload: Bytes,
}

/// Failures of [`Network::bind`] and [`Network::bind_forwarder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(module(bind_error), visibility(pub(crate)))]
pub enum BindError {
    /// The host is not one of the network.
    #[snafu(display("cannot bind on an unknown host"))]
    UnknownHost {
        /// Why.
        source: UnknownHostError,
    },
    /// The host does not have the address.
    #[snafu(display("the host does not have address {address:?}"))]
    AddressNotOfHost {
        /// The address given.
        address: RealmAddress,
    },
    /// Something listens at the socket address already.
    #[snafu(display("{local} is in use"))]
    PortInUse {
        /// The socket address given.
        local: SocketAddr,
    },
    /// Every port of the address is in use.
    #[snafu(display("no free port at {address:?}"))]
    NoFreePort {
        /// The address given.
        address: RealmAddress,
    },
}

/// The host's address of a socket was removed, so that the socket listens
/// no more.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(display("the address of the socket was removed"))]
pub struct AddressRemovedError;

/// A socket address is of another IP version than the realm it is used in:
/// the realm of a socket and every address it sends to, or looks at, or
/// takes as a peer, are of one version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(display("{address} is not {realm_version:?}"))]
pub struct AddressVersionMismatchError {
    /// The address given.
    pub address: SocketAddr,
    /// The version of the realm.
    pub realm_version: IpVersion,
}

/// Failures of [`Socket::send_to`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(module(send_error), visibility(pub(crate)))]
pub enum SendError {
    /// The host's address of the socket was removed.
    #[snafu(display("cannot send from a socket whose address was removed"))]
    AddressRemoved {
        /// Why.
        source: AddressRemovedError,
    },
    /// The destination is of another IP version than the socket's realm.
    #[snafu(display("cannot send to a destination of another IP version"))]
    DestinationVersionMismatch {
        /// Why.
        source: AddressVersionMismatchError,
    },
}

/// Failures of [`Socket::recv_from`] and [`Socket::try_recv_from`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(module(recv_error), visibility(pub(crate)))]
pub enum RecvError {
    /// The host's address of the socket was removed.
    #[snafu(display("cannot receive on a socket whose address was removed"))]
    AddressRemoved {
        /// Why.
        source: AddressRemovedError,
    },
}

/// Failures of [`Socket::external_address`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(module(external_address_error), visibility(pub(crate)))]
pub enum ExternalAddressError {
    /// The host's address of the socket was removed.
    #[snafu(display("cannot look from a socket whose address was removed"))]
    AddressRemoved {
        /// Why.
        source: AddressRemovedError,
    },
    /// The observer is of another IP version than the socket's realm.
    #[snafu(display("cannot look at an observer of another IP version"))]
    ObserverVersionMismatch {
        /// Why.
        source: AddressVersionMismatchError,
    },
    /// No realm that the socket's datagrams can get to has the observer's
    /// address.
    #[snafu(display("no realm has {observer}"))]
    ObserverUnreachable {
        /// The observer given.
        observer: SocketAddr,
    },
    /// A gateway on the way would not send a datagram out.
    #[snafu(display("a gateway on the way sends nothing out"))]
    Outbound {
        /// Why.
        source: OutboundError,
    },
}

const FIRST_EPHEMERAL_PORT: u16 = 49_152;

impl State {
    /// Makes `owner` listen at `port` of `address`, an address of `host`;
    /// port 0 is any free port from 49152 on. The address it listens at, and
    /// the identity of the listener.
    pub(crate) fn claim(
        &mut self,
        host: HostId,
        address: RealmAddress,
        port: u16,
        owner: PortOwner,
    ) -> Result<(SocketAddr, u64), BindError> {
        use bind_error::*;
        let realm = address.realm;
        let host_state = self.host(host).context(UnknownHostSnafu)?;
        ensure!(
            host_state.addresses.contains(&address),
            AddressNotOfHostSnafu { address }
        );
        let local = if port == 0 {
            (FIRST_EPHEMERAL_PORT..=u16::MAX)
                .map(|port| SocketAddr::new(address.ip, port))
                .find(|candidate| !self.ports.contains_key(&(realm, *candidate)))
                .ok_or(BindError::NoFreePort { address })?
        } else {
            let local = SocketAddr::new(address.ip, port);
            ensure!(
                !self.ports.contains_key(&(realm, local)),
                PortInUseSnafu { local }
            );
            local
        };
        let id = self.next_port_id;
        self.next_port_id += 1;
        self.ports
            .insert((realm, local), PortEntry { id, host, owner });
        Ok((local, id))
    }

    fn owns(&self, realm: RealmId, local: SocketAddr, id: u64) -> bool {
        self.ports
            .get(&(realm, local))
            .is_some_and(|entry| entry.id == id)
    }

    /// Whether the listener `id` is still the one at `local` in `realm`.
    fn check_listening(
        &self,
        realm: RealmId,
        local: SocketAddr,
        id: u64,
    ) -> Result<(), AddressRemovedError> {
        ensure!(self.owns(realm, local, id), AddressRemovedSnafu);
        Ok(())
    }

    /// Whether `address` is of the IP version of `realm`, a realm of the
    /// network.
    fn check_version(
        &self,
        realm: RealmId,
        address: SocketAddr,
    ) -> Result<(), AddressVersionMismatchError> {
        let realm_version = self.realms[realm.0 as usize];
        ensure!(
            IpVersion::of(address.ip()) == realm_version,
            AddressVersionMismatchSnafu {
                address,
                realm_version
            }
        );
        Ok(())
    }
}

impl<C: MonotonicClock> Network<C> {
    /// A socket of `host` at `port` of `address`, an address the host has;
    /// port 0 asks for a free port.
    pub fn bind(
        &self,
        host: HostId,
        address: RealmAddress,
        port: u16,
    ) -> Result<Socket<C>, BindError> {
        let owner = PortOwner::Socket(SocketQueue::default());
        let (local, id) = self.shared.lock().claim(host, address, port, owner)?;
        Ok(Socket {
            shared: Arc::clone(&self.shared),
            host,
            realm: address.realm,
            local,
            id,
        })
    }

    /// A forwarder of `host` at `port` of `address`, an address the host has;
    /// port 0 asks for a free port.
    pub fn bind_forwarder(
        &self,
        host: HostId,
        address: RealmAddress,
        port: u16,
    ) -> Result<Forwarder<C>, BindError> {
        let owner = PortOwner::Forwarder(ForwarderState::default());
        let (local, id) = self.shared.lock().claim(host, address, port, owner)?;
        Ok(Forwarder {
            shared: Arc::clone(&self.shared),
            realm: address.realm,
            host,
            local,
            id,
        })
    }
}

/// A UDP socket of a host, in one of its realms. Its datagrams carry the
/// source address that the gateways on their way give them; it is gone when
/// it is dropped.
pub struct Socket<C: MonotonicClock> {
    shared: Arc<Shared<C>>,
    host: HostId,
    realm: RealmId,
    local: SocketAddr,
    id: u64,
}

/// What a look at the queue of a socket finds.
pub(crate) enum Step {
    Ready(Datagram),
    /// No datagram has come; the next hop of a datagram on its way in the
    /// network is at the time given, if there is one, and may bring one.
    Wait(Option<Duration>),
}

impl<C: MonotonicClock> Socket<C> {
    /// The address of the socket in its realm.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The realm of the socket.
    pub fn realm(&self) -> RealmId {
        self.realm
    }

    /// The IP version of the socket's realm.
    pub(crate) fn realm_version(&self) -> IpVersion {
        self.shared.lock().realms[self.realm.0 as usize]
    }

    /// The host of the socket.
    pub fn host(&self) -> HostId {
        self.host
    }

    fn origin(&self) -> Origin {
        Origin {
            host: self.host,
            realm: self.realm,
        }
    }

    /// Sends `payload` to `destination`, an address in the socket's own
    /// realm, or one that datagrams reach from there through gateways. Like
    /// UDP it does not say whether the datagram arrives; [the
    /// network](Network::fates) does.
    pub fn send_to(&self, payload: &[u8], destination: SocketAddr) -> Result<(), SendError> {
        use send_error::*;
        let mut state = self.shared.lock();
        state
            .check_listening(self.realm, self.local, self.id)
            .context(AddressRemovedSnafu)?;
        state
            .check_version(self.realm, destination)
            .context(DestinationVersionMismatchSnafu)?;
        state.send(
            self.origin(),
            self.local,
            destination,
            Bytes::copy_from_slice(payload),
        );
        Ok(())
    }

    /// What the queue of the socket has now, with every hop due made, and
    /// makes `waker`, if given, wake when the network next changes, so that
    /// a datagram sent after the look wakes it.
    pub(crate) fn poll_step(&self, waker: Option<&Waker>) -> Result<Step, RecvError> {
        let mut state = self.shared.lock();
        if let Some(waker) = waker {
            state.watch(waker);
        }
        self.step_in(&mut state)
    }

    /// Whether the socket still listens, and makes `waker` wake when the
    /// network next changes.
    pub(crate) fn poll_listening(&self, waker: &Waker) -> Result<(), RecvError> {
        let mut state = self.shared.lock();
        state.watch(waker);
        state
            .check_listening(self.realm, self.local, self.id)
            .context(recv_error::AddressRemovedSnafu)
    }

    /// What the gateways on the way to `observer` hold for this socket's
    /// datagrams as the network is now, without making or refreshing
    /// anything: the address the observer would see and until when, and
    /// when the next hop of a datagram on its way is. `waker`, if given,
    /// wakes when the network next changes.
    pub(crate) fn peek_external_address(
        &self,
        observer: SocketAddr,
        waker: Option<&Waker>,
    ) -> Result<Peek, ExternalAddressWatchError> {
        use crate::external_address::external_address_watch_error::*;
        let mut state = self.shared.lock();
        if let Some(waker) = waker {
            state.watch(waker);
        }
        state
            .check_listening(self.realm, self.local, self.id)
            .context(AddressRemovedSnafu)?;
        state
            .check_version(self.realm, observer)
            .context(ObserverVersionMismatchSnafu)?;
        let now = state.now;
        Ok(Peek {
            mapped: state.peek(self.origin(), now, self.local, observer),
            next_event: state.next_event_time(),
        })
    }

    /// The network this socket is on.
    pub(crate) fn network(&self) -> &Arc<Shared<C>> {
        &self.shared
    }

    fn step_in(&self, state: &mut State) -> Result<Step, RecvError> {
        let next_event = state.next_event_time();
        let entry = state
            .ports
            .get_mut(&(self.realm, self.local))
            .filter(|entry| entry.id == self.id);
        // the kind of an entry is fixed when it is made, and this socket's
        // is a socket's
        let Some(PortEntry {
            owner: PortOwner::Socket(queue),
            ..
        }) = entry
        else {
            return Err(RecvError::AddressRemoved {
                source: AddressRemovedError,
            });
        };
        Ok(match queue.pop() {
            Some(datagram) => Step::Ready(datagram),
            None => Step::Wait(next_event),
        })
    }

    /// The first datagram that came and was not taken, if there is one.
    pub fn try_recv_from(&self) -> Result<Option<Datagram>, RecvError> {
        Ok(match self.poll_step(None)? {
            Step::Ready(datagram) => Some(datagram),
            Step::Wait(_) => None,
        })
    }

    /// Waits for the first datagram to come, on the network's clock.
    pub async fn recv_from(&self) -> Result<Datagram, RecvError> {
        let mut sleep = DueSleep::new();
        poll_fn(|cx| {
            loop {
                match self.poll_step(Some(cx.waker())) {
                    Ok(Step::Ready(datagram)) => return Poll::Ready(Ok(datagram)),
                    Err(error) => return Poll::Ready(Err(error)),
                    // a hop that is not made yet may bring a datagram
                    Ok(Step::Wait(due)) => {
                        if sleep.poll_until(&self.shared, due, cx).is_pending() {
                            return Poll::Pending;
                        }
                    }
                }
            }
        })
        .await
    }

    /// The address that a datagram from this socket to `observer` has as its
    /// source where `observer` is: sending one would make or refresh the
    /// mappings and notes of the gateways on the way, and this does that
    /// without sending anything.
    ///
    /// The datagram this stands for takes no time: the gateways make or
    /// refresh what they hold at once, as of now, however long the
    /// connections on the way would delay a datagram, and no connection
    /// drops it or limits it.
    pub fn external_address(
        &self,
        observer: SocketAddr,
    ) -> Result<SocketAddr, ExternalAddressError> {
        use external_address_error::*;
        let mut state = self.shared.lock();
        state
            .check_listening(self.realm, self.local, self.id)
            .context(AddressRemovedSnafu)?;
        state
            .check_version(self.realm, observer)
            .context(ObserverVersionMismatchSnafu)?;
        let now = state.now;
        let result = state.probe(self.origin(), now, self.local, observer);
        state.wake_watchers();
        result
    }
}

impl<C: MonotonicClock> Drop for Socket<C> {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        if state.owns(self.realm, self.local, self.id) {
            state.ports.remove(&(self.realm, self.local));
        }
    }
}
