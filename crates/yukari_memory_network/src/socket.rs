//! Sockets: where hosts send and receive datagrams.

use core::{
    future::poll_fn,
    net::SocketAddr,
    pin::pin,
    task::{Poll, Waker},
    time::Duration,
};
use std::sync::Arc;

use bytes::Bytes;
use nitori_clock::MonotonicClock;
use snafu::{ResultExt, Snafu, ensure};
use tokio::sync::Notify;

use crate::{
    external_address::ExternalAddressWatchError,
    forwarder::{Forwarder, ForwarderState},
    gateway::OutboundError,
    host::{HostId, UnknownHostError},
    network::{Mapped, Network, Origin, PortEntry, PortOwner, Shared, SocketQueue, State},
    realm::{IpVersion, RealmAddress, RealmId},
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

/// Failures of [`Socket::send_to`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(module(send_error), visibility(pub(crate)))]
pub enum SendError {
    /// The host's address of the socket was removed.
    #[snafu(display("the address of the socket was removed"))]
    AddressRemoved,
    /// The destination is of another IP version than the socket's realm.
    #[snafu(display("destination {destination} is not {realm_version:?}"))]
    DestinationVersionMismatch {
        /// The destination given.
        destination: SocketAddr,
        /// The version of the realm.
        realm_version: IpVersion,
    },
}

/// Failures of [`Socket::recv_from`] and [`Socket::try_recv_from`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
pub enum RecvError {
    /// The host's address of the socket was removed.
    #[snafu(display("the address of the socket was removed"))]
    AddressRemoved,
}

/// Failures of [`Socket::external_address`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(module(external_address_error), visibility(pub(crate)))]
pub enum ExternalAddressError {
    /// The host's address of the socket was removed.
    #[snafu(display("the address of the socket was removed"))]
    AddressRemoved,
    /// The observer is of another IP version than the socket's realm.
    #[snafu(display("observer {observer} is not {realm_version:?}"))]
    ObserverVersionMismatch {
        /// The observer given.
        observer: SocketAddr,
        /// The version of the realm.
        realm_version: IpVersion,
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
    /// Makes `owner` listen at `local`, a socket address of `host` in
    /// `realm`; port 0 is any free port from 49152 on. The address it
    /// listens at, and the identity of the listener.
    pub(crate) fn claim(
        &mut self,
        host: HostId,
        realm: RealmId,
        local: SocketAddr,
        owner: PortOwner,
    ) -> Result<(SocketAddr, u64), BindError> {
        use bind_error::*;
        let address = RealmAddress {
            realm,
            ip: local.ip(),
        };
        let host_state = self.host(host).context(UnknownHostSnafu)?;
        ensure!(
            host_state.addresses.contains(&address),
            AddressNotOfHostSnafu { address }
        );
        let local = if local.port() == 0 {
            (FIRST_EPHEMERAL_PORT..=u16::MAX)
                .map(|port| SocketAddr::new(local.ip(), port))
                .find(|candidate| !self.ports.contains_key(&(realm, *candidate)))
                .ok_or(BindError::NoFreePort { address })?
        } else {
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
}

impl<C: MonotonicClock> Network<C> {
    /// A socket of `host` at `local`, an address the host has in `realm`;
    /// port 0 asks for a free port.
    pub fn bind(
        &self,
        host: HostId,
        realm: RealmId,
        local: SocketAddr,
    ) -> Result<Socket<C>, BindError> {
        let notify = Arc::new(Notify::new());
        let owner = PortOwner::Socket(SocketQueue::new(Arc::clone(&notify)));
        let (local, id) = self.shared.lock().claim(host, realm, local, owner)?;
        Ok(Socket {
            shared: Arc::clone(&self.shared),
            host,
            realm,
            local,
            id,
            notify,
        })
    }

    /// A forwarder of `host` at `local`, an address the host has in
    /// `realm`; port 0 asks for a free port.
    pub fn bind_forwarder(
        &self,
        host: HostId,
        realm: RealmId,
        local: SocketAddr,
    ) -> Result<Forwarder<C>, BindError> {
        let owner = PortOwner::Forwarder(ForwarderState::default());
        let (local, id) = self.shared.lock().claim(host, realm, local, owner)?;
        Ok(Forwarder {
            shared: Arc::clone(&self.shared),
            realm,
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
    notify: Arc<Notify>,
}

/// What a look at the queue of a socket finds.
pub(crate) enum Step {
    Ready(Datagram),
    /// Nothing is due; the first datagram will be at the time given, if
    /// there is one.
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
        let now = self.shared.now();
        let mut state = self.shared.lock();
        ensure!(
            state.owns(self.realm, self.local, self.id),
            AddressRemovedSnafu
        );
        let realm_version = state.realms[self.realm.0 as usize];
        ensure!(
            IpVersion::of(destination.ip()) == realm_version,
            DestinationVersionMismatchSnafu {
                destination,
                realm_version
            }
        );
        state.send(
            self.origin(),
            now,
            self.local,
            destination,
            Bytes::copy_from_slice(payload),
        );
        Ok(())
    }

    fn step(&self) -> Result<Step, RecvError> {
        let now = self.shared.now();
        let mut state = self.shared.lock();
        self.step_in(&mut state, now)
    }

    /// What `step` finds, and makes `waker` wake when the network next
    /// changes, so that a datagram sent after the look wakes it.
    pub(crate) fn poll_step(&self, waker: Option<&Waker>) -> Result<Step, RecvError> {
        let now = self.shared.now();
        let mut state = self.shared.lock();
        if let Some(waker) = waker {
            state.watch(waker);
        }
        self.step_in(&mut state, now)
    }

    /// Whether the socket still listens, and makes `waker` wake when the
    /// network next changes.
    pub(crate) fn poll_listening(&self, waker: &Waker) -> Result<(), RecvError> {
        let mut state = self.shared.lock();
        state.watch(waker);
        if state.owns(self.realm, self.local, self.id) {
            Ok(())
        } else {
            Err(RecvError::AddressRemoved)
        }
    }

    /// What the gateways on the way to `observer` hold for this socket's
    /// datagrams, without making or refreshing anything: the address the
    /// observer would see and until when. `waker`, if given, wakes when
    /// the network next changes.
    pub(crate) fn peek_external_address(
        &self,
        observer: SocketAddr,
        waker: Option<&Waker>,
    ) -> Result<Option<Mapped>, ExternalAddressWatchError> {
        use crate::external_address::external_address_watch_error::*;
        let now = self.shared.now();
        let mut state = self.shared.lock();
        if let Some(waker) = waker {
            state.watch(waker);
        }
        ensure!(
            state.owns(self.realm, self.local, self.id),
            AddressRemovedSnafu
        );
        let realm_version = state.realms[self.realm.0 as usize];
        ensure!(
            IpVersion::of(observer.ip()) == realm_version,
            ObserverVersionMismatchSnafu {
                observer,
                realm_version
            }
        );
        Ok(state.peek(self.origin(), now, self.local, observer))
    }

    /// The network this socket is on.
    pub(crate) fn network(&self) -> &Arc<Shared<C>> {
        &self.shared
    }

    fn step_in(&self, state: &mut State, now: Duration) -> Result<Step, RecvError> {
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
            return Err(RecvError::AddressRemoved);
        };
        Ok(match queue.pop_due(now) {
            Some(datagram) => Step::Ready(datagram),
            None => Step::Wait(queue.next_due()),
        })
    }

    /// The first datagram that is due, if there is one.
    pub fn try_recv_from(&self) -> Result<Option<Datagram>, RecvError> {
        Ok(match self.step()? {
            Step::Ready(datagram) => Some(datagram),
            Step::Wait(_) => None,
        })
    }

    /// Waits for the first datagram, until it is due on the network's
    /// clock.
    pub async fn recv_from(&self) -> Result<Datagram, RecvError> {
        loop {
            let mut notified = pin!(self.notify.notified());
            let due = match self.step()? {
                Step::Ready(datagram) => return Ok(datagram),
                Step::Wait(due) => due,
            };
            // a due time the clock cannot reach is waited for in vain
            let at = due.and_then(|due| self.shared.clock.checked_add(self.shared.start, due));
            let mut sleep = at.map(|at| Box::pin(self.shared.clock.sleep_until(at)));
            // a datagram that comes while waiting may be due sooner
            poll_fn(|cx| {
                if notified.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(());
                }
                match sleep.as_mut() {
                    Some(sleep) => sleep.as_mut().poll(cx),
                    None => Poll::Pending,
                }
            })
            .await;
        }
    }

    /// The address that a datagram from this socket to `observer` has as its
    /// source where `observer` is: sending one would make or refresh the
    /// mappings and notes of the gateways on the way, and this does that
    /// without sending anything.
    pub fn external_address(
        &self,
        observer: SocketAddr,
    ) -> Result<SocketAddr, ExternalAddressError> {
        use external_address_error::*;
        let now = self.shared.now();
        let mut state = self.shared.lock();
        ensure!(
            state.owns(self.realm, self.local, self.id),
            AddressRemovedSnafu
        );
        let realm_version = state.realms[self.realm.0 as usize];
        ensure!(
            IpVersion::of(observer.ip()) == realm_version,
            ObserverVersionMismatchSnafu {
                observer,
                realm_version
            }
        );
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
