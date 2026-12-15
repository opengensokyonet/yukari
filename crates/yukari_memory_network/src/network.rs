//! The network: its shared state, and what datagrams do in it.

mod route;
mod topology;

use core::{net::SocketAddr, task::Waker, time::Duration};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use nitori_clock::MonotonicClock;
use snafu::OptionExt;
use tokio::sync::Notify;

pub(crate) use self::route::{Mapped, Origin};
pub use self::topology::AddGatewayError;
pub use self::topology::SetGatewayBehaviorError;
use crate::{
    fate::Fate,
    forwarder::ForwarderState,
    gateway::{GatewayId, GatewayState, UnknownGatewayError},
    host::{HostId, HostState, UnknownHostError},
    realm::{IpVersion, RealmId, UnknownRealmError},
    socket::Datagram,
};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A network in memory: realms, the gateways between them, hosts with
/// sockets, and what happens to the datagrams the sockets send. Its clones
/// share it.
///
/// Time is the network's clock; with tokio's time paused on a current-thread
/// runtime and the same seed, a run that does the same things meets the same
/// [fates](Fate).
pub struct Network<C: MonotonicClock> {
    pub(crate) shared: Arc<Shared<C>>,
}

impl<C: MonotonicClock> Clone for Network<C> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

pub(crate) struct Shared<C: MonotonicClock> {
    pub(crate) clock: C,
    pub(crate) start: C::Instant,
    state: Mutex<State>,
}

impl<C: MonotonicClock> Shared<C> {
    /// The time since the network was made.
    pub(crate) fn now(&self) -> Duration {
        self.clock.now() - self.start
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }
}

/// Everything the network holds, under one lock.
pub(crate) struct State {
    pub(crate) seed: u64,
    pub(crate) realms: Vec<IpVersion>,
    pub(crate) hosts: Vec<HostState>,
    pub(crate) gateways: Vec<GatewayState>,
    /// What listens at each socket address of each realm.
    pub(crate) ports: HashMap<(RealmId, SocketAddr), PortEntry>,
    pub(crate) next_port_id: u64,
    pub(crate) fates: Vec<Fate>,
    /// Who waits for the network to change: wakers of the futures of links
    /// and of external address sources.
    watchers: Vec<Waker>,
}

/// Who listens at a socket address, and what it does with a datagram.
pub(crate) struct PortEntry {
    /// Tells this listener from a later one at the same address.
    pub(crate) id: u64,
    pub(crate) host: HostId,
    pub(crate) owner: PortOwner,
}

pub(crate) enum PortOwner {
    Socket(SocketQueue),
    Forwarder(ForwarderState),
}

/// The datagrams that came to a socket, with the time each is due.
pub(crate) struct SocketQueue {
    datagrams: VecDeque<(Duration, Datagram)>,
    pub(crate) notify: Arc<Notify>,
}

impl SocketQueue {
    pub(crate) fn new(notify: Arc<Notify>) -> Self {
        Self {
            datagrams: VecDeque::new(),
            notify,
        }
    }

    /// Queues `datagram` to be received at `due`, after every datagram due
    /// no later, and wakes a receiver.
    pub(crate) fn push(&mut self, due: Duration, datagram: Datagram) {
        let position = self.datagrams.partition_point(|(at, _)| *at <= due);
        self.datagrams.insert(position, (due, datagram));
        self.notify.notify_one();
    }

    /// The first datagram, if it is due at `now`.
    pub(crate) fn pop_due(&mut self, now: Duration) -> Option<Datagram> {
        if self.datagrams.front().is_some_and(|(due, _)| *due <= now) {
            self.datagrams.pop_front().map(|(_, datagram)| datagram)
        } else {
            None
        }
    }

    /// When the first datagram is due.
    pub(crate) fn next_due(&self) -> Option<Duration> {
        self.datagrams.front().map(|(due, _)| *due)
    }
}

impl State {
    /// Has `waker` woken the next time anything that a waiting future may
    /// look at changes: a datagram is sent, a gateway forgets or changes,
    /// a host's address comes or goes.
    pub(crate) fn watch(&mut self, waker: &Waker) {
        if !self.watchers.iter().any(|known| known.will_wake(waker)) {
            self.watchers.push(waker.clone());
        }
    }

    /// Wakes every waker given to [`watch`](Self::watch).
    pub(crate) fn wake_watchers(&mut self) {
        self.watchers.drain(..).for_each(Waker::wake);
    }

    pub(crate) fn realm_version(&self, realm: RealmId) -> Result<IpVersion, UnknownRealmError> {
        self.realms
            .get(realm.0 as usize)
            .copied()
            .context(crate::realm::UnknownRealmSnafu { realm })
    }

    pub(crate) fn host(&self, host: HostId) -> Result<&HostState, UnknownHostError> {
        self.hosts
            .get(host.0 as usize)
            .context(crate::host::UnknownHostSnafu { host })
    }

    pub(crate) fn host_mut(&mut self, host: HostId) -> Result<&mut HostState, UnknownHostError> {
        self.hosts
            .get_mut(host.0 as usize)
            .context(crate::host::UnknownHostSnafu { host })
    }

    pub(crate) fn gateway_mut(
        &mut self,
        gateway: GatewayId,
    ) -> Result<&mut GatewayState, UnknownGatewayError> {
        self.gateways
            .get_mut(gateway.0 as usize)
            .context(crate::gateway::UnknownGatewaySnafu { gateway })
    }
}

impl<C: MonotonicClock> Network<C> {
    /// An empty network whose clock is `clock`, with randomness that follows
    /// from `seed`.
    pub fn new(clock: C, seed: u64) -> Self {
        let start = clock.now();
        Self {
            shared: Arc::new(Shared {
                clock,
                start,
                state: Mutex::new(State {
                    seed,
                    realms: Vec::new(),
                    hosts: Vec::new(),
                    gateways: Vec::new(),
                    ports: HashMap::new(),
                    next_port_id: 0,
                    fates: Vec::new(),
                    watchers: Vec::new(),
                }),
            }),
        }
    }

    /// What became of every datagram sent so far, in the order they were
    /// sent. A datagram that a forwarder sends on is one of them.
    pub fn fates(&self) -> Vec<Fate> {
        self.shared.lock().fates.clone()
    }
}

impl<C: MonotonicClock> core::fmt::Debug for Network<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Network").finish_non_exhaustive()
    }
}
