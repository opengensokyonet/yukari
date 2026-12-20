//! The network: its shared state, and what datagrams do in it.

mod flight;
mod route;
mod topology;

use core::{net::SocketAddr, task::Waker, time::Duration};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use nitori_clock::MonotonicClock;
use snafu::OptionExt;

use self::flight::Event;
pub(crate) use self::route::{Origin, Peek};
pub use self::topology::AddGatewayError;
pub use self::topology::SetGatewayBehaviorError;
use crate::{
    fate::DatagramFate,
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
/// [fates](DatagramFate).
///
/// A datagram goes on hop by hop, and each hop (leaving its host, crossing a
/// connection, passing a gateway, coming to a socket or a forwarder) happens
/// at its own time: what a gateway or a forwarder holds changes when a
/// datagram gets to it, not when the datagram was sent, and a connection
/// drops, delays or lets a datagram through as it is when the datagram gets
/// to it. A gateway is at the inside end of its connection to the outside
/// realm, so a datagram going out makes or refreshes what the gateway holds
/// before that connection can delay or drop it. Whatever looks at or changes the network first lets everything
/// that happens up to the clock's time happen, in the order of the times,
/// and of the order the hops were made for the same time.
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

    /// The state, with every hop of a datagram that is due by the clock's
    /// time made.
    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        let mut state = lock(&self.state);
        // read under the lock, so that no caller's time is before the
        // state's
        let now = self.now().max(state.now);
        state.advance(now);
        state
    }
}

/// Everything the network holds, under one lock.
pub(crate) struct State {
    pub(crate) seed: u64,
    /// The time, since the network was made, that the hops are made up to.
    pub(crate) now: Duration,
    /// The hops still to be made, by their times, and for the same time by
    /// the order they were scheduled in.
    events: BTreeMap<(Duration, u64), Event>,
    next_event: u64,
    pub(crate) realms: Vec<IpVersion>,
    pub(crate) hosts: Vec<HostState>,
    pub(crate) gateways: Vec<GatewayState>,
    /// What listens at each socket address of each realm.
    pub(crate) ports: HashMap<(RealmId, SocketAddr), PortEntry>,
    pub(crate) next_port_id: u64,
    /// How each datagram ended, in the order they ended.
    pub(crate) fates: Vec<DatagramFate>,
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

/// The datagrams that came to a socket, in the order they came.
#[derive(Default)]
pub(crate) struct SocketQueue {
    datagrams: VecDeque<Datagram>,
}

impl SocketQueue {
    pub(crate) fn push(&mut self, datagram: Datagram) {
        self.datagrams.push_back(datagram);
    }

    /// The first datagram that came and was not taken.
    pub(crate) fn pop(&mut self) -> Option<Datagram> {
        self.datagrams.pop_front()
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

    /// Takes the watchers so the caller can wake them after releasing the lock.
    pub(crate) fn take_watchers(&mut self) -> Vec<Waker> {
        core::mem::take(&mut self.watchers)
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
                    now: Duration::ZERO,
                    events: BTreeMap::new(),
                    next_event: 0,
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

    /// What became of every datagram that has ended so far, in the order
    /// they ended; a datagram still on its way has none yet. A datagram that
    /// a forwarder sends on is one of them.
    pub fn fates(&self) -> Vec<DatagramFate> {
        self.shared.lock().fates.clone()
    }
}

impl<C: MonotonicClock> core::fmt::Debug for Network<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Network").finish_non_exhaustive()
    }
}
