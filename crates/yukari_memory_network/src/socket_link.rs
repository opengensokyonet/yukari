//! A socket as a link binding of `sakuya_link`: one link for each peer
//! address ([`SocketLinkBinding`]).

mod binding;
mod end;
mod link;
#[cfg(test)]
mod tests;

use core::{net::SocketAddr, time::Duration};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak},
};

use bytes::BytesMut;
use nitori_clock::MonotonicClock;
use sakuya_link::{BindingId, LinkId};

pub use self::{
    binding::{SocketLinkAccept, SocketLinkBinding, SocketLinkConnectError},
    end::{BindingEndedError, SocketLinkEnded},
    link::{SocketLink, SocketLinkRecv, SocketLinkSendError},
};
use crate::{
    endpoint_key,
    network::State,
    socket::{AddressRemovedError, Socket},
    wait::Step,
};

/// The limit a link reports for the size of its datagrams: Ethernet's 1500
/// bytes less the IPv6 and UDP headers.
pub const SOCKET_LINK_MAX_DATAGRAM_SIZE: usize = 1452;

/// How many links a binding holds that nobody has accepted yet; it drops
/// the datagrams of further new peers until it holds fewer.
pub const SOCKET_LINK_ACCEPT_BACKLOG: usize = 16;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the links of a binding and the binding share.
pub(crate) struct BindingShared<C: MonotonicClock + 'static> {
    id: BindingId,
    local: SocketAddr,
    socket: Socket<C>,
    /// Why the binding ended, once it has: the first reason is kept. The
    /// removal of the socket's address is found when something looks, so it
    /// is set then.
    end: OnceLock<BindingEndedError>,
    state: Mutex<BindingState>,
}

struct BindingState {
    accepting: bool,
    /// The live links, by their peers.
    links: HashMap<SocketAddr, Weak<LinkShared>>,
    /// The links that nobody has accepted yet, in the order their peers
    /// first came.
    unaccepted: VecDeque<Arc<LinkShared>>,
}

impl BindingState {
    fn stop_accepting(&mut self) -> VecDeque<Arc<LinkShared>> {
        self.accepting = false;
        let backlog = core::mem::take(&mut self.unaccepted);
        // A concurrent pump or connect_beside must not recover a queued
        // link via its weak entry before the detached backlog is dropped.
        // Explicit connections always remove their link from the backlog.
        for link in &backlog {
            self.links.remove(&endpoint_key(link.id.peer));
        }
        backlog
    }
}

/// What the clones of a link share.
struct LinkShared {
    id: LinkId<SocketAddr, SocketAddr>,
    /// The datagrams that came to the link and were not received yet.
    queue: Mutex<VecDeque<BytesMut>>,
    conclusion: core::sync::atomic::AtomicUsize,
}

impl<C: MonotonicClock + 'static> BindingShared<C> {
    pub(crate) fn socket(&self) -> &Socket<C> {
        &self.socket
    }

    fn end_reason(&self) -> Option<BindingEndedError> {
        self.socket
            .network()
            .with(|state| self.check_live(state).err())
    }

    /// Checks the binding in the same network state as the operation that
    /// follows, so an old handle never observes a replacement listener.
    pub(crate) fn check_live(&self, state: &State) -> Result<(), BindingEndedError> {
        if self.socket.is_listening(state) {
            Ok(())
        } else {
            Err(self.address_removed())
        }
    }

    /// The end of the binding because the socket's address was removed, or
    /// the reason that came before it.
    fn address_removed(&self) -> BindingEndedError {
        *self.end.get_or_init(|| BindingEndedError::AddressRemoved {
            source: AddressRemovedError,
        })
    }

    /// Ends the binding as its holder asks, unless it has ended, and wakes
    /// what waits on it.
    fn end_by_holder(&self) {
        let backlog = self.socket.network().with(|network| {
            if self.socket.release(network) {
                self.end.get_or_init(|| BindingEndedError::Requested);
                network.notify_watchers();
            } else {
                self.address_removed();
            }
            let mut binding = lock(&self.state);
            let backlog = binding.stop_accepting();
            for link in binding.links.values().filter_map(Weak::upgrade) {
                lock(&link.queue).clear();
            }
            binding.links.clear();
            backlog
        });
        drop(backlog);
    }

    /// Give every datagram due to its peer's link and return the time of
    /// the next hop, if any. The caller holds the network and binding locks.
    fn pump(
        &self,
        network: &mut State,
        state: &mut BindingState,
    ) -> Result<Option<Duration>, BindingEndedError> {
        loop {
            match self.socket.step_in(network) {
                Err(_) => return Err(self.address_removed()),
                Ok(Step::Ready(datagram)) => {
                    let payload = datagram
                        .payload
                        .try_into_mut()
                        .unwrap_or_else(|shared| BytesMut::from(&shared[..]));
                    if let Some(link) = self.link_for_datagram(state, datagram.source) {
                        lock(&link.queue).push_back(payload);
                    }
                }
                Ok(Step::Wait(due)) => return Ok(due),
            }
        }
    }

    /// The live link to `peer`, made if there is none, which counts as
    /// taken: nobody accepts it later. The datagrams of `peer` that came
    /// before are taken first, so they belong to the link a peer without one
    /// got.
    fn link_to(&self, peer: SocketAddr) -> Result<Arc<LinkShared>, BindingEndedError> {
        self.socket.network().with(|network| {
            let mut state = lock(&self.state);
            self.pump(network, &mut state)?;
            let link = match state.links.get(&endpoint_key(peer)).and_then(Weak::upgrade) {
                Some(link) => link,
                None => self.new_link(&mut state, peer),
            };
            state
                .unaccepted
                .retain(|waiting| !Arc::ptr_eq(waiting, &link));
            Ok(link)
        })
    }

    /// The link a datagram from `peer` goes to: the live one, or a new one
    /// that waits to be accepted; none after acceptance stops or when too many wait.
    fn link_for_datagram(
        &self,
        state: &mut BindingState,
        peer: SocketAddr,
    ) -> Option<Arc<LinkShared>> {
        if let Some(link) = state.links.get(&endpoint_key(peer)).and_then(Weak::upgrade) {
            return Some(link);
        }
        if !state.accepting || state.unaccepted.len() >= SOCKET_LINK_ACCEPT_BACKLOG {
            return None;
        }
        let link = self.new_link(state, peer);
        state.unaccepted.push_back(Arc::clone(&link));
        Some(link)
    }

    /// A new link to `peer`.
    fn new_link(&self, state: &mut BindingState, peer: SocketAddr) -> Arc<LinkShared> {
        let link = Arc::new(LinkShared {
            id: LinkId::new::<link::SocketLink<C>>(self.local, peer, &self.id),
            queue: Mutex::new(VecDeque::new()),
            conclusion: core::sync::atomic::AtomicUsize::new(sakuya_link::MIN_DATAGRAM_SIZE),
        });
        state.links.retain(|_, link| link.strong_count() > 0);
        state
            .links
            .insert(endpoint_key(peer), Arc::downgrade(&link));
        link
    }
}
