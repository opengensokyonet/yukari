//! A socket as a link binding of `sakuya_link`: one link for each peer
//! address ([`SocketLinkBinding`]).

mod binding;
mod end;
mod link;

use core::{net::SocketAddr, time::Duration};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak},
    task::Waker,
};

use bytes::BytesMut;
use nitori_clock::MonotonicClock;
use sakuya_link::{BindingId, LinkId};

pub use self::{
    binding::{SocketLinkAccept, SocketLinkBinding, SocketLinkConnectError},
    end::{BindingEndedError, SocketLinkEnded},
    link::{SocketLink, SocketLinkRecv, SocketLinkSendError},
};
use crate::socket::{AddressRemovedError, Socket, Step};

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
    /// The live links, by their peers.
    links: HashMap<SocketAddr, Weak<LinkShared>>,
    /// The links that nobody has accepted yet, in the order their peers
    /// first came.
    unaccepted: VecDeque<Arc<LinkShared>>,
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

    /// Why the binding has ended, if it has; when it has not, makes `waker`,
    /// if given, wake when it may have, which is when the network changes or
    /// the holder ends the binding.
    fn end_reason(&self, waker: Option<&Waker>) -> Option<BindingEndedError> {
        // the waker is registered before the end is read, so that an end
        // that comes between wakes it
        let listening = self.socket.poll_listening(waker);
        if let Some(reason) = self.end.get() {
            return Some(*reason);
        }
        listening.err().map(|_| self.address_removed())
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
        if self.socket.poll_listening(None).is_err() {
            // the address was removed first
            self.address_removed();
            return;
        }
        if self.end.set(BindingEndedError::Requested).is_ok() {
            self.socket.wake_watchers();
        }
    }

    /// Takes every datagram that came to the socket and gives each to the
    /// link of its peer, making a link where a peer has none alive; when
    /// `waker` is given, it wakes when the network next changes or the
    /// binding ends. The time of the next hop of any datagram in the network,
    /// if there is one: a datagram for the socket may come then. It gives the
    /// end of the binding once it has ended.
    fn pump(&self, waker: Option<&Waker>) -> Result<Option<Duration>, BindingEndedError> {
        if let Some(reason) = self.end_reason(waker) {
            return Err(reason);
        }
        let mut state = lock(&self.state);
        loop {
            match self.socket.poll_step(waker) {
                Err(_) => return Err(self.address_removed()),
                Ok(Step::Ready(datagram)) => {
                    let payload = datagram
                        .payload
                        .try_into_mut()
                        .unwrap_or_else(|shared| BytesMut::from(&shared[..]));
                    if let Some(link) = self.link_for_datagram(&mut state, datagram.source) {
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
    fn link_to(&self, peer: SocketAddr) -> Arc<LinkShared> {
        // a socket whose address was removed gives no link, but the caller
        // has looked at that already
        let _ = self.pump(None);
        let mut state = lock(&self.state);
        let link = match state.links.get(&peer).and_then(Weak::upgrade) {
            Some(link) => link,
            None => self.new_link(&mut state, peer),
        };
        state
            .unaccepted
            .retain(|waiting| !Arc::ptr_eq(waiting, &link));
        link
    }

    /// The link a datagram from `peer` goes to: the live one, or a new one
    /// that waits to be accepted; none when too many wait.
    fn link_for_datagram(
        &self,
        state: &mut BindingState,
        peer: SocketAddr,
    ) -> Option<Arc<LinkShared>> {
        if let Some(link) = state.links.get(&peer).and_then(Weak::upgrade) {
            return Some(link);
        }
        if state.unaccepted.len() >= SOCKET_LINK_ACCEPT_BACKLOG {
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
        state.links.insert(peer, Arc::downgrade(&link));
        link
    }
}
