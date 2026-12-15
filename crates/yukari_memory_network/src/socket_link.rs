//! A socket as a link binding of `sakuya_link`: one link for each peer
//! address.
//!
//! [`Socket::into_link_binding`] turns a socket into a [`SocketLinkBinding`].
//! A datagram the socket receives from a peer with no live link makes a new
//! link, which [`accept`](AcceptingLinkBinding::accept) takes, and every
//! later datagram from that peer is received on that link
//! ([`SocketLink`]); [`connect`](ConnectingLinkBinding::connect) gives the
//! link to a peer, made when there is none alive. Both give the same link,
//! as clones, as long as one is alive, except that a link that is waiting
//! to be accepted when `connect` gives it counts as accepted: `accept` does
//! not give it after that, and, as for any link, dropping every clone ends
//! it. A link that nobody accepts or connects to stays, with what it
//! received, until the binding is dropped. A peer is its address as the socket
//! receives it, so behind gateways it is the address the gateways give.
//!
//! Nothing runs in the background: a link takes the datagrams that came to
//! the socket when a call of the binding or of a link looks at it, and gives
//! each to the link of its peer. The datagrams of a binding are those that
//! came by the network's clock, in the order they came.

mod binding;
mod link;

use core::{net::SocketAddr, time::Duration};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    task::Waker,
};

use bytes::BytesMut;
use nitori_clock::MonotonicClock;
use sakuya_link::{BindingId, LinkId};

pub use self::{
    binding::{SocketLinkAccept, SocketLinkBinding},
    link::{SocketLink, SocketLinkEnded, SocketLinkRecv, SocketLinkSendError},
};
use crate::socket::{RecvError, Socket, Step};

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

    /// Takes every datagram that came to the socket and gives each to the
    /// link of its peer, making a link where a peer has none alive; when
    /// `waker` is given, it wakes when the network next changes. The time of
    /// the next hop of any datagram in the network, if there is one: a
    /// datagram for the socket may come then.
    fn pump(&self, waker: Option<&Waker>) -> Result<Option<Duration>, RecvError> {
        let mut state = lock(&self.state);
        loop {
            match self.socket.poll_step(waker)? {
                Step::Ready(datagram) => {
                    let payload = datagram
                        .payload
                        .try_into_mut()
                        .unwrap_or_else(|shared| BytesMut::from(&shared[..]));
                    if let Some(link) = self.link_for_datagram(&mut state, datagram.source) {
                        lock(&link.queue).push_back(payload);
                    }
                }
                Step::Wait(due) => return Ok(due),
            }
        }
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
