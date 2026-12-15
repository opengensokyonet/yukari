//! The binding: what gives links.

use core::{
    future::{Future, Ready},
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};
use std::sync::Arc;

use super::{BindingShared, BindingState, SocketLink, lock};
use crate::{
    realm::AddressVersionMismatchError,
    socket::{RecvError, Socket},
    wait::DueSleep,
};
use nitori_clock::MonotonicClock;
use sakuya_link::{AcceptingLinkBinding, BindingId, ConnectingLinkBinding, LinkBinding};

/// A socket as a link binding of `sakuya_link`, with a link for each peer
/// address. Its clones are handles to the same binding, and the socket is
/// gone when the binding and every link are.
///
/// [`Socket::into_link_binding`](crate::Socket::into_link_binding) turns a
/// socket into one. A datagram the socket receives from a peer with no live
/// link makes a new link, which [`accept`](AcceptingLinkBinding::accept)
/// takes, and every later datagram from that peer is received on that link
/// ([`SocketLink`](crate::SocketLink));
/// [`connect`](ConnectingLinkBinding::connect) gives the link to a peer,
/// made when there is none alive. Both give the same link,
/// as clones, as long as one is alive, except that a link that is waiting
/// to be accepted when `connect` gives it counts as accepted: `accept` does
/// not give it after that, and, as for any link, dropping every clone ends
/// it. A link that nobody accepts or connects to stays, with what it
/// received, until the binding is dropped. A peer is its address as the socket
/// receives it, so behind gateways it is the address the gateways give.
///
/// Nothing runs in the background: a link takes the datagrams that came to
/// the socket when a call of the binding or of a link looks at it, and gives
/// each to the link of its peer. The datagrams of a binding are those that
/// came by the network's clock, in the order they came.
pub struct SocketLinkBinding<C: MonotonicClock + 'static> {
    shared: Arc<BindingShared<C>>,
}

impl<C: MonotonicClock + 'static> Clone for SocketLinkBinding<C> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<C: MonotonicClock + 'static> Socket<C> {
    /// The socket as a link binding. Its local end is the socket's address,
    /// which the links it gives have as their local end.
    pub fn into_link_binding(self) -> SocketLinkBinding<C> {
        SocketLinkBinding {
            shared: Arc::new(BindingShared {
                id: BindingId::new(),
                local: self.local_addr(),
                socket: self,
                state: std::sync::Mutex::new(BindingState {
                    links: std::collections::HashMap::new(),
                    unaccepted: std::collections::VecDeque::new(),
                }),
            }),
        }
    }
}

impl<C: MonotonicClock + 'static> SocketLinkBinding<C> {
    pub(crate) fn shared(&self) -> Arc<BindingShared<C>> {
        Arc::clone(&self.shared)
    }
}

impl<C: MonotonicClock + 'static> LinkBinding for SocketLinkBinding<C> {
    type Link = SocketLink<C>;

    fn id(&self) -> &BindingId {
        &self.shared.id
    }

    /// The socket's address, which every link it gives has as its local
    /// end.
    fn local(&self) -> &SocketAddr {
        &self.shared.local
    }
}

impl<C: MonotonicClock + 'static> AcceptingLinkBinding for SocketLinkBinding<C> {
    /// The socket's address was removed, so that no datagram comes any
    /// more.
    type AcceptError = RecvError;
    type Accept<'a>
        = SocketLinkAccept<'a, C>
    where
        Self: 'a;

    fn accept(&self) -> SocketLinkAccept<'_, C> {
        SocketLinkAccept {
            binding: self,
            sleep: DueSleep::new(),
        }
    }
}

/// The future of [`SocketLinkBinding::accept`](AcceptingLinkBinding::accept):
/// ready with the first new link, once a datagram has come from a peer with
/// no live link, sleeping on the network's clock until the next hop of a
/// datagram in the network, when one may come.
pub struct SocketLinkAccept<'a, C: MonotonicClock + 'static> {
    binding: &'a SocketLinkBinding<C>,
    sleep: DueSleep<C>,
}

impl<C: MonotonicClock + 'static> Future for SocketLinkAccept<'_, C> {
    type Output = Result<SocketLink<C>, RecvError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let shared = &this.binding.shared;
        loop {
            let pumped = shared.pump(Some(cx.waker()));
            // links that came before the socket's address was removed are
            // given first
            let first = lock(&shared.state).unaccepted.pop_front();
            let due = match (first, pumped) {
                (Some(link), _) => {
                    return Poll::Ready(Ok(SocketLink::new(Arc::clone(shared), link)));
                }
                (None, Err(error)) => return Poll::Ready(Err(error)),
                (None, Ok(due)) => due,
            };
            if this
                .sleep
                .poll_until(shared.socket.network(), due, cx)
                .is_pending()
            {
                return Poll::Pending;
            }
        }
    }
}

impl<C: MonotonicClock + 'static> ConnectingLinkBinding for SocketLinkBinding<C> {
    type Remote = SocketAddr;
    type ConnectError = AddressVersionMismatchError;
    type Connect<'a>
        = Ready<Result<SocketLink<C>, AddressVersionMismatchError>>
    where
        Self: 'a;

    /// The link to `remote`, ready at once; the live one when there is one.
    /// The datagrams of `remote` that came before it is asked for are taken
    /// first, so they belong to the link a peer without one got. A
    /// link that was waiting to be accepted is taken by this and not given
    /// by [`accept`](AcceptingLinkBinding::accept) any more.
    fn connect(&self, remote: SocketAddr) -> Self::Connect<'_> {
        let realm_version = self.shared.socket.realm_version();
        if let Err(error) = realm_version.check(remote.ip()) {
            return core::future::ready(Err(error));
        }
        // a socket whose address was removed gives links that end at once
        let _ = self.shared.pump(None);
        let mut state = lock(&self.shared.state);
        let link = match state.links.get(&remote).and_then(std::sync::Weak::upgrade) {
            Some(link) => link,
            None => self.shared.new_link(&mut state, remote),
        };
        // a link that is given here is taken: nobody accepts it later, so
        // that it ends when every clone is dropped
        state
            .unaccepted
            .retain(|waiting| !Arc::ptr_eq(waiting, &link));
        core::future::ready(Ok(SocketLink::new(Arc::clone(&self.shared), link)))
    }
}
