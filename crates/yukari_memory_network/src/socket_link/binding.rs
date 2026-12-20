//! The binding: what gives links.

use core::{
    future::{Future, Ready},
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};
use std::sync::Arc;

use super::{BindingEndedError, BindingShared, BindingState, SocketLink, SocketLinkEnded, lock};
use crate::{realm::AddressVersionMismatchError, socket::Socket, wait::DueSleep};
use nitori_clock::MonotonicClock;
use sakuya_link::{AcceptingLinkBinding, BindingId, ConnectingLinkBinding, LinkBinding};
use snafu::{ResultExt, Snafu};

/// A socket as a link binding of `sakuya_link`, with a link for each peer
/// address. Its clones are handles to the same binding.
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
/// received, until the binding ends or its last owner goes away. A peer is
/// its address as the socket receives it, so behind gateways it is the
/// address the gateways give.
///
/// The binding ends when the host's address of its socket is removed, and
/// when its holder calls [`end`](LinkBinding::end); its
/// [`EndReason`](LinkBinding::EndReason) is a [`BindingEndedError`] that says
/// which came first. Dropping the binding does not end it. When it ends,
/// every link it gave ends with it, the ones that nobody accepted too, and
/// from then on `accept` and `connect` give an error and
/// [`connect_beside`](sakuya_link::Link::connect_beside) of its links gives
/// none. Ending releases the port immediately, discards unread datagrams
/// and ends external address sources. Datagrams still in flight go to whoever
/// listens when they arrive. Without an explicit end or address removal,
/// links, end notifications and address sources keep the socket listening.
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
    /// The socket as a link binding. The socket's address is the local end of
    /// the links it gives.
    pub fn into_link_binding(self) -> SocketLinkBinding<C> {
        SocketLinkBinding {
            shared: Arc::new(BindingShared {
                id: BindingId::new(),
                local: self.local_addr(),
                socket: self,
                end: std::sync::OnceLock::new(),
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
    type EndReason = BindingEndedError;
    type Ended = SocketLinkEnded<C>;

    fn id(&self) -> &BindingId {
        &self.shared.id
    }

    fn ended(&self) -> SocketLinkEnded<C> {
        SocketLinkEnded {
            binding: Arc::clone(&self.shared),
        }
    }

    /// Ends the binding and all its links with
    /// [`BindingEndedError::Requested`], unless the socket's address was
    /// removed before: the first reason is kept.
    fn end(&self) {
        self.shared.end_by_holder();
    }
}

impl<C: MonotonicClock + 'static> AcceptingLinkBinding for SocketLinkBinding<C> {
    /// The binding has ended.
    type AcceptError = BindingEndedError;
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
    type Output = Result<SocketLink<C>, BindingEndedError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let shared = &this.binding.shared;
        loop {
            let mut state = lock(&shared.state);
            let due = shared.pump(&mut state, Some(cx.waker()))?;
            if let Some(link) = state.unaccepted.pop_front() {
                return Poll::Ready(Ok(SocketLink::new(Arc::clone(shared), link)));
            }
            drop(state);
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

/// Why [`SocketLinkBinding::connect`](ConnectingLinkBinding::connect) gave
/// no link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum SocketLinkConnectError {
    /// The peer is of another IP version than the socket's realm.
    #[snafu(display("cannot connect"))]
    VersionMismatch {
        /// Why.
        source: AddressVersionMismatchError,
    },
    /// The binding has ended.
    #[snafu(display("cannot connect"))]
    Ended {
        /// Why.
        source: BindingEndedError,
    },
}

impl<C: MonotonicClock + 'static> BindingShared<C> {
    /// The link to `peer` as `connect` gives it.
    pub(super) fn connect(
        self: &Arc<Self>,
        peer: SocketAddr,
    ) -> Result<SocketLink<C>, SocketLinkConnectError> {
        if let Some(source) = self.end_reason(None) {
            return Err(SocketLinkConnectError::Ended { source });
        }
        self.socket
            .realm_version()
            .check(peer.ip())
            .context(VersionMismatchSnafu)?;
        let link = self.link_to(peer).context(EndedSnafu)?;
        Ok(SocketLink::new(Arc::clone(self), link))
    }
}

impl<C: MonotonicClock + 'static> ConnectingLinkBinding for SocketLinkBinding<C> {
    type Remote = SocketAddr;
    type ConnectError = SocketLinkConnectError;
    type Connect<'a>
        = Ready<Result<SocketLink<C>, SocketLinkConnectError>>
    where
        Self: 'a;

    /// The link to `remote`, ready at once; the live one when there is one.
    /// The datagrams of `remote` that came before it is asked for are taken
    /// first, so they belong to the link a peer without one got. A
    /// link that was waiting to be accepted is taken by this and not given
    /// by [`accept`](AcceptingLinkBinding::accept) any more. It gives an
    /// error once the binding has ended.
    fn connect(&self, remote: SocketAddr) -> Self::Connect<'_> {
        core::future::ready(self.shared.connect(remote))
    }
}
