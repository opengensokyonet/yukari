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
    realm::IpVersion,
    socket::{AddressVersionMismatchError, RecvError, Socket},
    wait::DueSleep,
};
use nitori_clock::MonotonicClock;
use sakuya_link::{AcceptingLinkBinding, BindingId, ConnectingLinkBinding, LinkBinding};

/// A socket as a link binding of `sakuya_link`, with a link for each peer
/// address; see the [module](crate::socket_link). Its clones are handles to
/// the same binding, and the socket is gone when the binding and every link
/// are.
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
/// ready with the first new link, once a datagram due has come from a peer
/// with no live link.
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
    /// The datagrams of `remote` that are due when it is asked for have
    /// come first, so they belong to the link a peer without one got. A
    /// link that was waiting to be accepted is taken by this and not given
    /// by [`accept`](AcceptingLinkBinding::accept) any more.
    fn connect(&self, remote: SocketAddr) -> Self::Connect<'_> {
        let realm_version = self.shared.socket.realm_version();
        if IpVersion::of(remote.ip()) != realm_version {
            return core::future::ready(Err(AddressVersionMismatchError {
                address: remote,
                realm_version,
            }));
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
