//! The link: the datagrams between a binding's socket and one peer.

use core::{
    future::{Future, Pending, Ready},
    net::SocketAddr,
    num::NonZeroUsize,
    pin::Pin,
    sync::atomic::Ordering,
    task::{Context, Poll},
};
use std::sync::Arc;

use bytes::BytesMut;
use nitori_clock::MonotonicClock;
use sakuya_link::{
    ArrivalFacts, Link, LinkId, MIN_DATAGRAM_SIZE, OutgoingDatagram, ReceivedDatagram,
    SendAcceptance,
};
use snafu::Snafu;

use super::{BindingShared, LinkShared, SOCKET_LINK_MAX_DATAGRAM_SIZE, lock};
use crate::{
    socket::{AddressRemovedError, RecvError, SendError},
    wait::DueSleep,
};

/// A link of a [`SocketLinkBinding`](super::SocketLinkBinding): the
/// datagrams between its socket and one peer address. A clone is another
/// handle to the same link; dropping every clone ends the link for the
/// binding, which then gives a new one to a datagram from the peer.
///
/// It ends only when the host's address of the socket is removed: from then
/// on [`recv`](Link::recv) and [`send`](Link::send) fail and
/// [`ended`](Link::ended) is ready, with [`RecvError::AddressRemoved`], on
/// every clone. The datagrams that the link held and nobody had received
/// are gone with the address, as the socket's own queue is. It reports a limit of
/// [`SOCKET_LINK_MAX_DATAGRAM_SIZE`] bytes that does not change, marks and
/// reads no ECN, and reports instants of the network's clock.
pub struct SocketLink<C: MonotonicClock + 'static> {
    binding: Arc<BindingShared<C>>,
    shared: Arc<LinkShared>,
}

impl<C: MonotonicClock + 'static> SocketLink<C> {
    pub(super) fn new(binding: Arc<BindingShared<C>>, shared: Arc<LinkShared>) -> Self {
        Self { binding, shared }
    }
}

impl<C: MonotonicClock + 'static> Clone for SocketLink<C> {
    fn clone(&self) -> Self {
        Self {
            binding: Arc::clone(&self.binding),
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<C: MonotonicClock + 'static> core::fmt::Debug for SocketLink<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("SocketLink").field(&self.shared.id).finish()
    }
}

/// Why [`SocketLink::send`](Link::send) gave a datagram up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum SocketLinkSendError {
    /// The host's address of the socket was removed.
    #[snafu(display("cannot send on a link whose socket's address was removed"))]
    AddressRemoved {
        /// Why.
        source: AddressRemovedError,
    },
    /// The datagram is larger than the link's limit.
    #[snafu(display("a datagram of {size} bytes is over the limit of {limit}"))]
    TooLarge {
        /// The size of the payload.
        size: usize,
        /// The limit of the link.
        limit: usize,
    },
}

impl<C: MonotonicClock + 'static> Link for SocketLink<C> {
    type Local = SocketAddr;
    type Peer = SocketAddr;
    type LentPayload<'a>
        = BytesMut
    where
        Self: 'a;
    type Instant = C::Instant;
    type RecvError = RecvError;
    type Recv<'a>
        = SocketLinkRecv<'a, C>
    where
        Self: 'a;
    type Ended = SocketLinkEnded<C>;
    type MaxDatagramSizeError = !;
    type SendError = SocketLinkSendError;
    type Send<'a> = Ready<Result<SendAcceptance<C::Instant>, SocketLinkSendError>>;
    type MaxDatagramSizeChanged = Pending<()>;

    fn id(&self) -> &LinkId<SocketAddr, SocketAddr> {
        &self.shared.id
    }

    fn may_mark_ecn(&self) -> bool {
        // the network in memory carries no ECN
        false
    }

    fn max_datagram_size(&self) -> Result<usize, !> {
        Ok(SOCKET_LINK_MAX_DATAGRAM_SIZE)
    }

    fn recv(&self) -> SocketLinkRecv<'_, C> {
        SocketLinkRecv {
            link: self,
            sleep: DueSleep::new(),
        }
    }

    fn ended(&self) -> SocketLinkEnded<C> {
        SocketLinkEnded {
            binding: Arc::clone(&self.binding),
        }
    }

    fn send<'a>(&self, batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        let peer = self.shared.id.peer;
        let mut count = 0_usize;
        for datagram in batch {
            let size = datagram.payload.len();
            let result = if size > SOCKET_LINK_MAX_DATAGRAM_SIZE {
                Err(SocketLinkSendError::TooLarge {
                    size,
                    limit: SOCKET_LINK_MAX_DATAGRAM_SIZE,
                })
            } else {
                self.binding
                    .socket
                    .send_to(datagram.payload, peer)
                    .map_err(|error| match error {
                        SendError::AddressRemoved { source } => {
                            SocketLinkSendError::AddressRemoved { source }
                        }
                        // the peer of a link is of its socket's IP version
                        SendError::DestinationVersionMismatch { .. } => {
                            unreachable!("a link's peer is of its socket's IP version")
                        }
                    })
            };
            match result {
                Ok(()) => count += 1,
                Err(error) if count == 0 => return core::future::ready(Err(error)),
                Err(_) => break,
            }
        }
        // `batch` is not empty, and the first datagram was accepted or gave
        // the error
        let count = NonZeroUsize::new(count).expect("a datagram was accepted");
        let at = self.binding.socket.network().clock.now();
        core::future::ready(Ok(SendAcceptance { count, at }))
    }

    fn max_datagram_size_changed(&self) -> Pending<()> {
        core::future::pending()
    }

    fn datagram_size_conclusion(&self) -> usize {
        self.shared.conclusion.load(Ordering::Relaxed)
    }

    fn record_datagram_size_confirmed(&self, size: usize) {
        self.shared.conclusion.fetch_max(size, Ordering::Relaxed);
    }

    fn record_datagram_size_lowered(&self, size: usize) {
        self.shared
            .conclusion
            .fetch_min(size.max(MIN_DATAGRAM_SIZE), Ordering::Relaxed);
    }
}

/// The future of [`SocketLink::recv`](Link::recv): ready with the first
/// datagram of the link that is due, sleeping on the network's clock until
/// the first datagram of the socket is.
pub struct SocketLinkRecv<'a, C: MonotonicClock + 'static> {
    link: &'a SocketLink<C>,
    sleep: DueSleep<C>,
}

impl<C: MonotonicClock + 'static> Future for SocketLinkRecv<'_, C> {
    type Output = Result<ReceivedDatagram<BytesMut, SocketLink<C>>, RecvError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let binding = &this.link.binding;
        loop {
            let due = match binding.pump(Some(cx.waker())) {
                Ok(due) => due,
                Err(error) => {
                    // the link has ended: what it still held is gone
                    lock(&this.link.shared.queue).clear();
                    return Poll::Ready(Err(error));
                }
            };
            let payload = lock(&this.link.shared.queue).pop_front();
            if let Some(payload) = payload {
                let at = binding.socket.network().clock.now();
                return Poll::Ready(Ok(ReceivedDatagram::new(
                    payload,
                    ArrivalFacts::new(this.link.clone(), at, None),
                )));
            }
            if this
                .sleep
                .poll_until(binding.socket.network(), due, cx)
                .is_pending()
            {
                return Poll::Pending;
            }
        }
    }
}

/// The future of [`SocketLink::ended`](Link::ended): ready when the host's
/// address of the socket was removed.
pub struct SocketLinkEnded<C: MonotonicClock + 'static> {
    binding: Arc<BindingShared<C>>,
}

impl<C: MonotonicClock + 'static> Future for SocketLinkEnded<C> {
    type Output = RecvError;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<RecvError> {
        match self.binding.socket.poll_listening(cx.waker()) {
            Ok(()) => Poll::Pending,
            Err(error) => Poll::Ready(error),
        }
    }
}
