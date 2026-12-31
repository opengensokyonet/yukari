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

use super::{
    BindingEndedError, BindingShared, LinkShared, SOCKET_LINK_MAX_DATAGRAM_SIZE, SocketLinkEnded,
    lock,
};
use crate::{
    socket::SendError,
    wait::{Step, Wait},
};

/// A link of a [`SocketLinkBinding`](super::SocketLinkBinding): the
/// datagrams between its socket and one peer address. A clone is another
/// handle to the same link; dropping every clone ends the link for the
/// binding. A later datagram from the peer creates a new link only while
/// a binding handle still accepts new peers.
///
/// It ends only when its binding ends, because the host's address of the
/// socket was removed or its holder ended it
/// ([`end`](sakuya_link::LinkBinding::end)): from then on
/// [`recv`](Link::recv) and [`send`](Link::send) fail and
/// [`ended`](Link::ended) is ready, with the binding's
/// [`BindingEndedError`], on every clone. Unread datagrams on the link and
/// in the socket are discarded. It reports a limit of
/// [`SOCKET_LINK_MAX_DATAGRAM_SIZE`] bytes that does not change, marks and
/// reads no ECN, and reports instants of the network's clock.
#[must_use = "dropping the last link handle releases its queued datagrams"]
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
    /// The link has ended, because its binding has.
    #[snafu(display("cannot send on the link"))]
    Ended {
        /// Why the binding ended.
        source: BindingEndedError,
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
    type RecvError = BindingEndedError;
    type Recv<'a>
        = SocketLinkRecv<'a, C>
    where
        Self: 'a;
    type Ended = SocketLinkEnded<C>;
    type MaxDatagramSizeError = !;
    type SendError = SocketLinkSendError;
    type Send<'a> = Ready<Result<SendAcceptance<C::Instant>, SocketLinkSendError>>;
    type MaxDatagramSizeChanged = Pending<()>;
    type ConnectBeside = Ready<Result<Self, Self::ConnectBesideError>>;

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
            wait: Wait::new(),
        }
    }

    fn ended(&self) -> SocketLinkEnded<C> {
        SocketLinkEnded::new(Arc::clone(&self.binding))
    }

    /// Reuse the live link to `peer` or open one from this socket. While
    /// the binding accepts peers this also picks up a queued link, just as
    /// [`connect`](sakuya_link::ConnectingLinkBinding::connect) does. After
    /// the last binding handle is dropped, a new link receives only datagrams
    /// arriving after it opens. Returns `None` if the binding ended or the
    /// peer uses another IP version.
    fn connect_beside(&self, peer: SocketAddr) -> Option<Self::ConnectBeside> {
        let link = self.binding.connect(peer).ok()?;
        Some(core::future::ready(Ok(link)))
    }

    fn send<'a>(&self, batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        let peer = self.shared.id.peer;
        if let Some(source) = self.binding.end_reason() {
            return core::future::ready(Err(SocketLinkSendError::Ended { source }));
        }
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
                        SendError::AddressRemoved { .. } => SocketLinkSendError::Ended {
                            source: self.binding.address_removed(),
                        },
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
/// datagram that came to the link, sleeping on the network's clock until the
/// next hop of a datagram in the network, when one may come.
#[must_use = "await this future to receive a datagram"]
pub struct SocketLinkRecv<'a, C: MonotonicClock + 'static> {
    link: &'a SocketLink<C>,
    wait: Wait<C>,
}

impl<C: MonotonicClock + 'static> Future for SocketLinkRecv<'_, C> {
    type Output = Result<ReceivedDatagram<BytesMut, SocketLink<C>>, BindingEndedError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let binding = &this.link.binding;
        this.wait
            .poll(binding.socket.network(), cx, |network| {
                let mut state = lock(&binding.state);
                let due = match binding.pump(network, &mut state) {
                    Ok(due) => due,
                    Err(error) => {
                        lock(&this.link.shared.queue).clear();
                        return Err(error);
                    }
                };
                Ok(match lock(&this.link.shared.queue).pop_front() {
                    Some(payload) => Step::Ready(payload),
                    None => Step::Wait(due),
                })
            })
            .map_ok(|payload| {
                let at = binding.socket.network().clock.now();
                ReceivedDatagram::new(payload, ArrivalFacts::new(this.link.clone(), at, None))
            })
    }
}
