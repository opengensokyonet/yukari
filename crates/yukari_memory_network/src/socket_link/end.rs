//! How a binding ends, and what its links, accepts and connects give after
//! that.

use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use std::sync::Arc;

use nitori_clock::MonotonicClock;
use snafu::Snafu;

use super::BindingShared;
use crate::{network::Watch, socket::AddressRemovedError};

/// Why a [`SocketLinkBinding`](super::SocketLinkBinding) ended: its
/// [`EndReason`](sakuya_link::LinkBinding::EndReason), and, since every link
/// of it ends with it, the error its links and accepts give from then on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(visibility(pub(crate)))]
#[non_exhaustive]
pub enum BindingEndedError {
    /// The host's address of the socket was removed, so that no datagram
    /// comes any more.
    #[snafu(display("the binding ended"))]
    AddressRemoved {
        /// Why.
        source: AddressRemovedError,
    },
    /// The holder of the binding ended it
    /// ([`end`](sakuya_link::LinkBinding::end)).
    #[snafu(display("the binding was ended by its holder"))]
    Requested,
}

/// The future of [`SocketLinkBinding::ended`](sakuya_link::LinkBinding::ended)
/// and of [`SocketLink::ended`](sakuya_link::Link::ended): ready with the
/// end of the binding, which is the only way a link ends. It holds the
/// binding's shared state and keeps the socket listening only while the
/// binding is live.
#[must_use = "await this future to learn why the binding ended"]
pub struct SocketLinkEnded<C: MonotonicClock + 'static> {
    watch: Watch<C>,
    binding: Arc<BindingShared<C>>,
}

impl<C: MonotonicClock + 'static> SocketLinkEnded<C> {
    pub(super) fn new(binding: Arc<BindingShared<C>>) -> Self {
        Self {
            watch: Watch::new(),
            binding,
        }
    }
}

impl<C: MonotonicClock + 'static> Future for SocketLinkEnded<C> {
    type Output = BindingEndedError;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<BindingEndedError> {
        let this = self.get_mut();
        this.watch.poll(this.binding.socket.network(), cx, |state| {
            match this.binding.check_live(state) {
                Err(reason) => Poll::Ready(reason),
                Ok(()) => Poll::Pending,
            }
        })
    }
}
