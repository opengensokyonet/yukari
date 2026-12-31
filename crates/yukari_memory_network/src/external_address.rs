//! The external address of a link binding's socket toward an observer, as
//! the gateways on the way hold it.

use core::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};
use std::sync::Arc;

use nitori_clock::MonotonicClock;
use snafu::{ResultExt, Snafu};
use yukari_address::{ExternalAddressChange, ExternalAddressSource};

use crate::{
    network::{Peek, State},
    realm::AddressVersionMismatchError,
    socket_link::{BindingEndedError, BindingShared, SocketLink, SocketLinkBinding},
    wait::{Step, Wait},
};

/// Failures of [`SocketLinkBinding::external_address_source`] and
/// [`SocketExternalAddressSource::next_change`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(module(external_address_watch_error), visibility(pub(crate)))]
pub enum ExternalAddressWatchError {
    /// The binding no longer listens.
    #[snafu(display("cannot watch the external address"))]
    BindingEnded {
        /// Why.
        source: BindingEndedError,
    },
    /// The observer is of another IP version than the socket's realm.
    #[snafu(display("cannot watch the external address"))]
    ObserverVersionMismatch {
        /// Why.
        source: AddressVersionMismatchError,
    },
}

/// The [`ExternalAddressSource`] of a socket's local address toward an
/// observer: what the gateways on the way to the observer hold for the
/// socket's datagrams.
///
/// It reports the address the observer sees datagrams of the socket
/// from, as the mappings that the socket's datagrams made on the way hold
/// it ([`Observed`](ExternalAddressChange::Observed)), and when that no
/// longer holds, because a mapping has been idle for its timeout or its
/// gateway forgot it ([`Lost`](ExternalAddressChange::Lost)). A mapping
/// that a gateway made again, with another port, is a new
/// [`Observed`](ExternalAddressChange::Observed). It makes and refreshes
/// nothing itself: until the socket sends, nothing is held and nothing is
/// reported, and it does not keep a mapping alive. A firewall that
/// translates nothing holds a pinhole instead of a mapping, which counts
/// the same way; an observer in the socket's own realm sees the socket's
/// own address for as long as the socket listens.
///
/// When the binding ends, the source gives the
/// [`BindingEnded`](ExternalAddressWatchError::BindingEnded) error and
/// reports nothing more, not a [`Lost`](ExternalAddressChange::Lost) first:
/// every address it reported before no longer holds.
///
/// What it sees is what the gateways hold at the moment it looks, so when
/// a mapping expires and a datagram of the socket makes a new one at the
/// same address before it looks, nothing is reported.
#[must_use = "keep this source to observe address changes and retain the socket"]
pub struct SocketExternalAddressSource<C: MonotonicClock + 'static> {
    binding: Arc<BindingShared<C>>,
    observer: SocketAddr,
    /// What was reported last, and not lost since.
    reported: Option<SocketAddr>,
}

impl<C: MonotonicClock + 'static> BindingShared<C> {
    fn peek_external_address(
        &self,
        network: &mut State,
        observer: SocketAddr,
    ) -> Result<Peek, ExternalAddressWatchError> {
        use external_address_watch_error::*;

        self.check_live(network).context(BindingEndedSnafu)?;
        self.socket()
            .peek_external_address(network, observer)
            .context(ObserverVersionMismatchSnafu)
    }
}

impl<C: MonotonicClock + 'static> SocketLinkBinding<C> {
    /// A source of the external address of the socket toward `observer`.
    ///
    /// # Errors
    ///
    /// The binding has ended, or the observer is not of the IP
    /// version of the socket's realm.
    pub fn external_address_source(
        &self,
        observer: SocketAddr,
    ) -> Result<SocketExternalAddressSource<C>, ExternalAddressWatchError> {
        let binding = self.shared();
        binding
            .socket()
            .network()
            .with(|state| binding.peek_external_address(state, observer))?;
        Ok(SocketExternalAddressSource {
            binding,
            observer,
            reported: None,
        })
    }
}

impl<C: MonotonicClock + 'static> SocketExternalAddressSource<C> {
    /// The observer.
    pub fn observer(&self) -> SocketAddr {
        self.observer
    }
}

impl<C: MonotonicClock + 'static> ExternalAddressSource<SocketLink<C>>
    for SocketExternalAddressSource<C>
{
    type Error = ExternalAddressWatchError;
    type NextChange<'a>
        = NextExternalAddressChange<'a, C>
    where
        Self: 'a;

    fn next_change(&mut self) -> NextExternalAddressChange<'_, C> {
        NextExternalAddressChange {
            source: self,
            wait: Wait::new(),
        }
    }
}

/// The future of [`SocketExternalAddressSource::next_change`]: ready when
/// what the gateways hold differs from what was reported, waiting for the
/// network to change, for the next hop of a datagram on its way and for the
/// first mapping on the way to expire.
#[must_use = "await this future to observe the next external address change"]
pub struct NextExternalAddressChange<'a, C: MonotonicClock + 'static> {
    source: &'a mut SocketExternalAddressSource<C>,
    wait: Wait<C>,
}

impl<C: MonotonicClock + 'static> Future for NextExternalAddressChange<'_, C> {
    type Output = Result<ExternalAddressChange<SocketLink<C>>, ExternalAddressWatchError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let source = &mut *this.source;
        let socket = source.binding.socket();
        this.wait.poll(socket.network(), cx, |network| {
            let peeked = source
                .binding
                .peek_external_address(network, source.observer)?;
            let held = peeked.mapped;
            let current = held.map(|held| held.address);
            if current != source.reported {
                source.reported = current;
                let local = socket.local_addr();
                return Ok(Step::Ready(match current {
                    Some(external) => ExternalAddressChange::Observed { local, external },
                    None => ExternalAddressChange::Lost { local },
                }));
            }
            // A hop may make or refresh a mapping before the first one expires.
            let until = [held.and_then(|held| held.valid_until), peeked.next_event]
                .into_iter()
                .flatten()
                .min();
            Ok(Step::Wait(until))
        })
    }
}
