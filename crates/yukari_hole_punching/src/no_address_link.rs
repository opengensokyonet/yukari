//! A link type for sources which will never produce any addresses.

use core::{future::Pending, net::SocketAddr, time::Duration};
use sakuya_link::{Link, LinkId, OutgoingDatagram, ReceivedDatagram, SendAcceptance};

/// Uninhabited placeholder [`Link`] for callers using empty address sources.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoAddressLink(!);

impl Link for NoAddressLink {
    type Local = SocketAddr;
    type Peer = SocketAddr;
    type LentPayload<'a> = &'a mut [u8];
    type Instant = Duration;
    type RecvError = !;
    type Recv<'a> = Pending<Result<ReceivedDatagram<Self::LentPayload<'a>, Self>, Self::RecvError>>;
    type Ended = Pending<Self::RecvError>;
    type MaxDatagramSizeError = !;
    type SendError = !;
    type Send<'a> = Pending<Result<SendAcceptance<Self::Instant>, Self::SendError>>;
    type MaxDatagramSizeChanged = Pending<()>;

    fn id(&self) -> &LinkId<Self::Local, Self::Peer> {
        match self.0 {}
    }

    fn may_mark_ecn(&self) -> bool {
        match self.0 {}
    }

    fn max_datagram_size(&self) -> Result<usize, Self::MaxDatagramSizeError> {
        match self.0 {}
    }

    fn recv(&self) -> Self::Recv<'_> {
        match self.0 {}
    }

    fn ended(&self) -> Self::Ended {
        match self.0 {}
    }

    fn send<'a>(&self, _batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        match self.0 {}
    }

    fn max_datagram_size_changed(&self) -> Self::MaxDatagramSizeChanged {
        match self.0 {}
    }
}
