use core::{
    future::{Future, Ready},
    net::SocketAddr,
    num::{NonZeroU32, NonZeroUsize},
    pin::Pin,
    task::{Context, Poll, Waker},
    time::Duration,
};
use std::{
    cell::RefCell,
    collections::HashSet,
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use bytes::BytesMut;
use kasen_handshake::{client::ticket::TakeOnceTicketMap, clock::SystemClock};
use nitori_clock_tokio::TokioClock;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, need::Cap};
use nitori_hetero::{list::List, list::list, sum::Sum, sum::Sum1};
use sakuya_connection::{
    kind::Open,
    shared::SharedConnectionDriver,
    v1::{
        self,
        application_handles::{connection::ConnectionHandle, entry::ConnectionLoan},
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_multipath::{
    self as mp, paths::State as PathState, preparation::PathTableOf,
};
use sakuya_datagram_routing_v1::route::recognizer::ConnectionIdLengths;
use sakuya_endpoint_v1::{
    address_token::{AeadAddressTokens, AeadNewTokenIssuer},
    choices::EndpointChoices,
    config::{
        BindingDeclarations, ClientConfig, ClientCryptoReceiveCapacities, EndpointConfig,
        ServerConfig, ServerCryptoReceiveCapacities,
    },
    endpoint::Endpoint,
    incoming::Incoming,
    issuer::generator::{ConnectionIdLimits, DeduplicatingConnectionIdGenerator},
    part::PassThroughPart,
    retry::{CapacityFraction, LoadStatelessRetryPolicy},
    role::{AcceptingServer, NoClient, NoServer, ServerConnectionChoices},
};
use sakuya_link::{
    AcceptingLinkBinding, ArrivalFacts, BindingId, ConnectingLinkBinding, Link, LinkBinding,
    LinkId, OutgoingDatagram, ReceivedDatagram,
};
use sakuya_test_support::network::{
    ConnectError, Impairments, MemoryBinding, MemoryLink, MemoryNetwork,
};
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::connection_id::ConnectionIdLength;
use yukari_connection::{
    Part as YukariPart,
    capabilities::{YukariClientCap, YukariClientPairCap, YukariEntityCap},
    publish_table::PublishedCandidate,
};
use yukari_wire::reachability::Reachability;

use super::fixtures::{
    AppClose, BaseClient as Client, BaseClientChoices as ClientChoices, BaseHost as Host,
    BaseParts as Parts, ClientStarts, ClientTokens, CountingConnectionIds, InMemory,
    InMemorySynchronization, ServerStarts, addr, aead_tokens, endpoint_config, multipath_args, run,
    spawn_binding_driver, standard_client_yukari, standard_entity_yukari, target, thresholds,
    wait_until, within,
};
use yukari_connection::capabilities::{EntityProbeObservation, EntityProbeOutcome, ProbeFailure};
use yukari_hole_punching::external_driver::drive_entity_probes;

fn pair_addrs(
    entity: SocketAddr,
    client: SocketAddr,
) -> yukari_wire::frame::pair_path::PairAddresses {
    let (SocketAddr::V4(entity), SocketAddr::V4(client)) = (entity, client) else {
        panic!("fixture uses IPv4 addresses");
    };
    yukari_wire::frame::pair_path::PairAddresses::V4 { entity, client }
}

#[derive(Default, Debug)]
struct PeerRecvGate {
    gated: Mutex<HashSet<SocketAddr>>,
    wakers: Mutex<Vec<Waker>>,
}

impl PeerRecvGate {
    fn block(&self, peer: SocketAddr) {
        self.gated.lock().unwrap().insert(peer);
    }

    fn release(&self, peer: SocketAddr) {
        self.gated.lock().unwrap().remove(&peer);
        let wakers = core::mem::take(&mut *self.wakers.lock().unwrap());
        for waker in wakers {
            waker.wake();
        }
    }

    fn is_gated(&self, peer: SocketAddr, waker: &Waker) -> bool {
        if !self.gated.lock().unwrap().contains(&peer) {
            return false;
        }
        let task = waker.clone();
        self.wakers.lock().unwrap().push(task);
        self.gated.lock().unwrap().contains(&peer)
    }
}

#[derive(Clone, Debug)]
enum BlockedConnectBeside {
    Pending {
        peer: SocketAddr,
        polled: Arc<AtomicBool>,
        dropped: Arc<AtomicBool>,
    },
    RefuseOnce {
        fail: bool,
        peer: SocketAddr,
        attempts: Arc<Mutex<Vec<tokio::time::Instant>>>,
    },
}

#[derive(Clone, Debug)]
struct GatedLink {
    inner: MemoryLink<TokioClock>,
    gate: Arc<PeerRecvGate>,
    blocked: BlockedConnectBeside,
}

struct GatedRecv<'a> {
    link: &'a GatedLink,
    inner: Option<<MemoryLink<TokioClock> as Link>::Recv<'a>>,
}

impl<'a> Future for GatedRecv<'a> {
    type Output =
        Result<ReceivedDatagram<BytesMut, GatedLink>, <MemoryLink<TokioClock> as Link>::RecvError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.inner.is_none()
            && this
                .link
                .gate
                .is_gated(this.link.inner.id().peer, cx.waker())
        {
            return Poll::Pending;
        }
        let inner = this.inner.get_or_insert_with(|| this.link.inner.recv());
        Pin::new(inner).poll(cx).map_ok(|dgram| {
            let (payload, arrival) = dgram.into_parts();
            ReceivedDatagram::new(
                payload,
                ArrivalFacts::new(this.link.clone(), arrival.at(), arrival.ecn()),
            )
        })
    }
}

impl Link for GatedLink {
    type Local = SocketAddr;
    type Peer = SocketAddr;
    type LentPayload<'a>
        = BytesMut
    where
        Self: 'a;
    type Instant = <MemoryLink<TokioClock> as Link>::Instant;
    type RecvError = <MemoryLink<TokioClock> as Link>::RecvError;
    type Recv<'a>
        = GatedRecv<'a>
    where
        Self: 'a;
    type Ended = <MemoryLink<TokioClock> as Link>::Ended;
    type MaxDatagramSizeError = <MemoryLink<TokioClock> as Link>::MaxDatagramSizeError;
    type SendError = <MemoryLink<TokioClock> as Link>::SendError;
    type Send<'a>
        = <MemoryLink<TokioClock> as Link>::Send<'a>
    where
        Self: 'a;
    type MaxDatagramSizeChanged = <MemoryLink<TokioClock> as Link>::MaxDatagramSizeChanged;
    type ConnectBesideError = &'static str;
    type ConnectBeside = PendOrReady;

    fn id(&self) -> &LinkId<Self::Local, Self::Peer> {
        self.inner.id()
    }

    fn connect_beside(&self, peer: SocketAddr) -> Option<Self::ConnectBeside> {
        match &self.blocked {
            BlockedConnectBeside::Pending {
                peer: target,
                polled,
                dropped,
            } if peer == *target => {
                return Some(PendOrReady::Pending {
                    polled: Arc::clone(polled),
                    dropped: Arc::clone(dropped),
                });
            }
            BlockedConnectBeside::RefuseOnce {
                fail,
                peer: target,
                attempts,
            } if peer == *target => {
                let mut times = attempts.lock().unwrap();
                times.push(tokio::time::Instant::now());
                if times.len() == 1 {
                    return fail.then_some(PendOrReady::Failed);
                }
            }
            _ => {}
        }
        Some(PendOrReady::Ready {
            fut: self.inner.connect_beside(peer)?,
            gate: Arc::clone(&self.gate),
            blocked: self.blocked.clone(),
        })
    }

    fn may_mark_ecn(&self) -> bool {
        self.inner.may_mark_ecn()
    }

    fn max_datagram_size(&self) -> Result<usize, Self::MaxDatagramSizeError> {
        self.inner.max_datagram_size()
    }

    fn recv(&self) -> Self::Recv<'_> {
        GatedRecv {
            link: self,
            inner: None,
        }
    }

    fn ended(&self) -> Self::Ended {
        self.inner.ended()
    }

    fn send<'a>(&self, batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        self.inner.send(batch)
    }

    fn max_datagram_size_changed(&self) -> Self::MaxDatagramSizeChanged {
        self.inner.max_datagram_size_changed()
    }

    fn datagram_size_conclusion(&self) -> usize {
        self.inner.datagram_size_conclusion()
    }

    fn record_datagram_size_confirmed(&self, size: usize) {
        self.inner.record_datagram_size_confirmed(size);
    }

    fn record_datagram_size_lowered(&self, size: usize) {
        self.inner.record_datagram_size_lowered(size);
    }
}

struct GatedBinding {
    inner: MemoryBinding<TokioClock>,
    blocked: BlockedConnectBeside,
    gate: Arc<PeerRecvGate>,
}

struct GatedAccept<'a> {
    inner: <MemoryBinding<TokioClock> as AcceptingLinkBinding>::Accept<'a>,
    gate: Arc<PeerRecvGate>,
    blocked: BlockedConnectBeside,
}

impl Future for GatedAccept<'_> {
    type Output =
        Result<GatedLink, <MemoryBinding<TokioClock> as AcceptingLinkBinding>::AcceptError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        Pin::new(&mut this.inner)
            .poll(cx)
            .map_ok(|inner| GatedLink {
                inner,
                gate: Arc::clone(&this.gate),
                blocked: this.blocked.clone(),
            })
    }
}

enum PendOrReady {
    Failed,
    Pending {
        polled: Arc<AtomicBool>,
        dropped: Arc<AtomicBool>,
    },
    Ready {
        fut: <MemoryLink<TokioClock> as Link>::ConnectBeside,
        gate: Arc<PeerRecvGate>,
        blocked: BlockedConnectBeside,
    },
}

impl Future for PendOrReady {
    type Output = Result<GatedLink, &'static str>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.get_mut() {
            Self::Failed => Poll::Ready(Err("probe link failed")),
            Self::Pending { polled, .. } => {
                polled.store(true, Ordering::Release);
                let _ = cx.waker();
                Poll::Pending
            }
            Self::Ready { fut, gate, blocked } => Pin::new(fut)
                .poll(cx)
                .map_err(|never| match never {})
                .map_ok(|inner| GatedLink {
                    inner,
                    gate: Arc::clone(gate),
                    blocked: blocked.clone(),
                }),
        }
    }
}

impl Drop for PendOrReady {
    fn drop(&mut self) {
        if let Self::Pending { dropped, .. } = self {
            dropped.store(true, Ordering::Release);
        }
    }
}

impl LinkBinding for GatedBinding {
    type Link = GatedLink;
    type EndReason = <MemoryBinding<TokioClock> as LinkBinding>::EndReason;
    type Ended = <MemoryBinding<TokioClock> as LinkBinding>::Ended;

    fn id(&self) -> &BindingId {
        self.inner.id()
    }

    fn ended(&self) -> Self::Ended {
        self.inner.ended()
    }

    fn end(&self) {
        self.inner.end();
    }
}

impl AcceptingLinkBinding for GatedBinding {
    type AcceptError = <MemoryBinding<TokioClock> as AcceptingLinkBinding>::AcceptError;
    type Accept<'a>
        = GatedAccept<'a>
    where
        Self: 'a;

    fn accept(&self) -> Self::Accept<'_> {
        GatedAccept {
            inner: self.inner.accept(),
            gate: Arc::clone(&self.gate),
            blocked: self.blocked.clone(),
        }
    }
}

impl ConnectingLinkBinding for GatedBinding {
    type Remote = SocketAddr;
    type ConnectError = ConnectError;
    type Connect<'a>
        = GatedConnect
    where
        Self: 'a;

    fn connect(&self, remote: SocketAddr) -> Self::Connect<'_> {
        GatedConnect {
            inner: self.inner.connect(remote),
            gate: Arc::clone(&self.gate),
            blocked: self.blocked.clone(),
        }
    }
}

struct GatedConnect {
    inner: Ready<Result<MemoryLink<TokioClock>, ConnectError>>,
    gate: Arc<PeerRecvGate>,
    blocked: BlockedConnectBeside,
}

impl Future for GatedConnect {
    type Output = Result<GatedLink, ConnectError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        Pin::new(&mut this.inner)
            .poll(cx)
            .map_ok(|inner| GatedLink {
                inner,
                gate: Arc::clone(&this.gate),
                blocked: this.blocked.clone(),
            })
    }
}

struct GatedEndpoint;

impl EndpointChoices for GatedEndpoint {
    type Links = Sum![GatedLink];
    type Clock = TokioClock;
    type Crypto = AwsLcBackend;
    type Random = AwsLcBackend;
    type WallClock = SystemClock;
    type ConnectionIds = sakuya_endpoint_v1::issuer::generator::DeduplicatingConnectionIdGenerator<
        CountingConnectionIds,
    >;
    type Recognizer = ConnectionIdLengths;
    type Synchronization = InMemorySynchronization;
}

fn gated_config<S, C>(
    seed: u64,
    server: S::Config,
    client: C::Config,
) -> EndpointConfig<GatedEndpoint, S, C>
where
    S: sakuya_endpoint_v1::role::ServerRole<GatedEndpoint>,
    C: sakuya_endpoint_v1::role::ClientRole<GatedEndpoint>,
{
    EndpointConfig {
        server,
        client,
        clock: TokioClock,
        crypto: AwsLcBackend,
        random: AwsLcBackend,
        wall_clock: SystemClock,
        connection_ids: DeduplicatingConnectionIdGenerator::new(
            CountingConnectionIds(Arc::new(AtomicU64::new(seed))),
            ConnectionIdLimits {
                total: NonZeroUsize::new(1024).unwrap(),
                attempts: NonZeroUsize::new(1).unwrap(),
            },
        ),
        recognizer: ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    }
}

type PendingServerChoices =
    ServerConnectionChoices<GatedEndpoint, Host, ServerStarts, AeadNewTokenIssuer<AwsLcBackend>>;
type PendingEndpointParts = List![
    v1::Part,
    PassThroughPart<mp::Part>,
    PassThroughPart<YukariPart>
];
struct PendingServerComposition;
type PendingServer = AcceptingServer<
    PendingServerComposition,
    PendingEndpointParts,
    ServerStarts,
    AeadAddressTokens<AwsLcBackend>,
    LoadStatelessRetryPolicy,
>;

sakuya_connection::composition!(impl for PendingServerComposition: server PendingServerChoices, [v1::Part, mp::Part, yukari_connection::Part]);

mod scenarios;
