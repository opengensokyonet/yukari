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
use futures_core::Stream as _;
use kasen_handshake::{client::ticket::TakeOnceTicketMap, clock::SystemClock};
use nitori_clock_tokio::TokioClock;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, need::Cap};
use nitori_hetero::{list::List, list::list, sum::Sum, sum::Sum1};
use sakuya_connection::{
    kind::Open,
    prelude::{AwaitHandshake as _, CloseConnection as _},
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

use super::{
    fixtures::{
        AppClose, ClientChoices, ClientStarts, ClientTokens, CountingConnectionIds, Host, InMemory,
        InMemorySynchronization, Parts, ServerStarts, addr, aead_tokens, endpoint_config,
        multipath_args, run, spawn_binding_driver, standard_client_yukari, standard_entity_yukari,
        target, thresholds, wait_until, within,
    },
    support::pair_addrs,
};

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
        for waker in self.wakers.lock().unwrap().drain(..) {
            waker.wake();
        }
    }

    fn is_gated(&self, peer: SocketAddr, waker: &Waker) -> bool {
        if !self.gated.lock().unwrap().contains(&peer) {
            return false;
        }
        self.wakers.lock().unwrap().push(waker.clone());
        self.gated.lock().unwrap().contains(&peer)
    }
}

mod client_retry;

#[derive(Clone, Debug)]
enum BlockedConnectBeside {
    Pending {
        peer: SocketAddr,
        polled: Arc<AtomicBool>,
        dropped: Arc<AtomicBool>,
    },
    RefuseOnce {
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
    type ConnectBesideError = <MemoryLink<TokioClock> as Link>::ConnectBesideError;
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
                peer: target,
                attempts,
            } if peer == *target => {
                let mut times = attempts.lock().unwrap();
                times.push(tokio::time::Instant::now());
                if times.len() == 1 {
                    return None;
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
    type Output = Result<GatedLink, <MemoryLink<TokioClock> as Link>::ConnectBesideError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.get_mut() {
            Self::Pending { polled, .. } => {
                polled.store(true, Ordering::Release);
                let _ = cx.waker();
                Poll::Pending
            }
            Self::Ready { fut, gate, blocked } => {
                Pin::new(fut).poll(cx).map_ok(|inner| GatedLink {
                    inner,
                    gate: Arc::clone(gate),
                    blocked: blocked.clone(),
                })
            }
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

#[test]
fn n_m2_entity_active_probe_cancels_pending_connect_on_client_packet_arrival() {
    entity_probes(FirstProbe::Pending);
}

#[test]
fn entity_skips_an_unavailable_link_and_probes_the_next_client_address() {
    entity_probes(FirstProbe::Unavailable);
}

#[derive(Clone, Copy)]
enum FirstProbe {
    Pending,
    Unavailable,
}

fn entity_probes(first: FirstProbe) {
    run(async {
        let server_addr = addr("198.51.100.1:443");
        let client_addr = addr("192.0.2.1:50000");
        let client_addr_2 = addr("192.0.2.2:50001");
        let client_addr_3 = addr("192.0.2.3:50002");
        let net = MemoryNetwork::new(TokioClock, 77, server_addr, Impairments::default());

        let blocked_polled = Arc::new(AtomicBool::new(false));
        let blocked_dropped = Arc::new(AtomicBool::new(false));
        let gate = Arc::new(PeerRecvGate::default());
        gate.block(client_addr_2);
        gate.block(client_addr_3);

        let attempts = Arc::new(Mutex::new(Vec::new()));
        let server_binding = GatedBinding {
            inner: net.bind(server_addr),
            blocked: match first {
                FirstProbe::Pending => BlockedConnectBeside::Pending {
                    peer: client_addr_2,
                    polled: Arc::clone(&blocked_polled),
                    dropped: Arc::clone(&blocked_dropped),
                },
                FirstProbe::Unavailable => BlockedConnectBeside::RefuseOnce {
                    peer: client_addr_2,
                    attempts: attempts.clone(),
                },
            },
            gate: Arc::clone(&gate),
        };

        let server_cfg = ServerConfig::new(
            ServerStarts,
            ServerCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 4096,
            },
            thresholds(),
            list![
                v1_config!(PendingServerChoices, Parts),
                multipath_args(true),
                standard_entity_yukari(),
            ],
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
            ),
        )
        .unwrap();
        let (server_endpoint, server_reflow) =
            Endpoint::<GatedEndpoint, PendingServer, NoClient>::new(gated_config(
                0x5e5e_7700_0000_0000,
                server_cfg,
                (),
            ))
            .unwrap();
        let (_, server_binding_driver) = server_endpoint
            .add_accepting_binding(server_binding, BindingDeclarations::default())
            .unwrap();
        let mut incoming = server_endpoint.incoming();

        let client_cfg = ClientConfig::new(
            ClientStarts {
                tickets: Arc::new(TakeOnceTicketMap::new(
                    SystemClock,
                    Duration::from_secs(86_400),
                    4,
                )),
            },
            ClientCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 64 * 1024 + 4,
                one_rtt: 16 * 1024 + 4,
            },
            thresholds(),
            list![
                v1_config!(ClientChoices, Parts),
                multipath_args(true),
                standard_client_yukari(8),
            ],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let (client_endpoint, client_reflow) =
            Endpoint::<InMemory, NoServer, super::fixtures::Client>::new(endpoint_config(
                0xc11e_7700_0000_0000,
                (),
                client_cfg,
            ))
            .unwrap();
        let (client_handle, client_binding_driver) = client_endpoint
            .add_connect_only_binding(net.bind(client_addr), BindingDeclarations::default())
            .unwrap();

        let mut tasks = vec![
            tokio::task::spawn_local(server_reflow),
            spawn_binding_driver(server_binding_driver),
            tokio::task::spawn_local(client_reflow),
            spawn_binding_driver(client_binding_driver),
        ];

        let outgoing = within(
            "client takes initial link",
            client_handle.connect(server_addr, target()),
        )
        .await
        .unwrap();
        let client_state = Rc::new(RefCell::new(outgoing.start().unwrap()));
        let client_conn = ConnectionHandle::new(client_state.clone());
        tasks.push(tokio::task::spawn_local({
            let client_state = client_state.clone();
            async move {
                let _ = SharedConnectionDriver::new(client_state).await;
            }
        }));

        let Some(Incoming::Terminable(half)) = within(
            "incoming connection",
            core::future::poll_fn(|cx| Pin::new(&mut incoming).poll_next(cx)),
        )
        .await
        else {
            panic!("server stopped accepting");
        };
        let server_state = Rc::new(RefCell::new(half.accept().unwrap()));
        let server_conn = ConnectionHandle::new(server_state.clone());
        tasks.push(tokio::task::spawn_local({
            let server_state = server_state.clone();
            async move {
                let _ = SharedConnectionDriver::new(server_state).await;
            }
        }));

        within("client handshake", client_conn.handshake_completed())
            .await
            .unwrap();
        within("server handshake", server_conn.handshake_completed())
            .await
            .unwrap();
        wait_until("yukari enabled on both ends", || {
            client_conn.lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|l| {
                match l {
                    ConnectionLoan::Live(mut g) => g.negotiation().is_some(),
                    _ => false,
                }
            }) && server_conn
                .lend_connection::<Cap<YukariEntityCap<PendingServerChoices, Parts>>, (), _>(|l| {
                    match l {
                        ConnectionLoan::Live(g) => g.negotiation().is_some(),
                        _ => false,
                    }
                })
        })
        .await;

        let punch = PublishedCandidate {
            address: server_addr,
            local: Some(Sum1::V0(server_addr)),
            reachability: Reachability::Punch,
        };
        server_conn.lend_connection::<Cap<YukariEntityCap<PendingServerChoices, Parts>>, (), _>(
            |l| {
                let ConnectionLoan::Live(mut g) = l else {
                    panic!("server ended");
                };
                g.sync_desired(&[punch]).unwrap();
            },
        );
        wait_until("client receives Punch candidate", || {
            client_conn.lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|l| {
                match l {
                    ConnectionLoan::Live(mut g) => g
                        .candidates()
                        .is_some_and(|c| c.effective_candidates().len() == 1),
                    _ => false,
                }
            })
        })
        .await;

        let (handle_2, driver_2) = client_endpoint
            .add_connect_only_binding(net.bind(client_addr_2), BindingDeclarations::default())
            .unwrap();
        tasks.push(spawn_binding_driver(driver_2));
        let link_2 = within("link 2", handle_2.connect(server_addr, target()))
            .await
            .unwrap()
            .link()
            .clone();

        let (handle_3, driver_3) = client_endpoint
            .add_connect_only_binding(net.bind(client_addr_3), BindingDeclarations::default())
            .unwrap();
        tasks.push(spawn_binding_driver(driver_3));
        let link_3 = within("link 3", handle_3.connect(server_addr, target()))
            .await
            .unwrap()
            .link()
            .clone();

        wait_until("client paths 1 and 2 prepared", || {
            client_state
                .borrow_mut()
                .operate(&Open::<ClientChoices, Parts>::at(), |view| {
                    let paths = ViewField::<PathTableOf<ClientChoices>>::field(&view).paths()?;
                    Some(
                        paths.state(PathId::new(1)) == Some(PathState::Prepared)
                            && paths.state(PathId::new(2)) == Some(PathState::Prepared),
                    )
                })
                .unwrap()
                .flatten()
                == Some(true)
        })
        .await;

        // Start PathId(1) toward blocked client_addr_2, then PathId(2) toward client_addr_3.
        // Server receive gate holds direct probes from client_addr_2 and client_addr_3 so
        // PAIR_PATH(1) and PAIR_PATH(2) reach server while PathId(1) stays Prepared.
        let p1 = client_conn
            .lend_connection::<Cap<YukariClientPairCap<ClientChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(g) = l else {
                    panic!("client ended");
                };
                g.begin_pair_and_probe(
                    link_2,
                    pair_addrs(server_addr, client_addr_2),
                    Reachability::Punch,
                    VarInt::from(1u8),
                )
            })
            .unwrap();
        assert_eq!(p1, PathId::new(1));

        match first {
            FirstProbe::Pending => {
                wait_until("server polls pending connect_beside for PathId(1)", || {
                    blocked_polled.load(Ordering::Acquire)
                })
                .await;
                assert!(!blocked_dropped.load(Ordering::Acquire));
            }
            FirstProbe::Unavailable => {
                wait_until("server tries connect_beside for PathId(1)", || {
                    !attempts.lock().unwrap().is_empty()
                })
                .await;
            }
        }

        let p2 = client_conn
            .lend_connection::<Cap<YukariClientPairCap<ClientChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(g) = l else {
                    panic!("client ended");
                };
                g.begin_pair_and_probe(
                    link_3,
                    pair_addrs(server_addr, client_addr_3),
                    Reachability::Punch,
                    VarInt::from(1u8),
                )
            })
            .unwrap();
        assert_eq!(p2, PathId::new(2));

        let server_path_state = |path: PathId| {
            server_state
                .borrow_mut()
                .operate(&Open::<PendingServerChoices, Parts>::at(), |view| {
                    ViewField::<PathTableOf<PendingServerChoices>>::field(&view)
                        .paths()
                        .and_then(|paths| paths.state(path))
                })
                .unwrap()
                .flatten()
        };
        let client_path_state = |path: PathId| {
            client_state
                .borrow_mut()
                .operate(&Open::<ClientChoices, Parts>::at(), |view| {
                    ViewField::<PathTableOf<ClientChoices>>::field(&view)
                        .paths()
                        .and_then(|paths| paths.state(path))
                })
                .unwrap()
                .flatten()
        };
        if let FirstProbe::Pending = first {
            tokio::time::sleep(Duration::from_millis(15)).await;
            assert!(net.sent_to(client_addr_3).is_empty());
            assert!(!blocked_dropped.load(Ordering::Acquire));
            assert_eq!(server_path_state(p1), Some(PathState::Prepared));

            // Receiving the first client's direct probe cancels its pending connect.
            gate.release(client_addr_2);
            wait_until(
                "PathId(1) pending connect_fut is cancelled and dropped",
                || blocked_dropped.load(Ordering::Acquire),
            )
            .await;
        }
        wait_until("PathId(2) active probe is sent to client_addr_3", || {
            !net.sent_to(client_addr_3).is_empty()
        })
        .await;

        if let FirstProbe::Unavailable = first {
            // No packet from the first address was needed to unblock the second probe.
            assert_eq!(attempts.lock().unwrap().len(), 1);
            assert!(net.sent_to(client_addr_2).is_empty());
            assert_eq!(server_path_state(p1), Some(PathState::Prepared));
            gate.release(client_addr_2);
        }
        gate.release(client_addr_3);

        wait_until("paths 1 and 2 open on both ends", || {
            client_path_state(p1) == Some(PathState::Open)
                && server_path_state(p1) == Some(PathState::Open)
                && client_path_state(p2) == Some(PathState::Open)
                && server_path_state(p2) == Some(PathState::Open)
        })
        .await;

        client_conn.close(AppClose(0));
        let _ = within("client closed on shutdown", client_conn.closed()).await;
        drop((incoming, client_handle));
        server_endpoint.close();
        client_endpoint.close();
        for task in tasks {
            within("driver task ended", task).await.unwrap();
        }
    });
}
