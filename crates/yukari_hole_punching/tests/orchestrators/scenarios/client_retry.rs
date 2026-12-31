//! What the client does with a candidate it cannot start a path to: the link
//! declines the first attempt to reach it, or the connection refuses the link.

use super::*;
use crate::orchestrators::fixtures::{
    BaseEndpointParts, BaseHost, CountingConnectionIds, InMemory, InMemorySynchronization, Primary,
    max_candidates,
};
use bytes::BytesMut;
use core::{
    future::Ready,
    num::{NonZeroU32, NonZeroUsize},
};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::need::Cap;
use nitori_hetero::sum::Sum;
use sakuya_connection::{
    connection_driver::Connection,
    v1::{self, application_handles::entry::ConnectionLoan},
};
use sakuya_connection_multipath as mp;
use sakuya_datagram_routing_v1::route::recognizer::ConnectionIdLengths;
use sakuya_endpoint_v1::{
    choices::EndpointChoices,
    config::{EndpointConfig, PreferredAddressConfig},
    endpoint::{BindingHandle, Endpoint},
    issuer::generator::{ConnectionIdLimits, DeduplicatingConnectionIdGenerator},
    role::{ClientConnectionChoices, ConnectingClient},
};
use sakuya_link::{
    ArrivalFacts, BindingId, ConnectingLinkBinding, Link, LinkBinding, LinkId, OutgoingDatagram,
    ReceivedDatagram,
};
use sakuya_test_support::network::{ConnectError, MemoryBinding};
use sakuya_wire_v1::{
    connection_id::ConnectionIdLength,
    transport_parameters::{
        disable_active_migration::DisableActiveMigration,
        preferred_address::PreferredAddressFamilies,
    },
};
use std::sync::{Mutex, atomic::AtomicU64};
use tokio::task::JoinHandle;
use yukari_address::{
    external_lookup::{ExternalAddressLookup, ObservationVersion},
    network_change::LocalNetworkChanges,
};
use yukari_connection::capabilities::YukariConnectionExt as _;
use yukari_connection::{
    YukariArgs,
    capabilities::{YukariClientCap, YukariEntityCap},
    policy::AddressFilterPolicy,
    publish_table::PublishedCandidate,
    quota::ProbeQuotaConfig,
};
use yukari_wire::reachability::Reachability;

#[derive(Clone)]
pub struct Observations([SocketAddr; 2]);

impl ExternalAddressLookup<NoAddressLink> for Observations {
    type WaitChange<'a> = Ready<Option<ObservationVersion>>;

    fn observation_version(&self, _: &SocketAddr) -> ObservationVersion {
        ObservationVersion::from(core::num::NonZeroU64::MIN)
    }

    fn visit_external_addresses(
        &self,
        _: &SocketAddr,
        visit: impl FnMut(&SocketAddr),
    ) -> ObservationVersion {
        self.0.iter().for_each(visit);
        ObservationVersion::from(core::num::NonZeroU64::MIN)
    }

    fn wait_external_change<'a>(
        &'a self,
        _: &'a SocketAddr,
        _: ObservationVersion,
    ) -> Self::WaitChange<'a> {
        core::future::ready(None)
    }
}

#[derive(Clone, Debug)]
struct Watched {
    peer: SocketAddr,
    declines_first: bool,
    attempts: Arc<Mutex<Vec<tokio::time::Instant>>>,
}

#[derive(Clone, Debug)]
struct RetryLink {
    inner: MemoryLink<TokioClock>,
    watched: Watched,
}

impl Link for RetryLink {
    type Local = SocketAddr;
    type Peer = SocketAddr;
    type LentPayload<'a>
        = BytesMut
    where
        Self: 'a;
    type Instant = <MemoryLink<TokioClock> as Link>::Instant;
    type RecvError = <MemoryLink<TokioClock> as Link>::RecvError;
    type Recv<'a> =
        impl Future<Output = Result<ReceivedDatagram<BytesMut, Self>, Self::RecvError>> + 'a;
    type Ended = <MemoryLink<TokioClock> as Link>::Ended;
    type MaxDatagramSizeError = <MemoryLink<TokioClock> as Link>::MaxDatagramSizeError;
    type SendError = <MemoryLink<TokioClock> as Link>::SendError;
    type Send<'a>
        = <MemoryLink<TokioClock> as Link>::Send<'a>
    where
        Self: 'a;
    type MaxDatagramSizeChanged = <MemoryLink<TokioClock> as Link>::MaxDatagramSizeChanged;
    type ConnectBesideError = <MemoryLink<TokioClock> as Link>::ConnectBesideError;
    type ConnectBeside = impl Future<Output = Result<Self, Self::ConnectBesideError>>;

    fn id(&self) -> &LinkId<Self::Local, Self::Peer> {
        self.inner.id()
    }

    fn connect_beside(&self, peer: SocketAddr) -> Option<Self::ConnectBeside> {
        if peer == self.watched.peer {
            let mut times = self.watched.attempts.lock().unwrap();
            times.push(tokio::time::Instant::now());
            if self.watched.declines_first && times.len() == 1 {
                return None;
            }
        }
        let connect = self.inner.connect_beside(peer)?;
        let watched = self.watched.clone();
        Some(async move {
            let inner = connect.await?;
            Ok(RetryLink { inner, watched })
        })
    }

    fn may_mark_ecn(&self) -> bool {
        self.inner.may_mark_ecn()
    }

    fn max_datagram_size(&self) -> Result<usize, Self::MaxDatagramSizeError> {
        self.inner.max_datagram_size()
    }

    fn recv(&self) -> Self::Recv<'_> {
        async move {
            let (payload, arrival) = self.inner.recv().await?.into_parts();
            Ok(ReceivedDatagram::new(
                payload,
                ArrivalFacts::new(self.clone(), arrival.at(), arrival.ecn()),
            ))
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

struct RetryBinding {
    inner: MemoryBinding<TokioClock>,
    watched: Watched,
}

impl LinkBinding for RetryBinding {
    type Link = RetryLink;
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

impl ConnectingLinkBinding for RetryBinding {
    type Remote = SocketAddr;
    type ConnectError = ConnectError;
    type Connect<'a> = impl Future<Output = Result<RetryLink, ConnectError>> + 'a;

    fn connect(&self, remote: SocketAddr) -> Self::Connect<'_> {
        async move {
            let inner = self.inner.connect(remote).await?;
            Ok(RetryLink {
                inner,
                watched: self.watched.clone(),
            })
        }
    }
}

struct RetryEndpoint;

impl EndpointChoices for RetryEndpoint {
    type Links = Sum![RetryLink];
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

fn retry_config(seed: u64) -> EndpointConfig<RetryEndpoint> {
    EndpointConfig {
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

type RetryChoices = ClientConnectionChoices<RetryEndpoint, BaseHost, ClientTokens, ContinueOnRetry>;
struct RetryComposition;
sakuya_connection::composition!(impl for RetryComposition: client RetryChoices, [v1::Part, mp::Part, yukari_connection::Part]);
type RetryClient =
    ConnectingClient<RetryComposition, BaseEndpointParts, ClientTokens, ContinueOnRetry>;

type Handle<C> = ConnectionHandle<Rc<RefCell<Connection<C>>>>;

/// A connection whose client records when it asks a link for one to the
/// watched candidate.
struct Watching {
    net: MemoryNetwork<TokioClock>,
    server_conn: Handle<BaseServerComposition>,
    client_conn: Handle<RetryComposition>,
    attempts: Arc<Mutex<Vec<tokio::time::Instant>>>,
    incoming: crate::host::Incoming<InMemory>,
    client_handle: Rc<BindingHandle<RetryBinding, RetryEndpoint>>,
    server_endpoint: Endpoint<InMemory>,
    client_endpoint: Endpoint<RetryEndpoint>,
    tasks: Vec<JoinHandle<()>>,
}

impl Watching {
    /// Starts the connection to `server_addr` from `client_addr`, whose links
    /// watch `peer`, runs the client's orchestrator beside its links, and
    /// waits until the server can publish.
    async fn start<N>(
        addresses: [SocketAddr; 2],
        peer: SocketAddr,
        declines_first: bool,
        server_v1: sakuya_endpoint_v1::v1::ConnectionConfig<BaseServerChoices, BaseParts>,
        observations: Observations,
        network_changes: N,
    ) -> Self
    where
        N: LocalNetworkChanges + 'static,
    {
        let mut watching = Self::connect(addresses, peer, declines_first, server_v1, None).await;
        watching
            .tasks
            .push(tokio::task::spawn_local(drive_client_beside::<
                _,
                NoAddressLink,
                _,
                _,
            >(
                watching.client_conn.clone(),
                OrchestratorConfig::standard(),
                network_changes,
                observations,
            )));
        watching.ready().await;
        watching
    }

    /// Starts the connection without an orchestrator. The server advertises
    /// `preferred` as its preferred address.
    async fn connect(
        [server_addr, client_addr]: [SocketAddr; 2],
        peer: SocketAddr,
        declines_first: bool,
        server_v1: sakuya_endpoint_v1::v1::ConnectionConfig<BaseServerChoices, BaseParts>,
        preferred: Option<PreferredAddressFamilies>,
    ) -> Self {
        let net = MemoryNetwork::new(TokioClock, 78, server_addr, Impairments::default());
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let client_binding = RetryBinding {
            inner: net.bind(client_addr),
            watched: Watched {
                peer,
                declines_first,
                attempts: attempts.clone(),
            },
        };

        let mut server_cfg = ServerConnectionConfig::new(
            server_crypto_capacities(),
            thresholds(),
            list![server_v1, multipath_args(true), standard_entity_yukari(),],
        )
        .unwrap();
        server_cfg.preferred_address = preferred.map(PreferredAddressConfig::Required);
        let crate::host::Listening {
            endpoint: server_endpoint,
            mut incoming,
            service,
        } = crate::host::server(
            endpoint_config(0x5e5e_7700_0000_0000),
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
            ),
            crate::orchestrators::fixtures::DEADLINE,
        );
        let (_, server_binding_driver) = server_endpoint
            .add_accepting_binding::<_, Primary>(
                net.bind(server_addr),
                BindingDeclarations::default(),
            )
            .unwrap();

        let client_cfg = ClientConfig::new(
            client_crypto_capacities(),
            thresholds(),
            list![
                v1_config!(RetryChoices, BaseParts),
                multipath_args(true),
                YukariArgs::client(
                    max_candidates(8),
                    ProbeQuotaConfig::standard(),
                    AddressFilterPolicy::new(false)
                ),
            ],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let client_endpoint = crate::host::client(retry_config(0xc11e_7700_0000_0000));
        let (client_handle, client_binding_driver) = client_endpoint
            .add_connect_only_binding(client_binding, BindingDeclarations::default())
            .unwrap();

        let mut tasks = vec![
            service,
            spawn_binding_driver(server_binding_driver),
            spawn_binding_driver(client_binding_driver),
        ];

        let outgoing = within(
            "client takes initial link",
            client_handle.connect_link(server_addr),
        )
        .await
        .unwrap();
        let outgoing = outgoing.configure::<RetryClient>(client_cfg, target());
        let sakuya_test_support::driving::SharedStart {
            connection: client_state,
            driver: client_work,
        } = crate::host::share(
            outgoing.start().unwrap(),
            crate::host::client_handshake(crate::host::client_tickets()),
        );
        let client_conn =
            ConnectionHandle::new(client_state.clone()).expect("shared driver already claimed");
        tasks.push(crate::host::spawn(client_work));

        let Some(input) = within("incoming connection", incoming.recv()).await else {
            panic!("server stopped accepting");
        };
        let started = input.start::<BaseServer>(server_cfg).unwrap();
        let sakuya_test_support::driving::SharedStart {
            connection: server_state,
            driver: server_work,
        } = crate::host::share(started, crate::host::server_handshake());
        let server_conn =
            ConnectionHandle::new(server_state.clone()).expect("shared driver already claimed");
        tasks.push(crate::host::spawn(server_work));

        Self {
            net,
            server_conn,
            client_conn,
            attempts,
            incoming,
            client_handle: Rc::new(client_handle),
            server_endpoint,
            client_endpoint,
            tasks,
        }
    }

    /// Waits until the server can publish.
    async fn ready(&self) {
        within("client handshake", self.client_conn.handshake_completed())
            .await
            .unwrap();
        within("server handshake", self.server_conn.handshake_completed())
            .await
            .unwrap();
        wait_until("entity ready to publish", || {
            self.server_conn
                .lend_connection::<Cap<YukariEntityCap<BaseServerChoices, BaseParts>>, (), _>(
                    |loan| matches!(loan, ConnectionLoan::Live(g) if g.negotiation().is_some()),
                )
        })
        .await;
    }

    /// Publishes `addresses`, each to be reached by punching.
    fn publish(&self, addresses: &[SocketAddr]) {
        let desired: Vec<_> = addresses
            .iter()
            .map(|&address| PublishedCandidate {
                address,
                reachability: Reachability::Punch,
            })
            .collect();
        self.server_conn
            .lend_yukari::<Cap<YukariEntityCap<BaseServerChoices, BaseParts>>, _>(|l| {
                let ConnectionLoan::Live(mut g) = l else {
                    panic!("server ended");
                };
                g.sync_desired(&desired).unwrap();
            });
    }

    /// The generation at which the client holds `candidate`.
    fn generation(&self, candidate: SocketAddr) -> Option<sakuya_var_int::VarInt> {
        self.client_conn
            .lend_connection::<Cap<YukariClientCap<RetryChoices, BaseParts>>, (), _>(|l| {
                let ConnectionLoan::Live(mut g) = l else {
                    panic!("client ended");
                };
                g.candidates()?
                    .effective_candidates()
                    .into_iter()
                    .find(|entry| entry.address == candidate)
                    .map(|entry| entry.generation)
            })
    }

    /// Waits for the second attempt and checks that the first one's failure
    /// put it off for the initial backoff.
    async fn retried_after_backoff(&self) {
        wait_until("client retries the watched candidate", || {
            self.attempts.lock().unwrap().len() >= 2
        })
        .await;
        let times = self.attempts.lock().unwrap();
        assert_eq!(times.len(), 2);
        let delay = times[1] - times[0];
        assert!(delay >= Duration::from_secs(2), "retried after {delay:?}");
        assert!(delay < Duration::from_secs(3), "retried after {delay:?}");
    }

    async fn finish(self) {
        self.client_conn.close(AppClose(0));
        let _ = within("client closed on shutdown", self.client_conn.closed()).await;
        drop((self.incoming, self.client_handle));
        self.server_endpoint.close();
        self.client_endpoint.close();
        for task in self.tasks {
            within("driver task ended", task).await.unwrap();
        }
    }
}

#[test]
fn client_backs_off_after_unavailable_link_and_pairs_with_public_observation() {
    run(async {
        let server_addr = addr("198.51.100.1:443");
        let candidate = addr("198.51.100.2:443");
        let private = addr("10.0.0.2:50001");
        let public = addr("192.0.2.1:50002");
        let mut watching = Watching::start(
            [server_addr, addr("10.0.0.1:50000")],
            candidate,
            true,
            v1_config!(BaseServerChoices, BaseParts),
            Observations([private, public]),
            (),
        )
        .await;
        let published = shared_address_table::<NoAddressLink>();
        published
            .writer
            .set_local_punch_addresses([LocalPunchAddress {
                address: candidate,
                local: server_addr,
            }]);
        watching
            .tasks
            .push(tokio::task::spawn_local(drive_entity_probes(
                watching.server_conn.clone(),
                published.reader,
            )));
        watching.publish(&[candidate]);

        // The first lookup returns None. Only a later retry can send the probe.
        watching.retried_after_backoff().await;

        // The candidate has no listener. The entity must learn the second
        // observation from PAIR_PATH, not from a direct packet on that path.
        let net = &watching.net;
        wait_until("client sends its direct probe", || {
            !net.sent_to(candidate).is_empty()
        })
        .await;
        wait_until("entity probes the public observation", || {
            !net.sent_to(public).is_empty()
        })
        .await;
        assert!(net.sent_to(private).is_empty());

        watching.finish().await;
    });
}

/// RFC 10069 §2.2: with disable_active_migration the peer forbids new paths
/// to the address of the handshake, but not to its other addresses. Nothing
/// lifts that during the connection.
#[test]
fn client_asks_once_for_a_link_to_a_forbidden_handshake_address_and_keeps_trying_another() {
    run(async {
        let handshake = addr("198.51.100.1:443");
        let other = addr("198.51.100.2:443");
        let table = shared_address_table::<NoAddressLink>();
        let watching = Watching::start(
            [handshake, addr("10.0.0.1:50000")],
            handshake,
            false,
            v1_config!(BaseServerChoices, BaseParts, DisableActiveMigration),
            Observations([addr("10.0.0.2:50001"), addr("192.0.2.1:50002")]),
            table.reader.clone(),
        )
        .await;
        let asked = || watching.attempts.lock().unwrap().len();
        let probed = || watching.net.sent_to(other).len();
        watching.publish(&[handshake, other]);

        wait_until("client probes the other candidate", || probed() > 0).await;
        assert_eq!(asked(), 1);

        let before = probed();
        tokio::time::sleep(OrchestratorConfig::standard().retry_backoff_max() * 4).await;
        assert!(probed() > before, "the other candidate is not retried");
        assert_eq!(asked(), 1, "asked again after a backoff");

        let before = probed();
        table.writer.notify_network_change();
        wait_until("the network change retries the other candidate", || {
            probed() > before
        })
        .await;
        assert_eq!(asked(), 1, "asked again after a network change");

        let first = watching.generation(handshake);
        assert!(first.is_some());
        watching.publish(&[other]);
        watching.publish(&[handshake, other]);
        wait_until("client receives the new generation", || {
            watching.generation(handshake) > first
        })
        .await;
        tokio::time::sleep(OrchestratorConfig::standard().retry_backoff_max() * 2).await;
        assert_eq!(asked(), 1, "asked again for a new generation");

        watching.finish().await;
    });
}

mod preferred_address;
