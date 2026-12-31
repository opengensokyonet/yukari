//! The connection every scenario starts from, and its teardown.

use super::*;
use core::num::NonZeroU64;
use sakuya_connection_multipath::{
    MultipathConnectionArgs,
    paths::budget::{OnePathAtATime, PathBudget},
};
use sakuya_wire_v1::transport_parameters::disable_active_migration::DisableActiveMigration;
use yukari_connection::capabilities::YukariConnectionExt as _;

const fn v4(ip: Ipv4Addr, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(ip), port)
}

pub(super) const SERVER_ADDR: SocketAddr = v4(Ipv4Addr::new(198, 51, 100, 1), 443);
pub(super) const CLIENT_ADDR: SocketAddr = v4(Ipv4Addr::new(192, 0, 2, 1), 50000);
pub(super) const CLIENT_ADDR_2: SocketAddr = v4(Ipv4Addr::new(192, 0, 2, 2), 50001);
pub(super) const CLIENT_ADDR_3: SocketAddr = v4(Ipv4Addr::new(192, 0, 2, 3), 50002);

type DialConfig = ClientConfig<ClientChoices, BaseEndpointParts, ClientTokens, ContinueOnRetry>;
type EntityConfig = ServerConnectionConfig<PendingServerChoices, PendingEndpointParts>;
type ClientState = Rc<RefCell<Connection<BaseClientComposition>>>;
type EntityState = Rc<RefCell<Connection<PendingServerComposition>>>;
pub(super) type ClientConnection = ConnectionHandle<ClientState>;
pub(super) type EntityConnection = ConnectionHandle<EntityState>;
type ClientBinding = BindingHandle<MemoryBinding<TokioClock>, InMemory>;

/// An established connection with yukari enabled, one Punch candidate
/// published and paths 1 and 2 prepared. The server holds back whatever
/// arrives from the second and third client addresses.
pub(super) struct Probing {
    pub(super) net: MemoryNetwork<TokioClock>,
    pub(super) gate: Arc<PeerRecvGate>,
    pub(super) table: SharedAddressTable<NoAddressLink>,
    pub(super) server_endpoint: Endpoint<GatedEndpoint>,
    incoming: crate::host::Incoming<GatedEndpoint>,
    client_endpoint: Endpoint<InMemory>,
    client_handle: ClientBinding,
    // The bindings of the second and third client addresses.
    _sources: [ClientBinding; 2],
    server_state: EntityState,
    pub(super) server_conn: EntityConnection,
    client_state: ClientState,
    pub(super) client_conn: ClientConnection,
    pub(super) tasks: Vec<JoinHandle<()>>,
}

/// The request made by the first pairing, and one wait for its decision.
pub(super) struct FirstProbe {
    pub(super) path: PathId,
    pub(super) request: EntityProbe<std::time::Instant>,
    pub(super) wait: ObserverChanged,
}

struct ServerSide {
    endpoint: Endpoint<GatedEndpoint>,
    incoming: crate::host::Incoming<GatedEndpoint>,
    config: EntityConfig,
    tasks: [JoinHandle<()>; 2],
}

/// What both ends or the client bring to the connection besides the standard
/// configuration.
pub(super) struct Terms {
    /// The most paths open at once.
    pub(super) paths: u64,
    /// Whether the client sends `disable_active_migration`.
    pub(super) client_stays: bool,
    pub(super) client: YukariArgs,
}

impl Terms {
    fn multipath(&self) -> MultipathConnectionArgs {
        MultipathConnectionArgs {
            budget: Some(PathBudget::new(NonZeroU64::new(self.paths).unwrap(), None).unwrap()),
            policy: OnePathAtATime,
        }
    }
}

fn listen(
    net: &MemoryNetwork<TokioClock>,
    blocked: BlockedConnectBeside,
    gate: Arc<PeerRecvGate>,
    entity: YukariArgs,
    terms: &Terms,
) -> ServerSide {
    let server_binding = GatedBinding {
        inner: net.bind(SERVER_ADDR),
        blocked,
        gate,
    };
    let config = ServerConnectionConfig::new(
        ServerCryptoReceiveCapacities {
            initial: 16 * 1024 + 4,
            handshake: 4096,
        },
        thresholds(),
        list![
            v1_config!(PendingServerChoices, Parts),
            terms.multipath(),
            entity,
        ],
    )
    .unwrap();
    let crate::host::Listening {
        endpoint,
        incoming,
        service,
    } = crate::host::server(
        gated_config(0x5e5e_7700_0000_0000),
        aead_tokens(),
        LoadStatelessRetryPolicy::new(
            CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
        ),
        crate::orchestrators::fixtures::DEADLINE,
    );
    let (_, server_binding_driver) = endpoint
        .add_accepting_binding(server_binding, BindingDeclarations::default())
        .unwrap();
    ServerSide {
        endpoint,
        incoming,
        config,
        tasks: [service, spawn_binding_driver(server_binding_driver)],
    }
}

struct ClientSide {
    endpoint: Endpoint<InMemory>,
    handle: ClientBinding,
    config: DialConfig,
    task: JoinHandle<()>,
}

fn dialer(net: &MemoryNetwork<TokioClock>, terms: Terms) -> ClientSide {
    let v1 = if terms.client_stays {
        v1_config!(ClientChoices, Parts, DisableActiveMigration)
    } else {
        v1_config!(ClientChoices, Parts)
    };
    let config = ClientConfig::new(
        ClientCryptoReceiveCapacities {
            initial: 16 * 1024 + 4,
            handshake: 64 * 1024 + 4,
            one_rtt: 16 * 1024 + 4,
        },
        thresholds(),
        list![v1, terms.multipath(), terms.client],
        ClientTokens::new(),
        ContinueOnRetry,
    )
    .unwrap();
    let endpoint = crate::host::client(endpoint_config(0xc11e_7700_0000_0000));
    let (handle, driver) = endpoint
        .add_connect_only_binding::<_, Primary>(
            net.bind(CLIENT_ADDR),
            BindingDeclarations::default(),
        )
        .unwrap();
    ClientSide {
        endpoint,
        handle,
        config,
        task: spawn_binding_driver(driver),
    }
}

async fn start_client(
    handle: &ClientBinding,
    config: DialConfig,
    tasks: &mut Vec<JoinHandle<()>>,
) -> ClientState {
    let outgoing = within(
        "client takes initial link",
        handle.connect_link(SERVER_ADDR),
    )
    .await
    .unwrap();
    let outgoing = outgoing.configure::<Client>(config, target());
    let sakuya_test_support::driving::SharedStart { connection, driver } = crate::host::share(
        outgoing.start().unwrap(),
        crate::host::client_handshake(crate::host::client_tickets()),
    );
    tasks.push(crate::host::spawn(driver));
    connection
}

async fn accept(
    incoming: &mut crate::host::Incoming<GatedEndpoint>,
    config: EntityConfig,
    tasks: &mut Vec<JoinHandle<()>>,
) -> EntityState {
    let Some(input) = within("incoming connection", incoming.recv()).await else {
        panic!("server stopped accepting");
    };
    let started = input.start::<PendingServer>(config).unwrap();
    let sakuya_test_support::driving::SharedStart { connection, driver } =
        crate::host::share(started, crate::host::server_handshake());
    tasks.push(crate::host::spawn(driver));
    connection
}

async fn negotiated(client_conn: &ClientConnection, server_conn: &EntityConnection) {
    within("client handshake", client_conn.handshake_completed())
        .await
        .unwrap();
    within("server handshake", server_conn.handshake_completed())
        .await
        .unwrap();
    wait_until("yukari enabled on both ends", || {
        client_conn.lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(
            |l| match l {
                ConnectionLoan::Live(mut g) => g.negotiation().is_some(),
                _ => false,
            },
        ) && server_conn
            .lend_connection::<Cap<YukariEntityCap<PendingServerChoices, Parts>>, (), _>(
                |l| match l {
                    ConnectionLoan::Live(g) => g.negotiation().is_some(),
                    _ => false,
                },
            )
    })
    .await;
}

async fn publish_punch(server_conn: &EntityConnection, client_conn: &ClientConnection) {
    let punch = PublishedCandidate {
        address: SERVER_ADDR,
        reachability: Reachability::Punch,
    };
    server_conn.lend_yukari::<Cap<YukariEntityCap<PendingServerChoices, Parts>>, _>(|l| {
        let ConnectionLoan::Live(mut g) = l else {
            panic!("server ended");
        };
        g.sync_desired(&[punch]).unwrap();
    });
    wait_until("client receives Punch candidate", || {
        client_conn.lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(
            |l| match l {
                ConnectionLoan::Live(mut g) => g
                    .candidates()
                    .is_some_and(|c| c.effective_candidates().len() == 1),
                _ => false,
            },
        )
    })
    .await;
}

async fn add_source(
    net: &MemoryNetwork<TokioClock>,
    client_endpoint: &Endpoint<InMemory>,
    client_state: &ClientState,
    local: SocketAddr,
    tasks: &mut Vec<JoinHandle<()>>,
) -> ClientBinding {
    let (handle, driver) = client_endpoint
        .add_connect_only_binding::<_, Primary>(net.bind(local), BindingDeclarations::default())
        .unwrap();
    tasks.push(spawn_binding_driver(driver));
    attach_client_source(client_state, &handle).await;
    handle
}

async fn take_link(what: &str, handle: &ClientBinding) -> LinkOf<InMemory> {
    within(what, handle.connect_link(SERVER_ADDR))
        .await
        .unwrap()
        .link()
        .clone()
}

async fn paths_prepared(client_state: &ClientState) {
    wait_until("client paths 1 and 2 prepared", || {
        path_state(client_state, PathId::new(1)) == Some(PathState::Prepared)
            && path_state(client_state, PathId::new(2)) == Some(PathState::Prepared)
    })
    .await;
}

pub(super) fn pending_probe(
    server_conn: &EntityConnection,
    path: PathId,
) -> Option<EntityProbe<std::time::Instant>> {
    server_conn.lend_connection::<Cap<YukariEntityCap<PendingServerChoices, Parts>>, (), _>(
        |loan| match loan {
            ConnectionLoan::Live(guard) => guard
                .pending_probes()
                .into_iter()
                .find(|probe| probe.path_id() == path),
            ConnectionLoan::Ended(_) => None,
        },
    )
}

/// Waits for the server to poll a `connect_beside` that stays pending.
pub(super) async fn await_pending_take(polled: &AtomicBool, dropped: &AtomicBool) {
    wait_until("server polls pending connect_beside for PathId(1)", || {
        polled.load(Ordering::Acquire)
    })
    .await;
    assert!(!dropped.load(Ordering::Acquire));
}

impl Probing {
    /// Returns the connection with the links of the second and third client
    /// addresses, one for each pairing.
    pub(super) async fn start(
        blocked: BlockedConnectBeside,
        entity: YukariArgs,
    ) -> (Self, LinkOf<InMemory>, LinkOf<InMemory>) {
        let terms = Terms {
            paths: 4,
            client_stays: false,
            client: standard_client_yukari(8),
        };
        Self::start_on(terms, blocked, entity).await
    }

    /// [`Self::start`] on the given terms.
    pub(super) async fn start_on(
        terms: Terms,
        blocked: BlockedConnectBeside,
        entity: YukariArgs,
    ) -> (Self, LinkOf<InMemory>, LinkOf<InMemory>) {
        let net = MemoryNetwork::new(TokioClock, 77, SERVER_ADDR, Impairments::default());
        let gate = Arc::new(PeerRecvGate::default());
        gate.block(CLIENT_ADDR_2);
        gate.block(CLIENT_ADDR_3);

        let mut server = listen(&net, blocked, Arc::clone(&gate), entity, &terms);
        let client = dialer(&net, terms);
        let mut tasks = Vec::from(server.tasks);
        tasks.push(client.task);

        let client_state = start_client(&client.handle, client.config, &mut tasks).await;
        let client_conn =
            ConnectionHandle::new(client_state.clone()).expect("shared driver already claimed");
        let server_state = accept(&mut server.incoming, server.config, &mut tasks).await;
        let server_conn =
            ConnectionHandle::new(server_state.clone()).expect("shared driver already claimed");
        negotiated(&client_conn, &server_conn).await;

        let table = shared_address_table::<NoAddressLink>();
        table.writer.set_local_punch_addresses([LocalPunchAddress {
            address: SERVER_ADDR,
            local: SERVER_ADDR,
        }]);
        publish_punch(&server_conn, &client_conn).await;

        let handle_2 = add_source(
            &net,
            &client.endpoint,
            &client_state,
            CLIENT_ADDR_2,
            &mut tasks,
        )
        .await;
        assert_live_source(&client_conn, CLIENT_ADDR_2);
        let link_2 = take_link("link 2", &handle_2).await;
        let handle_3 = add_source(
            &net,
            &client.endpoint,
            &client_state,
            CLIENT_ADDR_3,
            &mut tasks,
        )
        .await;
        let link_3 = take_link("link 3", &handle_3).await;
        paths_prepared(&client_state).await;

        let probing = Self {
            net,
            gate,
            table,
            server_endpoint: server.endpoint,
            incoming: server.incoming,
            client_endpoint: client.endpoint,
            client_handle: client.handle,
            _sources: [handle_2, handle_3],
            server_state,
            server_conn,
            client_state,
            client_conn,
            tasks,
        };
        (probing, link_2, link_3)
    }

    /// Points the server's published Punch address at the local end `local`.
    pub(super) fn set_local(&self, local: SocketAddr) {
        self.table
            .writer
            .set_local_punch_addresses([LocalPunchAddress {
                address: SERVER_ADDR,
                local,
            }]);
    }

    pub(super) fn begin_pairing(&self, link: LinkOf<InMemory>, client_addr: SocketAddr) -> PathId {
        self.client_conn
            .lend_yukari::<Cap<YukariClientPairCap<ClientChoices, Parts>>, _>(|l| {
                let ConnectionLoan::Live(g) = l else {
                    panic!("client ended");
                };
                g.begin_pair_and_probe(
                    link,
                    pair_addrs(SERVER_ADDR, client_addr),
                    Reachability::Punch,
                    VarInt::from(1u8),
                )
            })
            .unwrap()
    }

    // Start PathId(1) toward blocked CLIENT_ADDR_2, then PathId(2) toward
    // CLIENT_ADDR_3. The server receive gate holds direct probes from both so
    // PAIR_PATH(1) and PAIR_PATH(2) reach the server while PathId(1) stays
    // Prepared.
    pub(super) async fn first_pairing(&self, link: LinkOf<InMemory>) -> FirstProbe {
        self.first_pairing_toward(link, CLIENT_ADDR_2).await
    }

    /// [`Self::first_pairing`] that names `client_addr` to the server.
    pub(super) async fn first_pairing_toward(
        &self,
        link: LinkOf<InMemory>,
        client_addr: SocketAddr,
    ) -> FirstProbe {
        let path = self.begin_pairing(link, client_addr);
        assert_eq!(path, PathId::new(1));
        let read = || pending_probe(&self.server_conn, path);
        wait_until("entity has the pending request", || read().is_some()).await;
        let request = read().unwrap();
        let EntityProbeObservation::Waiting(wait) = request.observe() else {
            panic!("the first probe should not have a decision yet");
        };
        let EntityProbeObservation::Waiting(cancelled) = read().unwrap().observe() else {
            panic!("a read must not consume the request");
        };
        drop(cancelled);
        FirstProbe {
            path,
            request,
            wait,
        }
    }

    pub(super) fn second_pairing(&self, link: LinkOf<InMemory>) -> PathId {
        let path = self.begin_pairing(link, CLIENT_ADDR_3);
        assert_eq!(path, PathId::new(2));
        path
    }

    pub(super) fn spawn_probes(&mut self) {
        self.tasks
            .push(tokio::task::spawn_local(drive_entity_probes(
                self.server_conn.clone(),
                self.table.reader.clone(),
            )));
    }

    pub(super) fn client_path_state(&self, path: PathId) -> Option<PathState> {
        path_state(&self.client_state, path)
    }

    pub(super) fn server_path_state(&self, path: PathId) -> Option<PathState> {
        path_state(&self.server_state, path)
    }

    pub(super) async fn second_probe_sent(&self) {
        wait_until("PathId(2) active probe is sent to client_addr_3", || {
            !self.net.sent_to(CLIENT_ADDR_3).is_empty()
        })
        .await;
    }

    /// Lets the third client address through, waits for both paths and shuts
    /// the connection down.
    pub(super) async fn open_both_paths(self, p1: PathId, p2: PathId) {
        self.gate.release(CLIENT_ADDR_3);

        wait_until("paths 1 and 2 open on both ends", || {
            path_state(&self.client_state, p1) == Some(PathState::Open)
                && self.server_path_state(p1) == Some(PathState::Open)
                && path_state(&self.client_state, p2) == Some(PathState::Open)
                && self.server_path_state(p2) == Some(PathState::Open)
        })
        .await;

        assert!(self.net.sent_to(auxiliary_peer()).is_empty());
        self.close_client().await;
        self.shutdown("driver task ended").await;
    }

    pub(super) async fn close_client(&self) {
        self.client_conn.close(AppClose(0));
        let _ = within("client closed on shutdown", self.client_conn.closed()).await;
    }

    /// Closes both endpoints and waits for every task, reporting one that
    /// does not end as `ended`.
    pub(super) async fn shutdown(self, ended: &str) {
        let Self {
            incoming,
            client_handle,
            server_endpoint,
            client_endpoint,
            tasks,
            ..
        } = self;
        drop((incoming, client_handle));
        server_endpoint.close();
        client_endpoint.close();
        for task in tasks {
            within(ended, task).await.unwrap();
        }
    }
}
