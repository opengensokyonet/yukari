//! Client pairing through the built-in orchestrator and a link that refuses
//! the first attempt to reach the advertised address.

use super::*;
use crate::driver_tree::fixtures::{Server, ServerChoices, max_candidates};
use sakuya_endpoint_v1::role::{ClientConnectionChoices, ConnectingClient};
use yukari_address::external_lookup::ExternalAddressLookup;
use yukari_connection::{
    NoAddressLink, OrchestratorPart, YukariArgs, YukariOrchestratorArgs, YukariOrchestratorChoices,
    policy::{AddressFilterPolicy, OrchestratorConfig},
    quota::ProbeQuotaConfig,
};

#[derive(Clone)]
pub struct Observations([SocketAddr; 2]);

impl ExternalAddressLookup<NoAddressLink> for Observations {
    type WaitChange<'a> = Ready<Option<u64>>;

    fn observation_version(&self, _: &SocketAddr) -> u64 {
        0
    }

    fn visit_external_addresses(&self, _: &SocketAddr, visit: impl FnMut(&SocketAddr)) -> u64 {
        self.0.iter().for_each(visit);
        0
    }

    fn wait_external_change<'a>(&'a self, _: &'a SocketAddr, _: u64) -> Self::WaitChange<'a> {
        core::future::ready(None)
    }
}

impl YukariOrchestratorChoices for Host {
    type ExternalAddressLookup = Observations;
}

type RetryChoices =
    ClientConnectionChoices<GatedEndpoint, Host, ClientStarts, ClientTokens, ContinueOnRetry>;
type RetryParts = List![v1::Part, mp::Part, YukariPart, OrchestratorPart];
type RetryEndpointParts = List![
    v1::Part,
    PassThroughPart<mp::Part>,
    PassThroughPart<YukariPart>,
    PassThroughPart<OrchestratorPart>,
];
struct RetryComposition;
sakuya_connection::composition!(impl for RetryComposition: client RetryChoices, [v1::Part, mp::Part, yukari_connection::Part, yukari_connection::OrchestratorPart]);
type RetryClient = ConnectingClient<
    RetryComposition,
    RetryEndpointParts,
    ClientStarts,
    ClientTokens,
    ContinueOnRetry,
>;

#[test]
fn builtin_client_backs_off_after_unavailable_link_and_pairs_with_public_observation() {
    run(async {
        let server_addr = addr("198.51.100.1:443");
        let candidate = addr("198.51.100.2:443");
        let client_addr = addr("10.0.0.1:50000");
        let private = addr("10.0.0.2:50001");
        let public = addr("192.0.2.1:50002");
        let net = MemoryNetwork::new(TokioClock, 78, server_addr, Impairments::default());
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let client_binding = GatedBinding {
            inner: net.bind(client_addr),
            blocked: BlockedConnectBeside::RefuseOnce {
                peer: candidate,
                attempts: attempts.clone(),
            },
            gate: Arc::default(),
        };

        let server_cfg = ServerConfig::new(
            ServerStarts,
            ServerCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 4096,
            },
            thresholds(),
            list![
                v1_config!(ServerChoices, Parts),
                multipath_args(true),
                standard_entity_yukari(),
            ],
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
            ),
        )
        .unwrap();
        let (server_endpoint, server_reflow) = Endpoint::<InMemory, Server, NoClient>::new(
            endpoint_config(0x5e5e_7700_0000_0000, server_cfg, ()),
        )
        .unwrap();
        let (_, server_binding_driver) = server_endpoint
            .add_accepting_binding(net.bind(server_addr), BindingDeclarations::default())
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
                v1_config!(RetryChoices, RetryParts),
                multipath_args(true),
                YukariArgs::client(
                    max_candidates(8),
                    ProbeQuotaConfig::standard(),
                    AddressFilterPolicy::new(false)
                ),
                YukariOrchestratorArgs::client(
                    OrchestratorConfig::standard(),
                    (),
                    Observations([private, public])
                ),
            ],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let (client_endpoint, client_reflow) =
            Endpoint::<GatedEndpoint, NoServer, RetryClient>::new(gated_config(
                0xc11e_7700_0000_0000,
                (),
                client_cfg,
            ))
            .unwrap();
        let (client_handle, client_binding_driver) = client_endpoint
            .add_connect_only_binding(client_binding, BindingDeclarations::default())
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
        wait_until("entity ready to publish", || {
            server_conn.lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(
                |loan| matches!(loan, ConnectionLoan::Live(g) if g.negotiation().is_some()),
            )
        })
        .await;

        let punch = PublishedCandidate {
            address: candidate,
            local: Some(Sum1::V0(server_addr)),
            reachability: Reachability::Punch,
        };
        server_conn.lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| {
            let ConnectionLoan::Live(mut g) = l else {
                panic!("server ended");
            };
            g.sync_desired(&[punch]).unwrap();
        });

        // The first lookup returns None. Only a later retry can send the probe.
        wait_until("client retries the unavailable link", || {
            attempts.lock().unwrap().len() >= 2
        })
        .await;
        {
            let times = attempts.lock().unwrap();
            assert_eq!(times.len(), 2);
            let delay = times[1] - times[0];
            assert!(delay >= Duration::from_secs(2), "retried after {delay:?}");
            assert!(delay < Duration::from_secs(3), "retried after {delay:?}");
        }

        // The candidate has no listener. The entity must learn the second
        // observation from PAIR_PATH, not from a direct packet on that path.
        wait_until("client sends its direct probe", || {
            !net.sent_to(candidate).is_empty()
        })
        .await;
        wait_until("entity probes the public observation", || {
            !net.sent_to(public).is_empty()
        })
        .await;
        assert!(net.sent_to(private).is_empty());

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
