//! Cross-NAT regression test verifying `CeilingPathLimitPolicy` with
//! `initial_max_path_id = 0` wakes on `HandshakeConfirmed` (`B-H3`), raises
//! the local limit via `Demand::LocalOpen`, and completes hole punching.

use core::{future::poll_fn, num::NonZeroU64, pin::Pin, time::Duration};
use std::{cell::RefCell, rc::Rc};

use futures_core::Stream;
use nitori_clock_tokio::TokioClock;
use nitori_driver::{
    call::RootOf,
    driver::{Lend, ViewField},
    need::Cap,
};
use nitori_hetero::list::list;
use sakuya_connection::{
    kind::Open,
    prelude::*,
    shared::SharedConnectionDriver,
    v1::{
        self,
        application_handles::{connection::ConnectionHandle, entry::ConnectionLoan},
        confirmation::HandshakeConfirmation,
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_multipath::{
    self as mp, MultipathChoices, MultipathConnectionArgs,
    paths::{State as PathState, budget::PathBudget},
    preparation::PathTableOf,
};
use sakuya_endpoint_v1::{
    config::{BindingDeclarations, ClientConfig, ServerConfig},
    endpoint::Endpoint,
    incoming::Incoming,
    role::{ClientConnectionChoices, ConnectingClient, NoClient, NoServer},
};
use sakuya_wire_multipath::{path_id::PathId, transport_parameter::InitialMaxPathId};
use yukari_address::{
    driver::drive_external_address_source,
    shared::{LocalPunchAddress, SharedAddressReader, shared_address_table},
};
use yukari_connection::{
    YukariArgs, YukariOrchestratorArgs, YukariOrchestratorChoices,
    capabilities::{YukariClientCap, YukariClientGuard},
    path_limit::CeilingPathLimitPolicy,
    policy::{AddressFilterPolicy, OrchestratorConfig},
    quota::ProbeQuotaConfig,
};
use yukari_memory_network::{
    Attachment, DropCause, FilteringBehavior, GatewayBehavior, Impairment, MappingBehavior,
    PortAssignment, SocketLink,
};

use super::{
    endpoint::{
        AppClose, BuiltinEndpointParts, BuiltinParts, BuiltinServer, BuiltinServerChoices,
        BuiltinServerComposition, ClientStarts, ClientTokens, InMemory, ServerStarts, aead_tokens,
        client_crypto_capacities, client_tickets, endpoint_config, max_candidates, path_budget,
        retry_policy, server_crypto_capacities, target, thresholds, v1_config,
    },
    harness::{
        PunchRig, path_state, register_forwarder, run, spawn_binding_driver, wait_until, within,
    },
};
use crate::common::{Lab, ip, nat};

pub struct CeilingClientHost;

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T>
    for CeilingClientHost
{
    type ApplicationError = AppClose;
}
impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T>
    for CeilingClientHost
{
}
impl MultipathChoices for CeilingClientHost {
    type PathLimitPolicy = CeilingPathLimitPolicy;
}
impl YukariOrchestratorChoices for CeilingClientHost {
    type AddressLink = SocketLink<TokioClock>;
    type LocalNetworkChanges = SharedAddressReader<SocketLink<TokioClock>>;
    type ExternalAddressLookup = SharedAddressReader<SocketLink<TokioClock>>;
}

pub type CeilingClientChoices = ClientConnectionChoices<
    InMemory,
    CeilingClientHost,
    ClientStarts,
    ClientTokens,
    ContinueOnRetry,
>;
pub struct CeilingClientComposition;
sakuya_connection::composition!(
    impl for CeilingClientComposition: client CeilingClientChoices,
    [v1::Part, mp::Part, yukari_connection::Part, yukari_connection::OrchestratorPart]
);
pub type CeilingClient = ConnectingClient<
    CeilingClientComposition,
    BuiltinEndpointParts,
    ClientStarts,
    ClientTokens,
    ContinueOnRetry,
>;

fn seq_nat(mapping: MappingBehavior, filtering: FilteringBehavior) -> GatewayBehavior {
    nat(mapping, filtering, PortAssignment::Sequential)
}

fn client_handshake_confirmed(
    state: &Rc<
        RefCell<sakuya_connection::connection_driver::ConnectionDriver<CeilingClientComposition>>,
    >,
) -> HandshakeConfirmation {
    state
        .borrow_mut()
        .lend::<RootOf<CeilingClientComposition>, Cap<HandshakeConfirmation>, _>(
            &sakuya_connection::v1::driver_declarations::KeyAddress::here(),
            |c| c,
        )
        .unwrap()
        .unwrap()
}

fn client_local_limit(
    state: &Rc<
        RefCell<sakuya_connection::connection_driver::ConnectionDriver<CeilingClientComposition>>,
    >,
) -> Option<PathId> {
    state
        .borrow_mut()
        .operate(&Open::<CeilingClientChoices, BuiltinParts>::at(), |v| {
            ViewField::<PathTableOf<CeilingClientChoices>>::field(&v)
                .paths()
                .map(|p| p.local_limit())
        })
        .unwrap()
        .flatten()
}

#[test]
fn ceiling_policy_initial_zero_raises_limit_after_handshake_confirmed() {
    run(async {
        let lab = Lab::new(120);
        let fwd_host = lab.host(lab.internet, "192.0.2.1");
        let fwd = lab.bind_forwarder(fwd_host, lab.internet, "192.0.2.1:443");

        let ei_apd = seq_nat(
            MappingBehavior::EndpointIndependent,
            FilteringBehavior::AddressAndPortDependent,
        );
        let (server_fwd_gw, server_fwd_lan) = lab.nat_behind(lab.internet, "203.0.113.7", ei_apd);
        let (_, server_dir_lan) = lab.nat_behind(
            lab.internet,
            "203.0.113.20",
            seq_nat(
                MappingBehavior::EndpointIndependent,
                FilteringBehavior::EndpointIndependent,
            ),
        );
        let (client_gw, client_lan) = lab.nat_behind(lab.internet, "203.0.113.8", ei_apd);

        let observer = lab.socket(lab.internet, "198.51.100.99:9999");
        let server_host = lab.host(server_fwd_lan, "192.168.1.10");
        lab.net
            .add_host_address(
                server_host,
                yukari_memory_network::RealmAddress {
                    realm: server_dir_lan,
                    ip: ip("192.168.20.10"),
                },
            )
            .unwrap();
        let server_fwd_sock = lab.bind(server_host, server_fwd_lan, "192.168.1.10:40000");
        let server_dir_sock = lab.bind(server_host, server_dir_lan, "192.168.20.10:40000");
        let client_sock = lab.socket(client_lan, "192.168.2.10:40001");

        let c_dir = server_dir_sock
            .external_address(observer.local_addr())
            .unwrap();
        let server_dir_local = server_dir_sock.local_addr();
        register_forwarder(&server_fwd_sock, fwd.local_addr());

        let server_fwd_binding = server_fwd_sock.into_link_binding();
        let server_dir_binding = server_dir_sock.into_link_binding();
        let client_binding = client_sock.into_link_binding();

        let server_table = shared_address_table::<SocketLink<TokioClock>>();
        let client_table = shared_address_table::<SocketLink<TokioClock>>();
        let client_ext_source = client_binding
            .external_address_source(fwd.local_addr())
            .expect("client external source");
        let source_tasks = vec![tokio::task::spawn_local({
            let reg = client_table.writer.register_source();
            async move {
                let _ = drive_external_address_source(client_ext_source, reg).await;
            }
        })];

        let server_cfg = ServerConfig::new(
            ServerStarts,
            server_crypto_capacities(),
            thresholds(),
            list![
                v1_config::<BuiltinServerChoices, BuiltinParts>(),
                MultipathConnectionArgs {
                    budget: Some(path_budget(5)),
                    policy: CeilingPathLimitPolicy,
                },
                YukariArgs::entity(ProbeQuotaConfig::standard(), AddressFilterPolicy::default()),
                YukariOrchestratorArgs::entity(server_table.reader.clone()),
            ],
            aead_tokens(),
            retry_policy(),
        )
        .unwrap();
        let (server_endpoint, server_reflow) = Endpoint::<InMemory, BuiltinServer, NoClient>::new(
            endpoint_config(0x5e5e_9000_0000_0000, server_cfg, ()),
        )
        .unwrap();

        let client_cfg = ClientConfig::new(
            ClientStarts {
                tickets: client_tickets(),
            },
            client_crypto_capacities(),
            thresholds(),
            list![
                v1_config::<CeilingClientChoices, BuiltinParts>(),
                MultipathConnectionArgs {
                    budget: Some(
                        PathBudget::new(
                            NonZeroU64::new(5).unwrap(),
                            Some(InitialMaxPathId::new(PathId::ZERO)),
                        )
                        .unwrap(),
                    ),
                    policy: CeilingPathLimitPolicy,
                },
                YukariArgs::client(
                    max_candidates(8),
                    ProbeQuotaConfig::standard(),
                    AddressFilterPolicy::default(),
                ),
                YukariOrchestratorArgs::client(
                    OrchestratorConfig::standard(),
                    client_table.reader.clone(),
                    client_table.reader.clone(),
                ),
            ],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let (client_endpoint, client_reflow) = Endpoint::<InMemory, NoServer, CeilingClient>::new(
            endpoint_config(0xc11e_9000_0000_0000, (), client_cfg),
        )
        .unwrap();

        let mut tasks = Vec::new();
        for b in [server_fwd_binding, server_dir_binding] {
            let (_, d) = server_endpoint
                .add_accepting_binding(b, BindingDeclarations::default())
                .unwrap();
            tasks.push(spawn_binding_driver(d));
        }
        let mut incoming = server_endpoint.incoming();
        let (client_handle, client_driver) = client_endpoint
            .add_accepting_binding(client_binding, BindingDeclarations::default())
            .unwrap();
        let client_handle = Rc::new(client_handle);
        tasks.push(tokio::task::spawn_local(server_reflow));
        tasks.push(tokio::task::spawn_local(client_reflow));
        tasks.push(spawn_binding_driver(client_driver));

        // Delay server_fwd_gw uplink so we can drop the initial HANDSHAKE_DONE packet
        // at client_gw, causing CANDIDATE_ADDRESS to arrive before HandshakeConfirmed.
        lab.net
            .set_impairment(
                Attachment::GatewayUplink(server_fwd_gw),
                Impairment {
                    delay: Duration::from_millis(50),
                    ..Impairment::default()
                },
            )
            .unwrap();

        let outgoing = within(
            "client takes initial link",
            client_handle.connect(fwd.local_addr(), target()),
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
            poll_fn(|cx| Pin::new(&mut incoming).poll_next(cx)),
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
        // Let ClientFinished cross client_gw before dropping inbound HANDSHAKE_DONE.
        tokio::time::sleep(Duration::from_millis(1)).await;
        let drop_mark = lab.net.fates().len();
        lab.net
            .set_connected(Attachment::GatewayUplink(client_gw), false)
            .unwrap();

        within("server handshake", server_conn.handshake_completed())
            .await
            .unwrap();
        wait_until("initial HANDSHAKE_DONE packet dropped at client_gw", || {
            lab.net.fates()[drop_mark..].iter().any(|f| {
                matches!(
                    f.outcome,
                    yukari_memory_network::DatagramOutcome::Dropped(DropCause::Disconnected)
                )
            })
        })
        .await;

        lab.net
            .set_connected(Attachment::GatewayUplink(client_gw), true)
            .unwrap();
        lab.net
            .set_impairment(
                Attachment::GatewayUplink(server_fwd_gw),
                Impairment::default(),
            )
            .unwrap();

        // Publish candidate before HANDSHAKE_DONE PTO retransmits.
        server_table
            .writer
            .set_local_punch_addresses([LocalPunchAddress {
                address: c_dir,
                local: server_dir_local,
            }]);

        type CeilingPos = <<CeilingClientComposition as Lend<
            RootOf<CeilingClientComposition>,
            Cap<YukariClientCap<CeilingClientChoices, BuiltinParts>>,
        >>::Position as nitori_driver::need::Pos>::Inner;

        wait_until(
            "client receives candidate BEFORE HandshakeConfirmed",
            || {
                client_conn
                .lend_connection::<Cap<YukariClientCap<CeilingClientChoices, BuiltinParts>>, (), _>(
                    |loan| match loan {
                        ConnectionLoan::Live(mut g) => {
                            let g: &mut YukariClientGuard<
                                '_,
                                CeilingClientChoices,
                                BuiltinParts,
                                CeilingPos,
                            > = &mut g;
                            g.candidates()
                                .is_some_and(|c| c.effective_candidates().len() == 1)
                        }
                        ConnectionLoan::Ended(_) => false,
                    },
                )
            },
        )
        .await;

        assert_eq!(
            client_handshake_confirmed(&client_state),
            HandshakeConfirmation::NotConfirmed
        );
        assert_eq!(client_local_limit(&client_state), Some(PathId::ZERO));
        assert_eq!(path_state(&client_state, PathId::new(1)), None);

        // Build PunchRig for sides + validation + direct traffic check.
        let client_layer = client_conn.established().await.unwrap();
        let server_layer = server_conn.established().await.unwrap();
        let sides = (
            spawn_side!(server_conn.clone(), server_layer),
            spawn_side!(client_conn.clone(), client_layer),
        );
        let mut rig: PunchRig<
            BuiltinServer,
            BuiltinServerComposition,
            CeilingClient,
            CeilingClientComposition,
        > = PunchRig::from_parts(
            server_endpoint,
            client_endpoint,
            server_table,
            client_table,
            server_state,
            client_state.clone(),
            server_conn,
            client_conn,
            sides,
            Some(fwd),
            incoming,
            client_handle,
            tasks,
            source_tasks,
        );

        // After HANDSHAKE_DONE retransmission arrives, B-H3 wakes ClientOrchestrator,
        // CeilingPathLimitPolicy raises local_limit to 4, and cross-NAT punch completes!
        rig.wait_path_open_and_validated(PathId::new(1)).await;
        assert_eq!(client_local_limit(&client_state), Some(PathId::new(4)));
        assert_eq!(rig.client_path_state(PathId::new(1)), Some(PathState::Open));
        assert_eq!(rig.client_active_peer(PathId::new(1)), Some(c_dir));

        rig.sever_forwarder_and_verify_direct(&lab.net, fwd_host, lab.internet, PathId::new(1))
            .await;
        rig.shut_down().await;
    });
}
