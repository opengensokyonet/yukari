use core::time::Duration;

use nitori_driver::{driver::ViewField, need::Cap};
use sakuya_connection::{
    kind::Open,
    part::FirstParameterPosition,
    prelude::*,
    v1::{
        application_handles::entry::ConnectionLoan,
        parameters::{LocalTransportParameters, PeerTransportParameters},
    },
};
use sakuya_connection_multipath::paths::State as PathState;
use sakuya_endpoint_v1::config::BindingDeclarations;
use sakuya_recovery_v1::loss::{LossThresholds, PacketThreshold, RECOMMENDED_TIME_THRESHOLD};
use sakuya_stream_v1::connection::{CloseReason, ImmediateClose};
use sakuya_test_support::network::Direction;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::Lookup;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{
    transport_error::TransportErrorCode, transport_parameters::TransportParameterSlots,
};
use yukari_connection::{
    Part as YukariPart, YukariArgs,
    capabilities::{BeginPairAndProbeError, YukariClientCap, YukariClientPairCap, YukariEntityCap},
    policy::AddressFilterPolicy,
    publish_table::PublishedCandidate,
    quota::{ProbeQuotaConfig, ReachabilityReserve},
};
use yukari_wire::{reachability::Reachability, transport_parameter::MaxCandidateAddresses};

use super::{
    fixtures::{
        ClientChoices, Parts, ServerChoices, addr, max_candidates, run, spawn_binding_driver,
        standard_client_yukari, standard_entity_yukari, thresholds, wait_until, within,
    },
    support::{CustomEndpoints, pair_addrs},
};

#[test]
fn a_h3_confused_deputy_gates_reject_invalid_ping_and_pair_inputs() {
    run(async {
        // 1) Tight 2560B quota (punch reserve 2048B, prepaid 512B) fits only ONE Punch probe.
        //    Rejected begin_pair_and_probe calls must NOT debit the bucket.
        let tight_quota = ProbeQuotaConfig::new(
            2560,
            512,
            Duration::from_secs(120),
            512,
            ReachabilityReserve::default_values(),
        )
        .unwrap();
        let mut c = CustomEndpoints::start(
            20,
            thresholds(),
            thresholds(),
            standard_entity_yukari(),
            YukariArgs::client(
                max_candidates(8),
                tight_quota,
                AddressFilterPolicy::new(false),
            ),
        )
        .await;
        c.wait_handshakes_and_yukari().await;

        // ping_path rejects PathId::ZERO and untracked PathId(9).
        c.client_conn
            .lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(mut g) = l else {
                    panic!("client ended");
                };
                assert!(!g.ping_path(PathId::ZERO));
                assert!(!g.ping_path(PathId::new(9)));
            });

        let punch_candidate = PublishedCandidate {
            address: c.server_addr,
            reachability: Reachability::Punch,
        };
        c.server_conn
            .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(mut g) = l else {
                    panic!("server ended");
                };
                g.sync_desired(&[punch_candidate]).unwrap();
            });
        wait_until("client receives Punch candidate", || {
            c.client_conn
                .lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|l| match l {
                    ConnectionLoan::Live(mut g) => g
                        .candidates()
                        .is_some_and(|t| t.effective_candidates().len() == 1),
                    _ => false,
                })
        })
        .await;

        let client_addr_2 = addr("192.0.2.2:50001");
        let (handle_2, driver_2) = c
            .client_endpoint
            .add_connect_only_binding::<_, super::fixtures::Primary>(
                c.net.bind(client_addr_2),
                BindingDeclarations::default(),
            )
            .unwrap();
        c.tasks.push(spawn_binding_driver(driver_2));
        super::support::attach_client_source(&c.client_state, &handle_2).await;

        let other_addr = addr("198.51.100.99:443");
        let link_other = within("other link", handle_2.connect_link(other_addr))
            .await
            .unwrap()
            .link()
            .clone();
        let link_srv = within("server link", handle_2.connect_link(c.server_addr))
            .await
            .unwrap()
            .link()
            .clone();

        let pair_call = |link, addresses, reachability, generation| {
            c.client_conn
                .lend_connection::<Cap<YukariClientPairCap<ClientChoices, Parts>>, (), _>(|l| {
                    let ConnectionLoan::Live(g) = l else {
                        panic!("client ended");
                    };
                    g.begin_pair_and_probe(link, addresses, reachability, generation)
                })
        };

        // (a) Absent from candidate table -> CandidateNotFound (does NOT debit quota).
        assert!(matches!(
            pair_call(
                link_other,
                pair_addrs(other_addr, client_addr_2),
                Reachability::Relay,
                VarInt::from(1u8),
            ),
            Err(BeginPairAndProbeError::CandidateNotFound { address }) if address == other_addr
        ));

        // (b) Punch candidate spoofed as Relay -> CandidateMismatch (does NOT debit quota).
        assert!(matches!(
            pair_call(
                link_srv.clone(),
                pair_addrs(c.server_addr, client_addr_2),
                Reachability::Relay,
                VarInt::from(1u8),
            ),
            Err(BeginPairAndProbeError::CandidateMismatch { address }) if address == c.server_addr
        ));

        // (c) Wrong generation -> CandidateMismatch.
        assert!(matches!(
            pair_call(
                link_srv.clone(),
                pair_addrs(c.server_addr, client_addr_2),
                Reachability::Punch,
                VarInt::from(2u8),
            ),
            Err(BeginPairAndProbeError::CandidateMismatch { address }) if address == c.server_addr
        ));

        // The fixed loopback exclusion applies to the client address.
        let loopback = addr("127.0.0.1:50001");
        assert!(matches!(
            pair_call(
                link_srv.clone(),
                pair_addrs(c.server_addr, loopback),
                Reachability::Punch,
                VarInt::from(1u8),
            ),
            Err(BeginPairAndProbeError::AddressFiltered { address }) if address == loopback
        ));
        // The private-address policy applies to the actual destination.
        let private_target = addr("10.0.0.1:443");
        let private_link = within("private target", handle_2.connect_link(private_target))
            .await
            .unwrap()
            .link()
            .clone();
        assert!(matches!(
            pair_call(
                private_link,
                pair_addrs(private_target, client_addr_2),
                Reachability::Punch,
                VarInt::from(1u8),
            ),
            Err(BeginPairAndProbeError::AddressFiltered { address }) if address == private_target
        ));

        // (f) LinkPeerMismatch: link peer is server_addr while addresses.entity is other_addr.
        assert!(matches!(
            pair_call(
                link_srv.clone(),
                pair_addrs(other_addr, client_addr_2),
                Reachability::Punch,
                VarInt::from(1u8),
            ),
            Err(BeginPairAndProbeError::LinkPeerMismatch { expected }) if expected == other_addr
        ));

        // Quota was NOT debited by any of (a)-(f), so the single valid Punch attempt succeeds!
        wait_until("path 1 prepared", || {
            c.client_path_state(PathId::new(1)) == Some(PathState::Prepared)
        })
        .await;
        // The caller may still disclose its private client address.
        let path_1 = pair_call(
            link_srv,
            pair_addrs(c.server_addr, addr("10.0.0.2:50001")),
            Reachability::Punch,
            VarInt::from(1u8),
        )
        .unwrap();
        assert_eq!(path_1, PathId::new(1));

        // Tracked path 1 now accepts ping_path.
        c.client_conn
            .lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(mut g) = l else {
                    panic!("client ended");
                };
                assert!(g.ping_path(path_1));
            });

        c.shut_down(true).await;
    });

    // 2) (d) CandidateWithdrawnBlocked while candidate gen 1 is still in CandidateTable.
    run(async {
        // Use a large server loss/PTO granularity (5s) so the dropped WITHDRAW
        // frame does not retransmit before PATH_ABANDON(CANDIDATE_ADDRESS_WITHDRAWN).
        let slow_server_thresholds = LossThresholds::new(
            PacketThreshold::RECOMMENDED,
            RECOMMENDED_TIME_THRESHOLD,
            Duration::from_secs(5),
            Duration::from_millis(1),
        )
        .unwrap();
        let mut c = CustomEndpoints::start(
            23,
            slow_server_thresholds,
            thresholds(),
            standard_entity_yukari(),
            standard_client_yukari(8),
        )
        .await;
        c.wait_handshakes_and_yukari().await;

        let candidate = PublishedCandidate {
            address: c.server_addr,
            reachability: Reachability::Punch,
        };
        c.server_conn
            .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(mut g) = l else {
                    panic!("server ended");
                };
                g.sync_desired(&[candidate]).unwrap();
            });
        wait_until("client receives candidate", || {
            c.client_conn
                .lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|l| match l {
                    ConnectionLoan::Live(mut g) => g
                        .candidates()
                        .is_some_and(|t| t.effective_candidates().len() == 1),
                    _ => false,
                })
        })
        .await;
        wait_until("path 1 prepared", || {
            c.client_path_state(PathId::new(1)) == Some(PathState::Prepared)
        })
        .await;

        // Drop the WITHDRAW packet toward client so gen 1 remains in CandidateTable
        // while PATH_ABANDON(CANDIDATE_ADDRESS_WITHDRAWN) arrives first.
        c.net.set_path_mtu(Direction::ToClient, Some(16));
        c.server_conn
            .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(mut g) = l else {
                    panic!("server ended");
                };
                g.sync_desired(&[]).unwrap();
            });
        tokio::time::sleep(Duration::from_millis(1)).await;
        c.net.set_path_mtu(Direction::ToClient, None);

        let client_addr_2 = addr("192.0.2.2:50001");
        let (handle_2, driver_2) = c
            .client_endpoint
            .add_connect_only_binding::<_, super::fixtures::Primary>(
                c.net.bind(client_addr_2),
                BindingDeclarations::default(),
            )
            .unwrap();
        c.tasks.push(spawn_binding_driver(driver_2));
        super::support::attach_client_source(&c.client_state, &handle_2).await;
        let link_2 = within("link 2", handle_2.connect_link(c.server_addr))
            .await
            .unwrap()
            .link()
            .clone();
        c.client_conn
            .lend_connection::<Cap<YukariClientPairCap<ClientChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(g) = l else {
                    panic!("client ended");
                };
                g.begin_pair_and_probe(
                    link_2,
                    pair_addrs(c.server_addr, client_addr_2),
                    Reachability::Punch,
                    VarInt::from(1u8),
                )
            })
            .unwrap();

        wait_until("client receives withdrawn block", || {
            c.client_conn
                .lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|l| match l {
                    ConnectionLoan::Live(mut g) => g
                        .pairing()
                        .is_some_and(|p| p.is_withdrawn_blocked(c.server_addr, VarInt::from(1u8))),
                    _ => false,
                })
        })
        .await;
        assert!(
            c.client_conn
                .lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(
                    |l| match l {
                        ConnectionLoan::Live(mut g) => g
                            .candidates()
                            .is_some_and(|t| t.effective_candidates().len() == 1),
                        _ => false,
                    }
                ),
            "candidate gen 1 must still be in CandidateTable for this gate test"
        );
        wait_until("path 2 prepared", || {
            c.client_path_state(PathId::new(2)) == Some(PathState::Prepared)
        })
        .await;

        let client_addr_3 = addr("192.0.2.3:50002");
        let (handle_3, driver_3) = c
            .client_endpoint
            .add_connect_only_binding::<_, super::fixtures::Primary>(
                c.net.bind(client_addr_3),
                BindingDeclarations::default(),
            )
            .unwrap();
        c.tasks.push(spawn_binding_driver(driver_3));
        super::support::attach_client_source(&c.client_state, &handle_3).await;
        let link_3 = within("link 3", handle_3.connect_link(c.server_addr))
            .await
            .unwrap()
            .link()
            .clone();
        let err = c
            .client_conn
            .lend_connection::<Cap<YukariClientPairCap<ClientChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(g) = l else {
                    panic!("client ended");
                };
                g.begin_pair_and_probe(
                    link_3,
                    pair_addrs(c.server_addr, client_addr_3),
                    Reachability::Punch,
                    VarInt::from(1u8),
                )
            })
            .unwrap_err();
        assert!(matches!(
            err,
            BeginPairAndProbeError::CandidateWithdrawnBlocked {
                address,
                generation,
            } if address == c.server_addr && generation == VarInt::from(1u8)
        ));

        c.shut_down_within(true, Duration::from_secs(20)).await;
    });
}

#[test]
fn a_m4_server_misconfigured_with_client_args_strips_param_and_closes_internal_error() {
    run(async {
        let c = CustomEndpoints::start(
            21,
            thresholds(),
            thresholds(),
            standard_client_yukari(8),
            standard_client_yukari(8),
        )
        .await;

        let server_close = within("server closes locally", c.server_conn.closed()).await;
        match &server_close {
            CloseReason::Local(cause) => {
                let immediate = cause.immediate_close().expect("immediate close");
                assert_eq!(
                    immediate,
                    ImmediateClose::Transport(
                        sakuya_stream_v1::connection::TransportImmediateClose {
                            code: TransportErrorCode::INTERNAL_ERROR,
                            frame_type: None,
                            reason_phrase: match &immediate {
                                ImmediateClose::Transport(t) => t.reason_phrase.clone(),
                                ImmediateClose::Application(_) => unreachable!(),
                            },
                        }
                    )
                );
            }
            other => panic!("expected local INTERNAL_ERROR close on server, got {other:?}"),
        }

        // ValidateLocalYukariOffer closes and ends the server Open node at startup
        // before any transport parameter is serialized or any packet is sent to the client.
        assert!(c.net.fates(Direction::ToClient).is_empty());
        assert!(
            c.server_state
                .borrow_mut()
                .operate(&Open::<ServerChoices, Parts>::at(), |view| {
                    ViewField::<LocalTransportParameters<YukariPart>>::field(&view)
                        .configured()
                        .and_then(|slots| slots.0)
                })
                .is_err(),
            "server driver should already have ended on local INTERNAL_ERROR"
        );

        let peer_param = c
            .client_state
            .borrow_mut()
            .operate(&Open::<ClientChoices, Parts>::at(), |view| {
                let params =
                    ViewField::<PeerTransportParameters<TransportParameterSlots<Parts>>>::field(
                        &view,
                    );
                params.known().and_then(|slots| {
                    *Lookup::<
                        Option<MaxCandidateAddresses>,
                        <Parts as FirstParameterPosition<YukariPart>>::Index,
                    >::get(slots)
                })
            })
            .unwrap()
            .flatten();
        assert_eq!(peer_param, None);

        c.shut_down(true).await;
    });
}

#[test]
fn entity_charges_only_the_first_accepted_link_when_two_requests_share_one_charge() {
    use yukari_connection::capabilities::{
        EntityProbeObservation, EntityProbeOutcome, StartEntityProbeError, YukariEntityProbeCap,
    };
    type Inspect = Cap<YukariEntityCap<ServerChoices, Parts>>;
    type Submit = Cap<YukariEntityProbeCap<ServerChoices, Parts>>;
    run(async {
        let quota = ProbeQuotaConfig::new(
            512,
            512,
            Duration::from_secs(120),
            512,
            ReachabilityReserve::new(0, 0, 0).unwrap(),
        )
        .unwrap();
        let mut c = CustomEndpoints::start(
            25,
            thresholds(),
            thresholds(),
            YukariArgs::entity(quota, AddressFilterPolicy::default()),
            standard_client_yukari(8),
        )
        .await;
        c.wait_handshakes_and_yukari().await;
        c.server_conn.lend_connection::<Inspect, (), _>(|loan| {
            let ConnectionLoan::Live(mut g) = loan else {
                panic!("server ended")
            };
            g.sync_desired(&[PublishedCandidate {
                address: c.server_addr,
                reachability: Reachability::Punch,
            }])
            .unwrap();
        });
        wait_until("candidate received and both paths prepared", || {
            c.client_conn
                .lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|loan| {
                    let ConnectionLoan::Live(mut g) = loan else {
                        panic!("client ended")
                    };
                    g.candidates().unwrap().effective_candidates().len() == 1
                })
                && [1, 2]
                    .into_iter()
                    .all(|id| c.client_path_state(PathId::new(id)) == Some(PathState::Prepared))
        })
        .await;

        // Let PAIR_PATH arrive while withholding direct probes.
        c.net.set_path_mtu(Direction::ToServer, Some(200));
        let mut handles = Vec::new();
        for (id, local) in [(1, addr("192.0.2.2:50001")), (2, addr("192.0.2.3:50002"))] {
            let (handle, driver) = c
                .client_endpoint
                .add_connect_only_binding::<_, super::fixtures::Primary>(
                    c.net.bind(local),
                    BindingDeclarations::default(),
                )
                .unwrap();
            c.tasks.push(spawn_binding_driver(driver));
            let link = within("client probe link", handle.connect_link(c.server_addr))
                .await
                .unwrap()
                .link()
                .clone();
            let path = c
                .client_conn
                .lend_connection::<Cap<YukariClientPairCap<ClientChoices, Parts>>, (), _>(|loan| {
                    let ConnectionLoan::Live(g) = loan else {
                        panic!("client ended")
                    };
                    g.begin_pair_and_probe(
                        link,
                        pair_addrs(c.server_addr, local),
                        Reachability::Punch,
                        VarInt::from(1u8),
                    )
                    .unwrap()
                });
            assert_eq!(path, PathId::new(id));
            handles.push(handle);
        }
        let pending = || {
            c.server_conn.lend_connection::<Inspect, (), _>(|loan| {
                let ConnectionLoan::Live(g) = loan else {
                    panic!("server ended")
                };
                g.pending_probes()
            })
        };
        wait_until("two requests without reserving quota", || {
            pending().len() == 2
        })
        .await;
        let requests = pending();
        let [first, second] = requests.as_slice() else {
            panic!("expected two requests")
        };
        let EntityProbeObservation::Waiting(changed) = second.observe() else {
            panic!("already decided")
        };

        // The server has never used this binding on the connection.
        let (new, driver) = c
            .server_endpoint
            .add_connect_only_binding::<_, super::fixtures::Primary>(
                c.net.bind(addr("198.51.100.2:444")),
                BindingDeclarations::default(),
            )
            .unwrap();
        c.tasks.push(spawn_binding_driver(driver));
        let first_link = within(
            "first entity link",
            new.connect_link(first.addresses().client()),
        )
        .await
        .unwrap()
        .link()
        .clone();
        let second_link = within(
            "second entity link",
            new.connect_link(second.addresses().client()),
        )
        .await
        .unwrap()
        .link()
        .clone();
        let quota_epoch = || {
            c.server_conn.lend_connection::<Inspect, (), _>(|loan| {
                let ConnectionLoan::Live(g) = loan else {
                    panic!("server ended")
                };
                g.probe_quota_epoch().unwrap()
            })
        };
        let before = quota_epoch();
        let submit = |request: &_, link| {
            c.server_conn.lend_connection::<Submit, (), _>(|loan| {
                let ConnectionLoan::Live(g) = loan else {
                    panic!("server ended")
                };
                g.submit(request, link)
            })
        };
        assert!(matches!(
            submit(first, second_link.clone()),
            Err(StartEntityProbeError::LinkMismatch)
        ));
        assert_eq!(pending().len(), 2);
        assert_eq!(quota_epoch(), before);
        assert_eq!(
            submit(first, first_link.clone()).unwrap().path_id(),
            first.path_id()
        );
        assert!(matches!(
            submit(first, first_link.clone()),
            Err(StartEntityProbeError::Stale)
        ));
        let charged = quota_epoch();
        assert_ne!(charged, before);
        // A wrong target cannot resolve a request even with an empty bucket.
        assert!(matches!(
            submit(second, first_link),
            Err(StartEntityProbeError::LinkMismatch)
        ));
        assert!(matches!(
            second.observe(),
            EntityProbeObservation::Waiting(_)
        ));
        let Err(StartEntityProbeError::QuotaExhausted { source }) =
            submit(second, second_link.clone())
        else {
            panic!("second request should exhaust the quota")
        };
        assert_eq!(source.available(), 0);
        assert_eq!(source.required(), quota.prepaid_per_probe());
        assert!(
            matches!(second.observe(), EntityProbeObservation::Decided(EntityProbeOutcome::QuotaExhausted { source: reason, .. }) if reason == source)
        );
        assert!(pending().is_empty());
        assert!(matches!(
            submit(second, second_link),
            Err(StartEntityProbeError::Stale)
        ));
        assert_eq!(
            c.server_path_state(second.path_id()),
            Some(PathState::Prepared)
        );
        assert_eq!(quota_epoch(), charged);
        within("quota decision", changed).await;
        drop((new, handles));
        c.shut_down(true).await;
    });
}
