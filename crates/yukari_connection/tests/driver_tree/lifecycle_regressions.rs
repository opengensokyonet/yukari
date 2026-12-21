use core::{
    future::Future,
    num::NonZeroU64,
    task::{Context, Poll},
    time::Duration,
};
use std::{cell::RefCell, sync::Arc};

use bytes::Bytes;
use kasen_handshake::{client::ticket::TakeOnceTicketMap, clock::SystemClock};
use nitori_clock_tokio::TokioClock;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, need::Cap};
use nitori_hetero::{list::list, sum::Sum2};
use sakuya_connection::{
    clock::{ConnectionChoices, InstantOf},
    connection_driver::ConnectionDriver,
    feedback::{FeedbackSummaryOf, InjectSummary as _},
    kind::{Connection, LogicalPath, Open},
    prelude::*,
    protocol::{OneRttKeyOf, VersionOf},
    share::LogicalPathKeys,
    v1::{
        application_handles::{connection::ConnectionHandle, entry::ConnectionLoan},
        connection_ids::PathLocalConnectionIdsOf,
        driver_declarations::{KeyAddress, PacketNumbers, PathSendJournalsOf},
        keys::{OneRttKeys, OneRttProtection},
        retry::ContinueOnRetry,
    },
    write::PaddingSummary,
};
use sakuya_connection_multipath::{
    MultipathConnectionArgs,
    application::AbandonPaths as _,
    paths::{
        PathIdStatus, State as PathState,
        budget::{OnePathAtATime, PathBudget},
    },
    preparation::PathTableOf,
};
use sakuya_endpoint_v1::{
    config::{
        BindingDeclarations, ClientConfig, ClientCryptoReceiveCapacities, ServerConnectionConfig,
        ServerCryptoReceiveCapacities,
    },
    retry::LoadStatelessRetryPolicy,
};
use sakuya_link::{EcnMarking, Link as _, OutgoingDatagram};
use sakuya_recovery_v1::{
    loss::{LossThresholds, PacketThreshold, RECOMMENDED_TIME_THRESHOLD},
    packet_number_space::PacketNumberSpaceKind,
    send_journals::{PacketSendAttempt as _, SendJournals as _},
};
use sakuya_test_support::network::{Direction, Impairments, MemoryNetwork};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_multipath::{
    error::PATH_UNSTABLE_OR_POOR,
    frame::path_abandon::{PathAbandonFrame, codec::write_path_abandon_frame},
    path_id::PathId,
    transport_parameter::InitialMaxPathId,
};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    frame::write::DelimitedFrame as _,
    header::{ShortPacketHeader, codec::write_short_packet_header},
    packet_number::{PacketNumber, PacketNumberLength},
    transport_error::TransportErrorCode,
};
use yukari_connection::{
    capabilities::{
        PairedPathEnd, PathAbandonment, YukariClientCap, YukariClientPairCap, YukariEntityCap,
    },
    publish_table::PublishedCandidate,
};
use yukari_wire::{frame::pair_path::PairPathFrame, reachability::Reachability};

use super::{
    fixtures::{
        AppClose, Client, ClientChoices, ClientComposition, ClientStarts, ClientTokens, Parts,
        Server, ServerChoices, ServerComposition, ServerStarts, addr, aead_tokens, endpoint_config,
        run, spawn_binding_driver, standard_client_yukari, standard_entity_yukari, target,
        thresholds, wait_until, within,
    },
    support::{CustomEndpoints, Harness, pair_addrs},
};

fn seal_and_send_on_path_zero(
    client_state: &RefCell<ConnectionDriver<ClientComposition>>,
    server_state: &RefCell<ConnectionDriver<ServerComposition>>,
    link_0: &<ClientChoices as ConnectionChoices>::Link,
    write_payload: impl FnOnce(&mut bytes::BytesMut),
) -> PacketNumber {
    type ClientKeys = OneRttKeys<
        AwsLcBackend,
        InstantOf<ClientChoices>,
        VersionOf<Parts>,
        OneRttKeyOf<AwsLcBackend, Parts>,
    >;
    type ClientRoot = Connection<ClientChoices, Parts>;

    let server_cid: ConnectionId = server_state
        .borrow_mut()
        .operate(
            &LogicalPath::<ServerChoices, Parts>::at(PathId::ZERO),
            |view| {
                ViewField::<PathLocalConnectionIdsOf<ServerChoices>>::field(&view)
                    .local_strategy()
                    .active()
                    .next()
                    .map(|(_, id)| id.get())
            },
        )
        .unwrap()
        .flatten()
        .expect("server active local CID on path 0");

    let link_id = link_0.id().clone();
    let link_path = <Parts as LogicalPathKeys>::link_path_identifier(&PathId::ZERO, &link_id);
    let mut client = client_state.borrow_mut();
    let number = client
        .operate(
            &LogicalPath::<ClientChoices, Parts>::at(PathId::ZERO),
            |view| {
                let journals =
                    ViewField::<PathSendJournalsOf<ClientChoices, Parts>>::into_field(view)
                        .journals_mut()
                        .get_mut(PacketNumberSpaceKind::ApplicationData)
                        .expect("client 1-RTT send journals");
                let number = journals.next_packet_number();
                let mut attempt = journals.start_attempt(link_path.clone());
                attempt.record_frame(
                    FeedbackSummaryOf::<ClientChoices, Parts>::inject_summary(PaddingSummary),
                    false,
                    false,
                );
                attempt
                    .seal(1200, false, EcnMarking::NotEct)
                    .expect("padding summary seals");
                journals.take_link_path(&link_path).for_each(drop);
                number
            },
        )
        .unwrap()
        .expect("client logical path 0");

    let datagram = client
        .operate(&KeyAddress::<ClientRoot, _>::here(), |view| {
            let keys = ViewField::<ClientKeys>::field(&view).send().unwrap();
            let header = ShortPacketHeader::new(
                false,
                keys.key_phase(),
                PacketNumberLength::Four,
                server_cid,
            );
            let mut packet = Vec::with_capacity(256);
            write_short_packet_header(&mut packet, header);
            let raw_pn = u32::try_from(number.get()).expect("small packet number");
            packet.extend_from_slice(&raw_pn.to_be_bytes());
            let header_len = packet.len();
            let mut body = bytes::BytesMut::new();
            write_payload(&mut body);
            packet.extend_from_slice(&body);
            // Ensure minimum ciphertext sample size (20 bytes past header) + 16-byte AEAD tag.
            while packet.len() < header_len + 16 {
                packet.push(0);
            }
            packet.resize(packet.len() + 16, 0);
            keys.packet()
                .seal(&PathId::ZERO, number, &mut packet, header_len)
                .unwrap();
            keys.header()
                .apply(&mut packet, header.packet_number_offset())
                .unwrap();
            Bytes::from(packet)
        })
        .unwrap()
        .unwrap();
    drop(client);

    let sent_link = link_0.clone();
    let batch = [OutgoingDatagram {
        payload: &datagram,
        ecn: EcnMarking::NotEct,
    }];
    // MemoryLink::send returns Ready.
    let waker = core::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut fut = core::pin::pin!(sent_link.send(&batch));
    assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Ready(Ok(_))));
    number
}

#[test]
fn a_h1_entity_unused_pair_path_then_abandon_cleans_state_and_reclaims_budget() {
    run(async {
        let server_addr = addr("198.51.100.1:443");
        let client_addr = addr("192.0.2.1:50000");
        let net = MemoryNetwork::new(TokioClock, 11, server_addr, Impairments::default());

        let server_cfg = ServerConnectionConfig::new(
            ServerStarts,
            ServerCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 4096,
            },
            thresholds(),
            list![
                v1_config!(ServerChoices, Parts),
                MultipathConnectionArgs {
                    budget: Some(PathBudget::new(NonZeroU64::new(4).unwrap(), None).unwrap()),
                    policy: OnePathAtATime,
                },
                standard_entity_yukari(),
            ],
        )
        .unwrap();
        let crate::host::Listening {
            endpoint: server_endpoint,
            mut incoming,
            service,
        } = crate::host::server(
            endpoint_config(0x5e5e_1100_0000_0000),
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                sakuya_endpoint_v1::retry::CapacityFraction::new(
                    1,
                    core::num::NonZeroU32::new(2).unwrap(),
                )
                .unwrap(),
            ),
            crate::driver_tree::fixtures::DEADLINE,
        );
        let (_, server_binding_driver) = server_endpoint
            .add_accepting_binding::<_, super::fixtures::Primary>(
                net.bind(server_addr),
                BindingDeclarations::default(),
            )
            .unwrap();

        // Client advertises initial_max_path_id = 0 so server PathId(1) remains truly Unused.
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
                MultipathConnectionArgs {
                    budget: Some(
                        PathBudget::new(
                            NonZeroU64::new(4).unwrap(),
                            Some(InitialMaxPathId::new(PathId::ZERO)),
                        )
                        .unwrap(),
                    ),
                    policy: OnePathAtATime,
                },
                standard_client_yukari(8),
            ],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let client_endpoint = crate::host::client(endpoint_config(0xc11e_1100_0000_0000));
        let (client_handle, client_binding_driver) = client_endpoint
            .add_connect_only_binding::<_, super::fixtures::Primary>(
                net.bind(client_addr),
                BindingDeclarations::default(),
            )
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
        let client_link_0 = outgoing.link().clone();
        let outgoing = outgoing.configure::<Client>(client_cfg, target());
        let sakuya_test_support::driving::SharedStart {
            connection: client_state,
            driver: client_work,
        } = crate::host::share(outgoing.start().unwrap());
        let client_conn = ConnectionHandle::new(client_state.clone());
        tasks.push(crate::host::spawn(client_work));

        let Some(input) = within("incoming connection", incoming.recv()).await else {
            panic!("server stopped accepting");
        };
        let configured = input.configure::<Server>(server_cfg);
        let sakuya_test_support::driving::SharedStart {
            connection: server_state,
            driver: server_work,
        } = crate::host::share(configured.start().unwrap());
        let server_conn = ConnectionHandle::new(server_state.clone());
        tasks.push(crate::host::spawn(server_work));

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
            }) && server_conn.lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(
                |l| match l {
                    ConnectionLoan::Live(g) => g.negotiation().is_some(),
                    _ => false,
                },
            )
        })
        .await;

        let candidate = PublishedCandidate {
            address: server_addr,
            local: Some(Sum2::V0(server_addr)),
            reachability: Reachability::Open,
        };
        server_conn.lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| {
            let ConnectionLoan::Live(mut g) = l else {
                panic!("server ended");
            };
            g.sync_desired(&[candidate]).unwrap();
        });
        wait_until("client receives candidate", || {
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

        let server_target = |path: PathId| {
            server_state
                .borrow_mut()
                .operate(&Open::<ServerChoices, Parts>::at(), |view| {
                    ViewField::<PathTableOf<ServerChoices>>::field(&view)
                        .paths()
                        .map(|paths| paths.target(path))
                })
                .unwrap()
                .flatten()
        };
        let server_local_limit = || {
            server_state
                .borrow_mut()
                .operate(&Open::<ServerChoices, Parts>::at(), |view| {
                    ViewField::<PathTableOf<ServerChoices>>::field(&view)
                        .paths()
                        .map(|paths| paths.local_limit())
                })
                .unwrap()
                .flatten()
        };
        let server_has_logical = |path: PathId| {
            server_state
                .borrow_mut()
                .operate(&LogicalPath::<ServerChoices, Parts>::at(path), |_| ())
                .unwrap()
                .is_some()
        };
        let client_largest_acked_zero = || {
            client_state
                .borrow_mut()
                .operate(
                    &LogicalPath::<ClientChoices, Parts>::at(PathId::ZERO),
                    |view| {
                        ViewField::<PacketNumbers>::field(&view)
                            .0
                            .get(PacketNumberSpaceKind::ApplicationData)
                            .and_then(|space| space.largest_acked())
                    },
                )
                .unwrap()
                .flatten()
        };

        // 1. PathId(1) is genuinely Unused on the server (no LogicalPath(1), target == Unused).
        let p1 = PathId::new(1);
        assert_eq!(server_target(p1), Some(PathIdStatus::Unused));
        assert!(!server_has_logical(p1));
        assert_eq!(server_local_limit(), Some(PathId::new(3)));

        // 2. Deliver PAIR_PATH(path_id=1, addresses=A) while PathId(1) is Unused.
        let addr_a = pair_addrs(server_addr, client_addr);
        let pn1 = seal_and_send_on_path_zero(&client_state, &server_state, &client_link_0, |buf| {
            PairPathFrame::new(VarIntField::shortest(p1), addr_a).write_to(buf);
        });
        wait_until("server acks PAIR_PATH(1, A)", || {
            client_largest_acked_zero() >= Some(pn1)
        })
        .await;
        assert_eq!(server_target(p1), Some(PathIdStatus::Unused));
        assert!(!server_has_logical(p1));

        // 3. Deliver PATH_ABANDON(path_id=1) -> AnswerAbandon without creating LogicalPath(1).
        let pn2 = seal_and_send_on_path_zero(&client_state, &server_state, &client_link_0, |buf| {
            write_path_abandon_frame(
                buf,
                PathAbandonFrame::new(
                    VarIntField::shortest(p1),
                    VarIntField::shortest(TransportErrorCode::NO_ERROR),
                ),
            );
        });
        wait_until("server acks PATH_ABANDON(1)", || {
            client_largest_acked_zero() >= Some(pn2)
        })
        .await;
        assert!(!server_has_logical(p1));

        // 4. Client had initial_max_path_id = 0, so server's AnswerAbandon waits for
        // MAX_PATH_ID >= 1 before transmitting PATH_ABANDON(1). Trigger a client open hint
        // so client advertises MAX_PATH_ID(1), letting server send PATH_ABANDON(1) and
        // retire PathId(1) through 3*PTO retention without ever creating LogicalPath(1).
        let client_addr_2 = addr("192.0.2.2:50001");
        let (handle_2, driver_2) = client_endpoint
            .add_connect_only_binding::<_, super::fixtures::Primary>(
                net.bind(client_addr_2),
                BindingDeclarations::default(),
            )
            .unwrap();
        tasks.push(spawn_binding_driver(driver_2));
        super::support::attach_client_source(&client_state, &handle_2).await;
        let link_2 = within("link 2", handle_2.connect_link(server_addr))
            .await
            .unwrap()
            .link()
            .clone();
        let blocked_res = client_conn
            .lend_connection::<Cap<YukariClientPairCap<ClientChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(g) = l else {
                    panic!("client ended");
                };
                g.begin_pair_and_probe(
                    link_2,
                    pair_addrs(server_addr, client_addr_2),
                    Reachability::Open,
                    VarInt::from(1u8),
                )
            });
        assert!(blocked_res.is_err());

        // Advance time until server PathTable::target(1) == Ended (ObservePathEntryEnding ran).
        wait_until("server path 1 reaches Ended", || {
            server_target(p1) == Some(PathIdStatus::Ended)
        })
        .await;
        assert!(!server_has_logical(p1));
        assert_eq!(server_local_limit(), Some(PathId::new(4)));

        // 5. Deliver conflicting PAIR_PATH(path_id=1, addresses=B != A).
        // If seen_pairs leaked, server would close with PROTOCOL_VIOLATION (ConflictingPairPath);
        // with ObservePathEntryEnding cleanup, server ignores it as Abandoned and stays healthy.
        let addr_b = pair_addrs(server_addr, addr("192.0.2.99:50099"));
        let pn3 = seal_and_send_on_path_zero(&client_state, &server_state, &client_link_0, |buf| {
            PairPathFrame::new(VarIntField::shortest(p1), addr_b).write_to(buf);
        });
        wait_until(
            "server acks conflicting PAIR_PATH(1, B) and stays healthy",
            || client_largest_acked_zero() >= Some(pn3),
        )
        .await;
        assert_eq!(server_target(p1), Some(PathIdStatus::Ended));

        super::support::assert_auxiliary_peer_unused(&net);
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

#[test]
fn a_h1_entity_prepared_pair_path_then_abandon_cleans_state_and_reclaims_budget() {
    run(async {
        let mut h = Harness::connect_enabled().await;
        let candidate = PublishedCandidate {
            address: h.server_addr,
            local: Some(Sum2::V0(h.server_addr)),
            reachability: Reachability::Open,
        };
        h.lend_entity(|g| g.sync_desired(&[candidate])).unwrap();
        wait_until("client receives candidate", || {
            h.lend_client(|g| {
                g.candidates()
                    .is_some_and(|c| c.effective_candidates().len() == 1)
            })
        })
        .await;
        wait_until("path 1 ready", || {
            h.client_path_ready_to_claim(PathId::new(1))
        })
        .await;

        // Block 1200B client probes so server keeps PathId(1) Prepared without claiming.
        h.net.set_path_mtu(Direction::ToServer, Some(200));
        let client_addr_2 = addr("192.0.2.2:50001");
        let handle_2 = h.add_client_binding(client_addr_2);
        super::support::attach_client_source(&h.client_state, &handle_2).await;
        let link_2 = within("link 2", handle_2.connect_link(h.server_addr))
            .await
            .unwrap()
            .link()
            .clone();
        h.lend_client_pair(|g| {
            g.begin_pair_and_probe(
                link_2,
                pair_addrs(h.server_addr, client_addr_2),
                Reachability::Open,
                VarInt::from(1u8),
            )
        })
        .unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            h.server_path_state(PathId::new(1)),
            Some(PathState::Prepared)
        );

        // Client abandons PathId(1) while unclaimed on server -> AnswerAbandon cleans up.
        h.client_conn
            .abandon_path(PathId::new(1), TransportErrorCode::NO_ERROR);
        h.net.set_path_mtu(Direction::ToServer, None);

        wait_until("path 1 retired on both ends", || {
            h.client_path_state(PathId::new(1)).is_none()
                && h.server_path_state(PathId::new(1)).is_none()
        })
        .await;

        // Subsequent pairing on PathId(2) works cleanly with no stale state.
        wait_until("path 2 ready", || {
            h.client_path_ready_to_claim(PathId::new(2))
        })
        .await;
        let client_addr_3 = addr("192.0.2.3:50002");
        let handle_3 = h.add_client_binding(client_addr_3);
        super::support::attach_client_source(&h.client_state, &handle_3).await;
        let link_3 = within("link 3", handle_3.connect_link(h.server_addr))
            .await
            .unwrap()
            .link()
            .clone();
        h.lend_client_pair(|g| {
            g.begin_pair_and_probe(
                link_3,
                pair_addrs(h.server_addr, client_addr_3),
                Reachability::Open,
                VarInt::from(1u8),
            )
        })
        .unwrap();
        wait_until("path 2 open on both ends", || {
            h.client_path_state(PathId::new(2)) == Some(PathState::Open)
                && h.server_path_state(PathId::new(2)) == Some(PathState::Open)
        })
        .await;

        h.shut_down().await;
    });
}

#[test]
fn a_h2_entity_active_probe_failure_sends_path_abandon_unstable_or_poor() {
    run(async {
        let client_granularity = Duration::from_secs(2);
        let mut c = CustomEndpoints::start(
            22,
            LossThresholds::recommended(Duration::from_millis(1)).unwrap(),
            LossThresholds::new(
                PacketThreshold::RECOMMENDED,
                RECOMMENDED_TIME_THRESHOLD,
                client_granularity,
                Duration::from_millis(1),
            )
            .unwrap(),
            standard_entity_yukari(),
            standard_client_yukari(8),
        )
        .await;
        c.wait_handshakes_and_yukari().await;

        let punch = PublishedCandidate {
            address: c.server_addr,
            local: Some(Sum2::V0(c.server_addr)),
            reachability: Reachability::Punch,
        };
        c.server_conn
            .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(mut g) = l else {
                    panic!("server ended");
                };
                g.sync_desired(&[punch]).unwrap();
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
        wait_until("path 1 prepared", || {
            c.client_path_state(PathId::new(1)) == Some(PathState::Prepared)
        })
        .await;
        // Block 1200B probes in both directions; path 0 small frames (PAIR_PATH / PATH_ABANDON) pass.
        c.net.set_path_mtu(Direction::ToServer, Some(200));
        c.net.set_path_mtu(Direction::ToClient, Some(200));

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

        let path = c
            .client_conn
            .lend_connection::<Cap<YukariClientPairCap<ClientChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(g) = l else {
                    panic!("client ended");
                };
                g.begin_pair_and_track(
                    link_2,
                    pair_addrs(c.server_addr, client_addr_2),
                    Reachability::Punch,
                    VarInt::from(1u8),
                )
            })
            .unwrap();

        assert_eq!(path.path_id(), PathId::new(1));
        let entity = super::support::submit_entity_probe(&c.server_conn, path.path_id()).await;
        wait_until("paired path abandoned as unstable", || {
            matches!(
                path.snapshot().abandoned,
                Some(
                    PathAbandonment::Peer {
                        error: PATH_UNSTABLE_OR_POOR,
                        ..
                    } | PathAbandonment::ValidationFailed { .. }
                        | PathAbandonment::CandidatesExhausted { .. }
                )
            )
        })
        .await;

        // Leaving the live table starts retention. The receiver and its
        // pairing can still exist until the logical path is torn down.
        // Retention lasts three PTOs. With the client's deliberately
        // coarse granularity this alone can exceed the usual five seconds.
        // Allow both peers the same deadline, including their RTT and ACK delay.
        let deadline = tokio::time::Instant::now() + client_granularity * 6;
        for (name, record) in [("client retirement", &path), ("entity retirement", &entity)] {
            let ended = tokio::time::timeout_at(deadline, async {
                loop {
                    let observation = record.observe();
                    match observation.changed {
                        Some(changed) => changed.await,
                        None => break observation.snapshot,
                    }
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{name} timed out with {:?}", record.snapshot()));
            assert!(
                matches!(ended.end, Some(PairedPathEnd::Retired { .. })),
                "{name}: {ended:?}"
            );
        }
        assert_eq!(c.client_path_state(PathId::new(1)), None);
        assert_eq!(c.server_path_state(PathId::new(1)), None);
        assert!(entity.snapshot().abandoned.is_some());

        // Restore MTUs and verify path budget is reclaimed by opening PathId(2).
        c.net.set_path_mtu(Direction::ToServer, None);
        c.net.set_path_mtu(Direction::ToClient, None);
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
        c.client_conn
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
            .unwrap();
        wait_until("path 2 open on both ends", || {
            c.client_path_state(PathId::new(2)) == Some(PathState::Open)
                && c.server_path_state(PathId::new(2)) == Some(PathState::Open)
        })
        .await;

        c.shut_down_within(true, Duration::from_secs(10)).await;
    });
}
