use super::*;
use sakuya_connection::prelude::{AwaitHandshake as _, CloseConnection as _};
use yukari_address::shared::OpenAddress;
use yukari_connection::{
    YukariArgs,
    policy::AddressFilterPolicy,
    quota::{ProbeQuotaConfig, ReachabilityReserve},
};
use yukari_hole_punching::external_driver::drive_entity_publisher;

use crate::orchestrators::fixtures::{assert_live_source, attach_client_source, auxiliary_peer};

#[test]
fn n_m2_entity_active_probe_cancels_pending_connect_on_client_packet_arrival() {
    entity_probes(FirstProbe::Pending);
}

#[test]
fn another_driver_can_take_over_an_unavailable_link() {
    entity_probes(FirstProbe::Unavailable);
}

#[test]
fn failed_probe_allows_parallel_progress_and_takeover() {
    entity_probes(FirstProbe::Failed);
}

#[test]
fn close_cancels_a_pending_probe_link_and_completes_observers() {
    entity_probes(FirstProbe::Close);
}

#[test]
fn network_change_restores_current_punch_candidates_after_withdrawal() {
    entity_probes(FirstProbe::Exhaust(Recovery::NetworkChange));
}

#[test]
fn timed_refill_restores_current_punch_candidates_after_withdrawal() {
    entity_probes(FirstProbe::Exhaust(Recovery::Refill));
}

async fn expect_candidates(
    read: impl Fn() -> HashSet<(SocketAddr, Reachability)>,
    expected: &HashSet<(SocketAddr, Reachability)>,
) {
    let deadline = tokio::time::Instant::now() + crate::orchestrators::fixtures::DEADLINE;
    loop {
        let actual = read();
        if &actual == expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected {expected:?}, last saw {actual:?}"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[derive(Clone, Copy)]
enum Recovery {
    NetworkChange,
    Refill,
}

#[derive(Clone, Copy)]
enum FirstProbe {
    Exhaust(Recovery),
    Close,
    Failed,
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
                FirstProbe::Exhaust(_) => BlockedConnectBeside::None,
                FirstProbe::Pending | FirstProbe::Close => BlockedConnectBeside::Pending {
                    peer: client_addr_2,
                    polled: Arc::clone(&blocked_polled),
                    dropped: Arc::clone(&blocked_dropped),
                },
                FirstProbe::Unavailable | FirstProbe::Failed => BlockedConnectBeside::RefuseOnce {
                    fail: matches!(first, FirstProbe::Failed),
                    peer: client_addr_2,
                    attempts: attempts.clone(),
                },
            },
            gate: Arc::clone(&gate),
        };

        let entity = if matches!(first, FirstProbe::Exhaust(_)) {
            let charge = ProbeQuotaConfig::standard().prepaid_per_probe();
            let quota = ProbeQuotaConfig::new(
                charge,
                charge,
                Duration::from_secs(2),
                charge,
                ReachabilityReserve::new(0, 0, 0).unwrap(),
            )
            .unwrap();
            YukariArgs::entity(quota, AddressFilterPolicy::default())
        } else {
            standard_entity_yukari()
        };
        let server_cfg = ServerConnectionConfig::new(
            ServerStarts,
            ServerCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 4096,
            },
            thresholds(),
            list![
                v1_config!(PendingServerChoices, Parts),
                multipath_args(true),
                entity,
            ],
        )
        .unwrap();
        let crate::host::Listening {
            endpoint: server_endpoint,
            mut incoming,
            service,
        } = crate::host::server(
            gated_config(0x5e5e_7700_0000_0000),
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
            ),
            crate::orchestrators::fixtures::DEADLINE,
        );
        let (_, server_binding_driver) = server_endpoint
            .add_accepting_binding(server_binding, BindingDeclarations::default())
            .unwrap();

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
        let client_endpoint = crate::host::client(endpoint_config(0xc11e_7700_0000_0000));
        let (client_handle, client_binding_driver) = client_endpoint
            .add_connect_only_binding(net.bind(client_addr), BindingDeclarations::default())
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
        let configured = input.configure::<PendingServer>(server_cfg);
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
            }) && server_conn
                .lend_connection::<Cap<YukariEntityCap<PendingServerChoices, Parts>>, (), _>(|l| {
                    match l {
                        ConnectionLoan::Live(g) => g.negotiation().is_some(),
                        _ => false,
                    }
                })
        })
        .await;

        let table = shared_address_table::<NoAddressLink>();
        let set_local = |local| {
            table.writer.set_local_punch_addresses([LocalPunchAddress {
                address: server_addr,
                local,
            }])
        };
        set_local(server_addr);
        let punch = PublishedCandidate {
            address: server_addr,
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
        attach_client_source(&client_state, &handle_2).await;
        assert_live_source(&client_conn, client_addr_2);
        let link_2 = within("link 2", handle_2.connect_link(server_addr))
            .await
            .unwrap()
            .link()
            .clone();

        let (handle_3, driver_3) = client_endpoint
            .add_connect_only_binding(net.bind(client_addr_3), BindingDeclarations::default())
            .unwrap();
        tasks.push(spawn_binding_driver(driver_3));
        attach_client_source(&client_state, &handle_3).await;
        let link_3 = within("link 3", handle_3.connect_link(server_addr))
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
        let read = || {
            server_conn.lend_connection::<Cap<YukariEntityCap<PendingServerChoices, Parts>>, (), _>(
                |loan| match loan {
                    ConnectionLoan::Live(guard) => guard
                        .pending_probes()
                        .into_iter()
                        .find(|probe| probe.path_id() == p1),
                    ConnectionLoan::Ended(_) => None,
                },
            )
        };
        wait_until("entity has the pending request", || read().is_some()).await;
        let first_request = read().unwrap();
        let EntityProbeObservation::Waiting(wait) = first_request.observe() else {
            panic!("the first probe should not have a decision yet");
        };
        let EntityProbeObservation::Waiting(cancelled) = read().unwrap().observe() else {
            panic!("a read must not consume the request");
        };
        drop(cancelled);
        if let FirstProbe::Exhaust(recovery) = first {
            const DELAY: Duration = Duration::from_millis(100);
            let relay = (addr("198.51.100.2:443"), Reachability::Relay);
            let open = (addr("198.51.100.3:443"), Reachability::Open);
            let original = (server_addr, Reachability::Punch);
            let replacement = (addr("198.51.100.4:443"), Reachability::Punch);
            let candidates = || {
                client_conn.lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(
                    |loan| {
                        let ConnectionLoan::Live(mut g) = loan else {
                            panic!("client ended");
                        };
                        g.candidates()
                            .unwrap()
                            .effective_candidates()
                            .into_iter()
                            .map(|entry| (entry.address, entry.reachability))
                            .collect::<HashSet<_>>()
                    },
                )
            };
            let quota = || {
                server_conn
                    .lend_connection::<Cap<YukariEntityCap<PendingServerChoices, Parts>>, (), _>(
                        |loan| {
                            let ConnectionLoan::Live(g) = loan else {
                                panic!("server ended");
                            };
                            g.probe_quota().unwrap()
                        },
                    )
            };
            table.writer.set_relay_addresses([relay.0]);
            table.writer.set_open_addresses([OpenAddress {
                address: open.0,
                local: None,
            }]);
            tasks.push(tokio::task::spawn_local(drive_entity_publisher(
                server_conn.clone(),
                table.reader.clone(),
                table.reader.clone(),
                DELAY,
            )));
            let initial = HashSet::from([original, relay, open]);
            expect_candidates(candidates, &initial).await;
            let full = quota();
            assert_eq!(full.available_bytes, full.config.prepaid_per_probe());
            tasks.push(tokio::task::spawn_local(drive_entity_probes(
                server_conn.clone(),
                table.reader.clone(),
            )));
            within("entity commits the only probe", wait).await;
            assert!(matches!(
                first_request.observe(),
                EntityProbeObservation::Decided(EntityProbeOutcome::Started { .. })
            ));
            let empty = quota();
            assert_eq!(empty.available_bytes, 0);
            let refill = empty.next_refill_at.unwrap();
            tokio::time::sleep(DELAY / 2).await;
            assert_eq!(candidates(), initial);
            let retained = HashSet::from([relay, open]);
            expect_candidates(candidates, &retained).await;
            let withdrawn = quota();
            assert!(withdrawn.observed_at - empty.observed_at >= DELAY);
            assert_eq!(withdrawn.available_bytes, 0);

            table.writer.set_local_punch_addresses([LocalPunchAddress {
                address: replacement.0,
                local: server_addr,
            }]);
            tokio::time::sleep(DELAY).await;
            assert_eq!(candidates(), retained);
            assert!(quota().observed_at < refill);
            if let Recovery::NetworkChange = recovery {
                table.writer.notify_network_change();
            }
            let restored = HashSet::from([replacement, relay, open]);
            expect_candidates(candidates, &restored).await;
            let recovered = quota();
            assert_eq!(recovered.available_bytes, full.available_bytes);
            match recovery {
                Recovery::NetworkChange => assert!(recovered.observed_at < refill),
                Recovery::Refill => assert!(recovered.observed_at >= refill),
            }

            client_conn.close(AppClose(0));
            let _ = within("client closed on shutdown", client_conn.closed()).await;
            drop((incoming, client_handle));
            server_endpoint.close();
            client_endpoint.close();
            for task in tasks {
                within("driver task ended after recovery", task)
                    .await
                    .unwrap();
            }
            return;
        }
        if let FirstProbe::Pending = first {
            // A host connector can consult the connection. Replacing only
            // the local mapping cancels the old wait without settling the request.
            let other = addr("198.51.100.2:443");
            let called = std::cell::RefCell::new(Vec::new());
            let mut custom = Box::pin(drive_entity_probes_with(
                server_conn.clone(),
                &table.reader,
                |local, peer| {
                    assert!(read().unwrap().same_request(&first_request));
                    assert_eq!(peer, client_addr_2);
                    called.borrow_mut().push(local);
                    let polled = blocked_polled.clone();
                    let dropped = blocked_dropped.clone();
                    async move {
                        if local == other {
                            return Err(());
                        }
                        let pending = PendOrReady::Pending { polled, dropped };
                        let _ = pending.await;
                        Err(())
                    }
                },
            ));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(custom.as_mut().poll(&mut cx).is_pending());
            assert!(blocked_polled.load(Ordering::Acquire));
            assert!(!blocked_dropped.load(Ordering::Acquire));
            set_local(other);
            assert!(custom.as_mut().poll(&mut cx).is_pending());
            assert!(blocked_dropped.load(Ordering::Acquire));
            assert!(custom.as_mut().poll(&mut cx).is_pending());
            assert_eq!(*called.borrow(), [server_addr, other]);
            drop(custom);
            // Return a valid link from a new binding, changing the mapping
            // during the very poll that completes the old attempt.
            let (other_handle, other_driver) = server_endpoint
                .add_connect_only_binding(
                    GatedBinding {
                        inner: net.bind(other),
                        blocked: BlockedConnectBeside::Pending {
                            peer: client_addr_2,
                            polled: blocked_polled.clone(),
                            dropped: blocked_dropped.clone(),
                        },
                        gate: gate.clone(),
                    },
                    BindingDeclarations::default(),
                )
                .unwrap();
            tasks.push(spawn_binding_driver(other_driver));
            let old = within(
                "alternate server link",
                other_handle.connect_link(client_addr_2),
            )
            .await
            .unwrap()
            .link()
            .clone();
            let selections = std::cell::RefCell::new(Vec::new());
            let mut remapped = Box::pin(drive_entity_probes_with(
                server_conn.clone(),
                &table.reader,
                |local, peer| {
                    assert_eq!(peer, client_addr_2);
                    selections.borrow_mut().push(local);
                    let old = old.clone();
                    let set_local = &set_local;
                    async move {
                        if local == other {
                            set_local(server_addr);
                            Ok(old)
                        } else {
                            Err(())
                        }
                    }
                },
            ));
            assert!(
                remapped
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            assert_eq!(*selections.borrow(), [other, server_addr]);
            assert!(read().unwrap().same_request(&first_request));
            drop(remapped);
            blocked_polled.store(false, Ordering::Release);
            blocked_dropped.store(false, Ordering::Release);
            // Losing the task while taking a link only cancels its attempt.
            // No other task runs between the poll and the ownership checks.
            let mut original = Box::pin(drive_entity_probes(server_conn.clone(), &table.reader));
            assert!(
                original
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            assert!(blocked_polled.load(Ordering::Acquire));
            drop(original);
            assert!(blocked_dropped.load(Ordering::Acquire));
            assert!(read().unwrap().same_request(&first_request));
            assert!(matches!(
                first_request.observe(),
                EntityProbeObservation::Waiting(_)
            ));
            blocked_polled.store(false, Ordering::Release);
            blocked_dropped.store(false, Ordering::Release);
        }
        tasks.push(tokio::task::spawn_local(drive_entity_probes(
            server_conn.clone(),
            table.reader.clone(),
        )));

        match first {
            FirstProbe::Exhaust(_) => unreachable!(),
            FirstProbe::Pending | FirstProbe::Close => {
                wait_until("server polls pending connect_beside for PathId(1)", || {
                    blocked_polled.load(Ordering::Acquire)
                })
                .await;
                assert!(!blocked_dropped.load(Ordering::Acquire));
            }
            FirstProbe::Unavailable | FirstProbe::Failed => {
                wait_until("server tries connect_beside for PathId(1)", || {
                    !attempts.lock().unwrap().is_empty()
                })
                .await;
            }
        }

        if let FirstProbe::Close = first {
            assert!(net.sent_to(auxiliary_peer()).is_empty());
            server_conn.close(AppClose(1));
            within("probe observes close", wait).await;
            assert!(matches!(
                first_request.observe(),
                EntityProbeObservation::Decided(EntityProbeOutcome::ConnectionClosed)
            ));
            wait_until("pending probe cancelled on close", || {
                blocked_dropped.load(Ordering::Acquire)
            })
            .await;
            drop((incoming, client_handle));
            server_endpoint.close();
            client_endpoint.close();
            for task in tasks {
                within("task ended after close", task).await.unwrap();
            }
            return;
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
            wait_until(
                "second active probe passes the first pending attempt",
                || !net.sent_to(client_addr_3).is_empty(),
            )
            .await;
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

        if let FirstProbe::Unavailable | FirstProbe::Failed = first {
            // The second pairing progressed without releasing the first client's packets.
            assert_eq!(attempts.lock().unwrap().len(), 1);
            assert!(net.sent_to(client_addr_2).is_empty());
            assert_eq!(server_path_state(p1), Some(PathState::Prepared));
            assert!(read().unwrap().same_request(&first_request));
            assert!(matches!(
                first_request.observe(),
                EntityProbeObservation::Waiting(_)
            ));
            tasks.push(tokio::task::spawn_local(drive_entity_probes(
                server_conn.clone(),
                table.reader.clone(),
            )));
        }
        within("independent probe decision", wait).await;
        let EntityProbeObservation::Decided(outcome) = first_request.observe() else {
            panic!("the first decision must be retained");
        };
        match first {
            FirstProbe::Pending => assert!(matches!(outcome, EntityProbeOutcome::PathOpened)),
            FirstProbe::Unavailable | FirstProbe::Failed => {
                assert!(matches!(outcome, EntityProbeOutcome::Started { .. }));
                assert_eq!(attempts.lock().unwrap().len(), 2);
                gate.release(client_addr_2);
            }
            FirstProbe::Close | FirstProbe::Exhaust(_) => unreachable!(),
        }
        gate.release(client_addr_3);

        wait_until("paths 1 and 2 open on both ends", || {
            client_path_state(p1) == Some(PathState::Open)
                && server_path_state(p1) == Some(PathState::Open)
                && client_path_state(p2) == Some(PathState::Open)
                && server_path_state(p2) == Some(PathState::Open)
        })
        .await;

        assert!(net.sent_to(auxiliary_peer()).is_empty());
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
