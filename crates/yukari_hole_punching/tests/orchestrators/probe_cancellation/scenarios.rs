use super::*;
use futures_core::Stream as _;
use sakuya_connection::prelude::{AwaitHandshake as _, CloseConnection as _};

#[test]
fn n_m2_entity_active_probe_cancels_pending_connect_on_client_packet_arrival() {
    entity_probes(FirstProbe::Pending);
}

#[test]
fn entity_skips_an_unavailable_link_and_probes_the_next_client_address() {
    entity_probes(FirstProbe::Unavailable);
}

#[test]
fn failed_probe_link_is_skipped_once_without_blocking_other_requests() {
    entity_probes(FirstProbe::Failed);
}

#[test]
fn close_cancels_a_pending_probe_link_and_completes_observers() {
    entity_probes(FirstProbe::Close);
}

#[derive(Clone, Copy)]
enum FirstProbe {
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
        let (client_endpoint, client_reflow) = Endpoint::<InMemory, NoServer, Client>::new(
            endpoint_config(0xc11e_7700_0000_0000, (), client_cfg),
        )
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
        wait_until("entity has the prepaid request", || read().is_some()).await;
        let first_request = read().unwrap();
        let EntityProbeObservation::Waiting(wait) = first_request.observe() else {
            panic!("the first probe should not have a decision yet");
        };
        let EntityProbeObservation::Waiting(cancelled) = read().unwrap().observe() else {
            panic!("a read must not consume the request");
        };
        drop(cancelled);
        if let FirstProbe::Pending = first {
            // Losing the task while taking a link only cancels its attempt.
            // No other task runs between the poll and the ownership checks.
            let mut original = Box::pin(drive_entity_probes(server_conn.clone()));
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
        )));

        match first {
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

        within("independent probe decision", wait).await;
        let EntityProbeObservation::Decided(outcome) = first_request.observe() else {
            panic!("the first decision must be retained");
        };
        match first {
            FirstProbe::Pending => assert!(matches!(outcome, EntityProbeOutcome::PathOpened)),
            FirstProbe::Unavailable => assert!(matches!(
                outcome,
                EntityProbeOutcome::Skipped {
                    reason: ProbeFailure::Unavailable,
                    ..
                }
            )),
            FirstProbe::Failed => assert!(matches!(
                outcome,
                EntityProbeOutcome::Skipped {
                    reason: ProbeFailure::ConnectFailed,
                    ..
                }
            )),
            FirstProbe::Close => unreachable!(),
        }
        if let FirstProbe::Unavailable | FirstProbe::Failed = first {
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
