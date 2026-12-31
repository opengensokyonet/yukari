//! The same QUIC applications with an in-memory socket binding. Neither
//! traversal endpoint has access to the simulator's mapping table.
use super::*;
use nitori_clock_tokio::TokioClock;
use tokio::time::{Instant, sleep};
use yukari_memory_network::Attachment;
use yukari_memory_network::{
    FORWARDER_REGISTRATION_PAYLOAD, FilteringBehavior, GatewayBehavior, Hairpinning, IpVersion,
    MappingBehavior, MappingRefresh, Network, PortAssignment, RealmAddress, Translation,
};

#[test]
fn two_discovery_connections_feed_a_punch_across_two_nats() {
    exercise(Scenario::Healthy);
}

#[test]
fn stopped_forwarder_does_not_count_as_a_usable_relay() {
    exercise(Scenario::RelayStopped);
}

#[test]
fn direct_outage_requires_new_relay_progress_and_allows_another_punch() {
    exercise(Scenario::DirectOutage);
}

#[test]
fn peer_observes_close_after_validation_and_preserves_progress() {
    exercise(Scenario::Interrupted);
}

#[test]
fn completion_while_peer_is_still_observing_succeeds_on_both_sides() {
    exercise(Scenario::Skew);
}

#[test]
fn an_output_error_after_handshake_still_sends_an_abnormal_close() {
    exercise(Scenario::BrokenOutput);
}

#[derive(Clone, Copy)]
enum Scenario {
    Skew,
    BrokenOutput,
    Healthy,
    RelayStopped,
    DirectOutage,
    Interrupted,
}

fn exercise(scenario: Scenario) {
    yukari_test_support::composition::run(async {
        let network = Network::new(TokioClock, 19);
        let public = network.add_realm(IpVersion::V4);
        let bind = |realm, address: SocketAddr| {
            let host = network.add_host();
            let at = RealmAddress {
                realm,
                ip: address.ip(),
            };
            network.add_host_address(host, at).unwrap();
            network
                .bind(host, at, address.port())
                .unwrap()
                .into_link_binding()
        };
        let behavior = |hairpinning| GatewayBehavior {
            translation: Translation::Nat44 {
                mapping: MappingBehavior::EndpointIndependent,
                port_assignment: PortAssignment::Preserving,
                hairpinning,
            },
            filtering: FilteringBehavior::AddressAndPortDependent,
            refresh: MappingRefresh::OutboundOnly,
            mapping_timeout: Duration::from_secs(60),
            filtering_timeout: Duration::from_secs(60),
        };
        let behind = |external: &str| {
            let inside = network.add_realm(IpVersion::V4);
            let gateway = network
                .add_gateway(
                    inside,
                    public,
                    external.parse().unwrap(),
                    behavior(Hairpinning::Supported),
                )
                .unwrap();
            (inside, gateway)
        };
        let host = network.add_host();
        let address = RealmAddress {
            realm: public,
            ip: "192.0.2.1".parse().unwrap(),
        };
        network.add_host_address(host, address).unwrap();
        let relay = network.bind_forwarder(host, address, 4433).unwrap();
        let qad = "192.0.2.2:4434".parse().unwrap();
        let serve = provider(bind(public, qad));
        let duration = if matches!(scenario, Scenario::DirectOutage) {
            75
        } else {
            12
        };
        let trial = |side| Trial {
            side,
            forwarder: relay.local_addr(),
            provider: qad,
            duration: Duration::from_secs(duration),
        };
        let client_record = RefCell::new(Record::new());
        let entity_record = RefCell::new(Record::new());
        if matches!(scenario, Scenario::BrokenOutput) {
            struct FailOnConnection;
            impl std::io::Write for FailOnConnection {
                fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                    if bytes.starts_with(b"event=connected") {
                        return Err(std::io::ErrorKind::BrokenPipe.into());
                    }
                    Ok(bytes.len())
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }
            entity_record.borrow_mut().events = output::Events::new(FailOnConnection);
        }
        let relay_attachment = Attachment::Host {
            host,
            realm: public,
        };
        let (entity_binding, client_binding, shared_gateway) =
            if matches!(scenario, Scenario::RelayStopped) {
                // Loopback candidates are filtered, so no direct path can mask
                // the outage. Discovery is on another host and remains live.
                (
                    bind(public, "127.0.0.2:40000".parse().unwrap()),
                    bind(public, "127.0.0.3:40001".parse().unwrap()),
                    None,
                )
            } else {
                let (home, gateway) = behind("203.0.113.7");
                let shared = matches!(scenario, Scenario::DirectOutage);
                let other = if shared {
                    home
                } else {
                    behind("203.0.113.8").0
                };
                (
                    bind(home, "192.168.1.10:40000".parse().unwrap()),
                    bind(other, "192.168.2.10:40001".parse().unwrap()),
                    shared.then_some(gateway),
                )
            };
        let interrupt = async {
            if matches!(scenario, Scenario::Interrupted) {
                while !(client_record.borrow().direct() && entity_record.borrow().direct()) {
                    sleep(Duration::from_millis(10)).await;
                }
            } else {
                std::future::pending::<()>().await;
            }
            Ok(())
        };
        let entity = trial(Side::Entity {
            registration: FORWARDER_REGISTRATION_PAYLOAD.to_vec(),
        })
        .run_until(entity_binding, &entity_record, interrupt);
        let client = async {
            while relay.entity().is_none() {
                sleep(Duration::from_millis(1)).await;
            }
            if matches!(scenario, Scenario::Skew) {
                // Each relayed datagram crosses the forwarder attachment
                // twice. Delay the TLS final flight, not the close packet.
                network
                    .set_impairment(
                        relay_attachment,
                        yukari_memory_network::Impairment {
                            delay: Duration::from_millis(180),
                            ..Default::default()
                        },
                    )
                    .unwrap();
            }
            trial(Side::Client)
                .run_until(client_binding, &client_record, std::future::pending())
                .await
        };
        let disrupt = async {
            match scenario {
                Scenario::Skew => {
                    while client_record.borrow().stage != Stage::Traversal
                        || entity_record.borrow().stage != Stage::Traversal
                    {
                        sleep(Duration::from_millis(1)).await;
                    }
                    network
                        .set_impairment(relay_attachment, Default::default())
                        .unwrap();
                }
                Scenario::RelayStopped => {
                    while !client_record.borrow().relay_available() {
                        sleep(Duration::from_millis(10)).await;
                    }
                    network
                        .set_connected(
                            Attachment::Host {
                                host,
                                realm: public,
                            },
                            false,
                        )
                        .unwrap();
                }
                Scenario::DirectOutage => {
                    while !(client_record.borrow().direct() && entity_record.borrow().direct()) {
                        sleep(Duration::from_millis(10)).await;
                    }
                    // Disable only NAT hairpinning. The external ports stay
                    // stable when the peers refresh their QAD and relay links.
                    let gateway = shared_gateway.unwrap();
                    network
                        .set_gateway_behavior(gateway, behavior(Hairpinning::Unsupported))
                        .unwrap();
                    let outage = Instant::now();
                    while client_record.borrow().direct() {
                        sleep(Duration::from_millis(20)).await;
                    }
                    assert!(outage.elapsed() >= Duration::from_secs(29));
                    while !client_record.borrow().fell_back() {
                        sleep(Duration::from_millis(20)).await;
                    }
                    network
                        .set_gateway_behavior(gateway, behavior(Hairpinning::Supported))
                        .unwrap();
                }
                _ => {}
            }
        };
        let run = async {
            tokio::select! {
                stopped = serve => panic!("provider stopped: {stopped:?}"),
                results = async { tokio::join!(client, entity, disrupt) } => results,
            }
        };
        let (client_status, entity_status, ()) = timeout(Duration::from_secs(duration + 8), run)
            .await
            .unwrap_or_else(|_| {
                panic!("trial timed out, client={client_record:?}, entity={entity_record:?}")
            });
        let client = client_record.into_inner();
        let entity = entity_record.into_inner();
        if matches!(scenario, Scenario::Skew) {
            let skew = client
                .handshake
                .unwrap()
                .abs_diff(entity.handshake.unwrap());
            assert!(skew > Duration::from_millis(250), "handshake skew {skew:?}");
            assert_ne!(client.peer_completed, entity.peer_completed);
        }
        if matches!(scenario, Scenario::BrokenOutput) {
            assert!(
                matches!(entity_status, Err(TrialError::Output { source }) if source.kind() == std::io::ErrorKind::BrokenPipe)
            );
            assert!(
                matches!(client_status, Err(TrialError::ClientClosed { source }) if matches!(source.reason(),
                CloseReason::Peer(ImmediateClose::Application(close)) if close.code.get().get() == u64::from(shutdown::FAILED)))
            );
            return;
        }
        if matches!(scenario, Scenario::Interrupted) {
            assert!(matches!(entity_status, Err(TrialError::Interrupted)));
            let error = client_status.unwrap_err();
            let line = client.result(Some(error.label()));
            assert!(
                matches!(error, TrialError::ClientClosed { source } if matches!(source.reason(),
                CloseReason::Peer(ImmediateClose::Application(close)) if close.code.get().get() == u64::from(shutdown::INTERRUPTED)))
            );
            assert!(
                line.contains("stage=Traversal reason=client_closed")
                    && line.contains("punch=validated"),
                "{line}"
            );
            return;
        }
        client_status.unwrap();
        entity_status.unwrap();
        if matches!(scenario, Scenario::RelayStopped) {
            for record in [&client, &entity] {
                let result = record.result(None);
                assert!(
                    result.contains("relay_held=true relay_validated=true")
                        && result.contains("relay_recent=false relay=unknown fallback=false")
                        && !record.direct(),
                    "{result}"
                );
            }
            return;
        }
        if matches!(scenario, Scenario::DirectOutage) {
            let result = client.result(None);
            assert!(
                result.contains("fallback=true") && !result.contains("failed_path=unknown"),
                "{result}"
            );
            assert!(client.repunched(), "{client:?}");
        }
        let external: SocketAddr = "203.0.113.7:40000".parse().unwrap();
        assert_eq!(client.candidates, [external]);
        assert_eq!(entity.candidates, [external]);
        assert!(
            client.direct() && entity.direct(),
            "client {client:?}, entity {entity:?}"
        );
    });
}

#[test]
fn closing_a_real_provider_connection_clears_the_registration() {
    use yukari_address_discovery::QadSourceError;
    use yukari_test_support::composition::AppClose;

    yukari_test_support::composition::run(async {
        let network = Network::new(TokioClock, 29);
        let realm = network.add_realm(IpVersion::V4);
        let bind = |address: SocketAddr| {
            let host = network.add_host();
            let at = RealmAddress {
                realm,
                ip: address.ip(),
            };
            network.add_host_address(host, at).unwrap();
            network
                .bind(host, at, address.port())
                .unwrap()
                .into_link_binding()
        };
        let qad: SocketAddr = "192.0.2.2:4434".parse().unwrap();
        let local: SocketAddr = "198.51.100.1:41000".parse().unwrap();
        let endpoint = client();
        let (binding, driver) = endpoint
            .add_accepting_binding(bind(local), BindingDeclarations::default())
            .unwrap();
        let run = async {
            let outgoing = binding
                .connect_link(qad)
                .await
                .unwrap()
                .configure::<Receiver>(receiver_config(), target());
            let shared = host::share(
                outgoing.start().unwrap(),
                host::client_handshake(host::client_tickets()),
            );
            let handle =
                ConnectionHandle::new(shared.connection).expect("shared driver already claimed");
            let source = QadAddressSource::new(&handle);
            let table = SharedAddressTable::<LinkOf<super::Network>>::new();
            let local = Sum1::V0(local);
            let check = async {
                let changes = drive_external_address_source(source, table.writer.register_source());
                tokio::pin!(changes);
                tokio::select! {
                    error = &mut changes => panic!("source ended before first report: {error}"),
                    seen = table.reader.wait_external_change(&local, ObservationVersion::EMPTY) => {
                        assert!(seen.is_some());
                    }
                }
                let mut reports = Vec::new();
                table
                    .reader
                    .visit_external_addresses(&local, |peer| reports.push(*peer));
                assert_eq!(reports, [local]);
                handle.close(AppClose(7));
                assert!(matches!(changes.await, QadSourceError::Closed { .. }));
                assert_eq!(
                    table.reader.observation_version(&local),
                    ObservationVersion::EMPTY
                );
            };
            tokio::select! {
                biased;
                () = check => (),
                _ = shared.driver => panic!("transport stopped before the close was observed"),
            }
        };
        tokio::select! {
            result = provider(bind(qad)) => panic!("provider stopped: {result:?}"),
            _ = driver => panic!("client binding ended"),
            result = timeout(Duration::from_secs(5), run) => result.expect("discovery or close timed out"),
        }
    });
}

#[test]
fn every_setup_timeout_keeps_stage_and_prior_facts() {
    yukari_test_support::composition::run(async {
        for stage in [
            Stage::ProviderLink,
            Stage::ProviderHandshake,
            Stage::Observation,
            Stage::ForwarderLink,
            Stage::Admission,
            Stage::Handshake,
        ] {
            let record = RefCell::new(Record::new());
            record.borrow_mut().local = Some("192.0.2.2:4434".parse().unwrap());
            let error = setup(&record, stage, std::future::pending::<()>())
                .await
                .unwrap_err();
            assert!(
                std::error::Error::source(&error)
                    .unwrap()
                    .is::<tokio::time::error::Elapsed>()
            );
            let line = record.borrow().result(Some(error.label()));
            assert!(
                line.starts_with(&format!(
                    "event=result status=error stage={stage:?} reason=timeout local=192.0.2.2:4434"
                )),
                "{line}"
            );
            assert!(
                line.contains("punch=unknown") && line.contains("relay=unknown fallback=unknown")
            );
        }
    });
}

#[test]
fn missing_peer_or_observation_times_out_in_the_actual_trial() {
    yukari_test_support::composition::run(async {
        for stage in [
            Stage::ProviderHandshake,
            Stage::Observation,
            Stage::Admission,
            Stage::Handshake,
        ] {
            let network = Network::new(TokioClock, 35);
            let realm = network.add_realm(IpVersion::V4);
            let bind = |address: SocketAddr| {
                let host = network.add_host();
                let at = RealmAddress {
                    realm,
                    ip: address.ip(),
                };
                network.add_host_address(host, at).unwrap();
                network
                    .bind(host, at, address.port())
                    .unwrap()
                    .into_link_binding()
            };
            let local = "198.51.100.1:41000".parse().unwrap();
            let provider = "192.0.2.2:4434".parse().unwrap();
            let forwarder = "192.0.2.1:4433".parse().unwrap();
            let side = if stage == Stage::Admission {
                Side::Entity {
                    registration: FORWARDER_REGISTRATION_PAYLOAD.to_vec(),
                }
            } else {
                Side::Client
            };
            let trial = Trial {
                side,
                provider,
                forwarder,
                duration: Duration::from_secs(1),
            };
            let record = RefCell::new(Record::new());
            // A bound but undriven socket silently absorbs the handshake.
            let provider_binding = bind(provider);
            let _relay = bind(forwarder);
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let server = async {
                if stage == Stage::ProviderHandshake {
                    rx.await.unwrap();
                    drop(provider_binding);
                    return;
                }
                shutdown::serve_with(
                    provider_binding,
                    async {
                        rx.await.unwrap();
                        Ok(())
                    },
                    provider_config(stage != Stage::Observation),
                )
                .await
                .unwrap();
            };
            let client = async {
                let error = trial
                    .run_until(bind(local), &record, std::future::pending())
                    .await
                    .unwrap_err();
                tx.send(()).unwrap();
                let record = record.borrow();
                assert_eq!(record.stage, stage, "{error:?}");
                let line = record.result(Some(error.label()));
                assert!(
                    line.contains("status=error") && line.contains("reason=timeout"),
                    "{line} {error:?}"
                );
                assert_eq!(
                    record.last_observed.is_some(),
                    matches!(stage, Stage::Admission | Stage::Handshake)
                );
            };
            timeout(Duration::from_secs(135), async {
                tokio::join!(server, client);
            })
            .await
            .expect("trial failed to shut down");
        }
    });
}

#[test]
fn generic_application_close_and_early_completion_are_not_success() {
    use sakuya_stream_v1::connection::ApplicationImmediateClose;
    use sakuya_wire_v1::application_error::ApplicationErrorCode;
    let record = RefCell::new(Record::new());
    let closed = |code| {
        CloseReason::<std::io::Error>::Peer(ImmediateClose::Application(
            ApplicationImmediateClose {
                code: ApplicationErrorCode::new(sakuya_var_int::VarInt::from_u32(code)),
                reason_phrase: Default::default(),
            },
        ))
    };
    assert!(peer_finished(closed(shutdown::COMPLETE), &record).is_err());
    record.borrow_mut().connected();
    for code in [0, shutdown::FAILED, shutdown::INTERRUPTED, 7] {
        assert!(peer_finished(closed(code), &record).is_err());
    }
    assert!(!record.borrow().peer_completed);
}

#[test]
fn each_provider_run_owns_only_its_injected_stop_request() {
    yukari_test_support::composition::run(async {
        let network = Network::new(TokioClock, 43);
        let realm = network.add_realm(IpVersion::V4);
        let host = network.add_host();
        let at = RealmAddress {
            realm,
            ip: "192.0.2.2".parse().unwrap(),
        };
        network.add_host_address(host, at).unwrap();
        let bind = |port| network.bind(host, at, port).unwrap().into_link_binding();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let second = serve(bind(4435), async {
            rx.await.unwrap();
            Ok(())
        });
        tokio::pin!(second);
        let first = serve(bind(4434), async {
            tokio::task::yield_now().await;
            Ok(())
        });
        tokio::select! {
            biased;
            early = &mut second => panic!("second stopped with first: {early:?}"),
            result = first => result.unwrap(),
        }
        let third = serve(bind(4436), async {
            tokio::task::yield_now().await;
            Ok(())
        });
        tokio::select! {
            biased;
            early = &mut second => panic!("second stopped with third: {early:?}"),
            result = third => result.unwrap(),
        }
        tx.send(()).unwrap();
        timeout(Duration::from_secs(3), second)
            .await
            .unwrap()
            .unwrap();
    });
}
