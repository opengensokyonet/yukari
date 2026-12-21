use core::{
    net::SocketAddr,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Waker},
};
use std::{sync::Arc, task::Wake};

use nitori_hetero::sum::Sum1;
use sakuya_connection::prelude::*;
use sakuya_connection_multipath::paths::State as PathState;
use sakuya_stream_v1::connection::{CloseReason, ImmediateClose};
use sakuya_test_support::network::Direction;
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::transport_error::TransportErrorCode;
use yukari_connection::{
    YukariMechanismEvent,
    capabilities::{
        BeginPairAndProbeError, ClientPathAbandonment, ClientPathEnd, EntityMutationError,
    },
    negotiation::NegotiationState,
    orchestrator::{ClientOrchestrator, ClientOrchestratorAction, LocalSocketInfo},
    policy::OrchestratorConfig,
    publish_table::PublishedCandidate,
};
use yukari_wire::{
    error::{CANDIDATE_ADDRESS_WITHDRAWN, PAIRING_REQUIRED},
    frame::pair_path::PairAddresses,
    reachability::Reachability,
};

use super::{
    fixtures::{addr, max_candidates, run, target, wait_until, within},
    rogue_part::connect_rogue_server_with_param,
    support::Harness,
};

fn pair_addrs(entity: SocketAddr, client: SocketAddr) -> PairAddresses {
    match (entity, client) {
        (SocketAddr::V4(entity), SocketAddr::V4(client)) => PairAddresses::V4 { entity, client },
        (SocketAddr::V6(entity), SocketAddr::V6(client)) => PairAddresses::V6 { entity, client },
        _ => panic!("mismatched address families"),
    }
}

#[derive(Default)]
struct PathWake(AtomicBool);

impl Wake for PathWake {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[test]
fn negotiation_candidates_pair_probe_active_probe_and_ping() {
    run(async {
        let mut h = Harness::connect_enabled().await;
        let expected = NegotiationState::Enabled {
            max_candidate_addresses: max_candidates(8),
        };
        assert_eq!(h.lend_client(|g| g.negotiation()), Some(expected));
        assert_eq!(h.lend_entity(|g| g.negotiation()), Some(expected));

        let punch_candidate = PublishedCandidate {
            address: h.server_addr,
            local: Some(Sum1::V0(h.server_addr)),
            reachability: Reachability::Punch,
        };
        h.lend_entity(|g| g.sync_desired(core::slice::from_ref(&punch_candidate)))
            .unwrap();

        wait_until("client receives published Punch candidate", || {
            h.lend_client(|g| {
                g.candidates()
                    .is_some_and(|c| c.effective_candidates().len() == 1)
            })
        })
        .await;

        let (candidates, locals, events) = h.lend_client(|g| {
            (
                g.candidates().unwrap().effective_candidates(),
                g.local_addresses(),
                g.drain_events(),
            )
        });
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].address, h.server_addr);
        assert_eq!(candidates[0].reachability, Reachability::Punch);
        assert_eq!(candidates[0].generation, VarInt::from(1u8));
        assert_eq!(locals, vec![h.client_addr]);
        assert!(events.contains(&YukariMechanismEvent::Enabled {
            max_candidate_addresses: max_candidates(8),
        }));
        assert!(events.contains(&YukariMechanismEvent::CandidatesChanged));

        let client_addr_2 = addr("192.0.2.2:50001");
        let client_handle_2 = h.add_client_binding(client_addr_2);
        let mut orch = ClientOrchestrator::new(OrchestratorConfig::standard());
        let orch_actions = h.lend_client(|g| {
            g.step_orchestrator(&mut orch, &[LocalSocketInfo::new(client_addr_2, vec![])])
        });
        assert_eq!(
            orch_actions,
            vec![ClientOrchestratorAction::StartPair {
                addresses: pair_addrs(h.server_addr, client_addr_2),
                local: client_addr_2,
                reachability: Reachability::Punch,
                generation: VarInt::from(1u8),
            }]
        );

        wait_until("client path 1 prepared with peer CID", || {
            h.client_path_ready_to_claim(PathId::new(1))
        })
        .await;

        // Drop 1200-byte client probes to server briefly so PAIR_PATH (small 1-RTT packet)
        // triggers server EntityActiveProbeCall before client probe arrives.
        h.net.set_path_mtu(Direction::ToServer, Some(200));
        let outgoing_2 = within(
            "client takes second link",
            client_handle_2.connect(h.server_addr, target()),
        )
        .await
        .unwrap();
        let link_2 = outgoing_2.link().clone();
        drop(outgoing_2);

        let before = h.lend_client(|g| {
            assert!(g.client_path(PathId::ZERO).is_none());
            assert!(g.client_path(PathId::new(1)).is_none());
            let budget = g.probe_quota().unwrap();
            assert_eq!(budget.observed_at, g.clock_now());
            assert_eq!(budget.available_bytes, budget.config.capacity());
            assert!(budget.next_refill_at.is_none());
            budget
        });
        let path = h
            .lend_client_pair(|g| {
                g.begin_pair_and_track(
                    link_2,
                    pair_addrs(h.server_addr, client_addr_2),
                    Reachability::Punch,
                    VarInt::from(1u8),
                )
            })
            .unwrap();
        let path_id = path.path_id();
        assert_eq!(path_id, PathId::new(1));
        assert_eq!(path.entity(), h.server_addr);
        let second = h.lend_client(|g| {
            let budget = g.probe_quota().unwrap();
            assert_eq!(
                budget.available_bytes,
                before.available_bytes - before.config.prepaid_per_probe()
            );
            assert_eq!(
                budget.next_refill_at,
                Some(budget.observed_at + budget.config.refill_interval())
            );
            assert_eq!(g.probe_quota(), Some(budget));
            g.client_path(path_id).unwrap()
        });
        let validation = second.observe();
        assert!(validation.snapshot.validated_at.is_none());

        wait_until(
            "server EntityActiveProbeCall sends probe to client_addr_2",
            || !h.net.sent_to(client_addr_2).is_empty(),
        )
        .await;

        h.net.set_path_mtu(Direction::ToServer, None);

        wait_until("path 1 validated and open on both ends", || {
            h.client_path_state(path_id) == Some(PathState::Open)
                && h.server_path_state(path_id) == Some(PathState::Open)
        })
        .await;

        let post_events = h.lend_client(|g| g.drain_events());
        assert!(
            post_events.contains(&YukariMechanismEvent::PathValidated { path_id }),
            "expected PathValidated event, got {post_events:?}"
        );

        within("paired path validated", validation.changed.unwrap()).await;
        assert!(path.snapshot().validated_at.is_some());
        assert_eq!(second.snapshot(), path.snapshot());

        let acked_before = h.client_largest_acked(path_id);
        h.lend_client(|g| g.ping_path(path_id));
        wait_until("client ping_path on path 1 is acknowledged", || {
            h.client_largest_acked(path_id) > acked_before
        })
        .await;

        assert!(h.lend_client(|g| g.active_ack_times().contains_key(&path_id)));

        // Observe the wake separately from readiness after all drivers
        // stop. The shutdown future must not supply our task's wake.
        let mut changed = second.observe().changed.unwrap();
        let task = Arc::new(PathWake::default());
        let waker = Waker::from(Arc::clone(&task));
        assert!(
            Pin::new(&mut changed)
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        h.shut_down().await;
        assert!(task.0.load(Ordering::Relaxed));
        assert!(
            Pin::new(&mut changed)
                .poll(&mut Context::from_waker(&waker))
                .is_ready()
        );
        assert!(matches!(
            path.snapshot().end,
            Some(ClientPathEnd::ConnectionClosed { at: Some(_) })
        ));
        assert!(second.observe().changed.is_none());
    });
}

#[test]
fn disabled_without_multipath_and_rejects_server_max_candidate_addresses() {
    run(async {
        for (server_mp, client_mp) in [(false, true), (true, false)] {
            let mut h = Harness::connect_with(server_mp, client_mp, 8).await;
            assert_eq!(
                h.lend_client(|g| g.negotiation()),
                Some(NegotiationState::Disabled)
            );
            assert_eq!(
                h.lend_entity(|g| g.negotiation()),
                Some(NegotiationState::Disabled)
            );
            let client_events = h.lend_client(|g| g.drain_events());
            assert!(client_events.contains(&YukariMechanismEvent::Disabled));

            let client_addr_2 = addr("192.0.2.2:50001");
            let handle_2 = h.add_client_binding(client_addr_2);
            let outgoing_2 = within(
                "client takes disabled link",
                handle_2.connect(h.server_addr, target()),
            )
            .await
            .unwrap();
            let link_2 = outgoing_2.link().clone();
            drop(outgoing_2);

            let pair_err = h
                .lend_client_pair(|g| {
                    g.begin_pair_and_probe(
                        link_2,
                        pair_addrs(h.server_addr, client_addr_2),
                        Reachability::Open,
                        VarInt::from(1u8),
                    )
                })
                .unwrap_err();
            assert!(matches!(pair_err, BeginPairAndProbeError::NotEnabled));
            h.lend_client(|g| {
                assert!(g.probe_quota().is_none());
                assert!(g.client_path(PathId::new(1)).is_none());
            });

            let entity_sync_err = h
                .lend_entity(|g| {
                    g.sync_desired(&[PublishedCandidate {
                        address: h.server_addr,
                        local: Some(Sum1::V0(h.server_addr)),
                        reachability: Reachability::Open,
                    }])
                })
                .unwrap_err();
            assert_eq!(entity_sync_err, EntityMutationError::NotEnabled);

            let entity_req_err = h.lend_entity(|g| g.request_pairing(false)).unwrap_err();
            assert_eq!(entity_req_err, EntityMutationError::NotEnabled);

            h.shut_down().await;
        }

        let (rogue_server, client_conn, cleanup) = connect_rogue_server_with_param(8).await;
        let client_close = within(
            "client closes on server max_candidate_addresses",
            client_conn.closed(),
        )
        .await;
        match &client_close {
            CloseReason::Local(cause) => {
                let immediate = cause
                    .immediate_close()
                    .expect("transport close has immediate close");
                assert_eq!(
                    immediate,
                    ImmediateClose::Transport(
                        sakuya_stream_v1::connection::TransportImmediateClose {
                            code: TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
                            frame_type: None,
                            reason_phrase: match &immediate {
                                ImmediateClose::Transport(t) => t.reason_phrase.clone(),
                                ImmediateClose::Application(_) => unreachable!(),
                            },
                        }
                    )
                );
            }
            other => panic!("expected local TRANSPORT_PARAMETER_ERROR close, got {other:?}"),
        }
        let server_close = within(
            "rogue server observes peer TRANSPORT_PARAMETER_ERROR",
            rogue_server.closed(),
        )
        .await;
        assert!(
            matches!(
                &server_close,
                CloseReason::Peer(ImmediateClose::Transport(close))
                    if close.code == TransportErrorCode::TRANSPORT_PARAMETER_ERROR
            ),
            "unexpected server close reason: {server_close:?}"
        );
        cleanup.await;
    });
}

#[test]
fn one_rtt_frame_loss_automatically_retransmits() {
    run(async {
        let mut h = Harness::connect_enabled().await;
        let candidate = PublishedCandidate {
            address: h.server_addr,
            local: Some(Sum1::V0(h.server_addr)),
            reachability: Reachability::Punch,
        };

        // 1) Drop 1-RTT CANDIDATE_ADDRESS toward client, verify loss & auto retransmission.
        let initial_to_client_drops = h.net.dropped(Direction::ToClient).len();
        h.net.set_path_mtu(Direction::ToClient, Some(16));
        h.lend_entity(|g| g.sync_desired(core::slice::from_ref(&candidate)))
            .unwrap();

        wait_until("CANDIDATE_ADDRESS packet dropped on ToClient", || {
            h.net.dropped(Direction::ToClient).len() > initial_to_client_drops
        })
        .await;
        assert!(
            h.lend_client(|g| g.candidates().unwrap().effective_candidates().is_empty()),
            "client must not have candidates while packet was dropped"
        );

        h.net.set_path_mtu(Direction::ToClient, None);
        wait_until("retransmitted CANDIDATE_ADDRESS reaches client", || {
            h.lend_client(|g| g.candidates().unwrap().effective_candidates().len() == 1)
        })
        .await;

        // 2) Drop 1-RTT PAIR_PATH toward server, verify loss & auto retransmission.
        wait_until("client path 1 prepared with peer CID", || {
            h.client_path_ready_to_claim(PathId::new(1))
        })
        .await;
        let client_addr_2 = addr("192.0.2.2:50001");
        let handle_2 = h.add_client_binding(client_addr_2);
        let outgoing_2 = within(
            "client takes second link for retransmission test",
            handle_2.connect(h.server_addr, target()),
        )
        .await
        .unwrap();
        let link_2 = outgoing_2.link().clone();
        drop(outgoing_2);

        let initial_to_server_fates = h.net.fates(Direction::ToServer).len();
        h.net.set_path_mtu(Direction::ToServer, Some(16));
        let path_id = h
            .lend_client_pair(|g| {
                g.begin_pair_and_probe(
                    link_2,
                    pair_addrs(h.server_addr, client_addr_2),
                    Reachability::Punch,
                    VarInt::from(1u8),
                )
            })
            .unwrap();
        assert_eq!(path_id, PathId::new(1));

        wait_until("PAIR_PATH packet dropped on ToServer", || {
            h.net
                .fates(Direction::ToServer)
                .into_iter()
                .skip(initial_to_server_fates)
                .any(|f| f.dropped.is_some() && f.len < 100)
        })
        .await;
        assert_eq!(h.server_path_state(path_id), Some(PathState::Prepared));

        h.net.set_path_mtu(Direction::ToServer, None);
        wait_until("retransmitted PAIR_PATH and probe open path 1", || {
            h.server_path_state(path_id) == Some(PathState::Open)
                && h.client_path_state(path_id) == Some(PathState::Open)
        })
        .await;

        h.shut_down().await;
    });
}

#[test]
fn withdrawn_candidate_abandons_with_withdrawn_code_and_blocks_retries() {
    run(async {
        let mut h = Harness::connect_enabled().await;
        let candidate = PublishedCandidate {
            address: h.server_addr,
            local: Some(Sum1::V0(h.server_addr)),
            reachability: Reachability::Punch,
        };
        h.lend_entity(|g| g.sync_desired(core::slice::from_ref(&candidate)))
            .unwrap();
        wait_until("client learns candidate gen 1", || {
            h.lend_client(|g| g.candidates().unwrap().effective_candidates().len() == 1)
        })
        .await;
        wait_until("client path 1 prepared with peer CID", || {
            h.client_path_ready_to_claim(PathId::new(1))
        })
        .await;

        let client_addr_2 = addr("192.0.2.2:50001");
        let handle_2 = h.add_client_binding(client_addr_2);
        let outgoing_2 = within(
            "client takes second link for withdrawn test",
            handle_2.connect(h.server_addr, target()),
        )
        .await
        .unwrap();
        let link_2 = outgoing_2.link().clone();
        drop(outgoing_2);

        // Withdraw on server while briefly holding ToClient so client races PAIR_PATH(gen 1)
        // against the withdrawn table.
        h.net.set_path_mtu(Direction::ToClient, Some(16));
        h.lend_entity(|g| g.withdraw_slot(VarInt::ZERO)).unwrap();
        let path_id = h
            .lend_client_pair(|g| {
                g.begin_pair_and_probe(
                    link_2,
                    pair_addrs(h.server_addr, client_addr_2),
                    Reachability::Punch,
                    VarInt::from(1u8),
                )
            })
            .unwrap();
        assert_eq!(path_id, PathId::new(1));
        let retained = h.lend_client(|g| {
            let _ = g.drain_events();
            g.client_path(path_id).unwrap()
        });
        h.net.set_path_mtu(Direction::ToClient, None);

        wait_until(
            "client observes CANDIDATE_ADDRESS_WITHDRAWN retention",
            || {
                h.lend_client(|g| {
                    g.pairing()
                        .is_some_and(|p| p.is_withdrawn_blocked(h.server_addr, VarInt::from(1u8)))
                })
            },
        )
        .await;

        let (pairing, events) = h.lend_client(|g| (g.pairing().unwrap(), g.drain_events()));
        assert!(matches!(
            retained.snapshot().abandoned,
            Some(ClientPathAbandonment::Peer {
                error: CANDIDATE_ADDRESS_WITHDRAWN,
                ..
            })
        ));
        assert!(pairing.is_withdrawn_blocked(h.server_addr, VarInt::from(1u8)));
        assert!(!pairing.is_withdrawn_blocked(h.server_addr, VarInt::from(2u8)));
        assert!(
            events.contains(&YukariMechanismEvent::PathAbandoned {
                path_id,
                error: Some(CANDIDATE_ADDRESS_WITHDRAWN),
            }),
            "expected PathAbandoned with CANDIDATE_ADDRESS_WITHDRAWN, got {events:?}"
        );

        h.shut_down().await;
    });
}

#[test]
fn request_pairing_escalates_and_never_downgrades() {
    run(async {
        let h = Harness::connect_enabled().await;
        let initial = h.lend_client(|g| g.request_pairing()).unwrap();
        assert!(!initial.has_requested());
        assert!(!initial.is_required());

        h.lend_entity(|g| g.request_pairing(false)).unwrap();
        wait_until("client receives optional REQUEST_PAIRING", || {
            h.lend_client(|g| {
                g.request_pairing()
                    .is_some_and(|r| r.has_requested() && !r.is_required())
            })
        })
        .await;
        let events = h.lend_client(|g| g.drain_events());
        assert!(events.contains(&YukariMechanismEvent::PairingRequested { required: false }));

        h.lend_entity(|g| g.request_pairing(true)).unwrap();
        wait_until("client receives required REQUEST_PAIRING", || {
            h.lend_client(|g| g.request_pairing().is_some_and(|r| r.is_required()))
        })
        .await;
        let events = h.lend_client(|g| g.drain_events());
        assert!(events.contains(&YukariMechanismEvent::PairingRequested { required: true }));

        // Attempt downgrade on server -> must remain required with no pending frame.
        h.lend_entity(|g| {
            g.request_pairing(false).unwrap();
            let state = g.request_pairing_state().unwrap();
            assert!(state.is_required());
            assert_eq!(state.peek_pending_frame(), None);
        });

        assert!(!h.lend_client(|g| g.ping_path(PathId::ZERO)));
        let acked_before = h.client_largest_acked(PathId::ZERO);
        h.ping_client_path_zero();
        wait_until(
            "round trip after non-downgrade request_pairing(false)",
            || h.client_largest_acked(PathId::ZERO) > acked_before,
        )
        .await;

        let final_req = h.lend_client(|g| g.request_pairing()).unwrap();
        assert!(final_req.has_requested());
        assert!(final_req.is_required());
        let trailing_events = h.lend_client(|g| g.drain_events());
        assert!(
            !trailing_events.contains(&YukariMechanismEvent::PairingRequested { required: false }),
            "unexpected downgrade event: {trailing_events:?}"
        );

        h.shut_down().await;
    });
}

#[test]
fn close_pairing_required_closes_with_pairing_required_code() {
    run(async {
        let h = Harness::connect_enabled().await;

        h.lend_entity(|g| g.close_pairing_required());

        let client_reason = within(
            "client observes PAIRING_REQUIRED peer close",
            h.client_conn.closed(),
        )
        .await;
        assert!(
            matches!(
                &client_reason,
                CloseReason::Peer(ImmediateClose::Transport(close))
                    if close.code == PAIRING_REQUIRED && close.frame_type.is_none()
            ),
            "expected peer PAIRING_REQUIRED close, got {client_reason:?}"
        );

        let server_reason = within(
            "server observes PAIRING_REQUIRED local close",
            h.server_conn.closed(),
        )
        .await;
        match &server_reason {
            CloseReason::Local(cause) => {
                let immediate = cause
                    .immediate_close()
                    .expect("transport close has immediate close");
                assert!(
                    matches!(
                        &immediate,
                        ImmediateClose::Transport(close)
                            if close.code == PAIRING_REQUIRED && close.frame_type.is_none()
                    ),
                    "expected local PAIRING_REQUIRED close, got {immediate:?}"
                );
            }
            other => panic!("expected local PAIRING_REQUIRED close, got {other:?}"),
        }

        h.shut_down().await;
    });
}
