//! Hostile-peer security audit regression tests.

use core::{
    num::{NonZeroU32, NonZeroU64},
    time::Duration,
};
use std::sync::Arc;

use kasen_handshake::{client::ticket::TakeOnceTicketMap, clock::SystemClock};
use nitori_clock_tokio::TokioClock;
use nitori_driver::need::Cap;
use nitori_hetero::list::list;
use sakuya_connection::{
    prelude::*,
    v1::{
        application_handles::{connection::ConnectionHandle, entry::ConnectionLoan},
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_multipath::{
    MultipathConnectionArgs,
    paths::{
        PathIdStatus, State as PathState,
        budget::{OnePathAtATime, PathBudget},
    },
};
use sakuya_endpoint_v1::{
    config::{
        BindingDeclarations, ClientConfig, ClientCryptoReceiveCapacities, ServerConnectionConfig,
        ServerCryptoReceiveCapacities,
    },
    retry::{CapacityFraction, LoadStatelessRetryPolicy},
};
use sakuya_test_support::network::{Impairments, MemoryNetwork};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::frame::write::DelimitedFrame as _;
use yukari_connection::{
    YukariArgs, capabilities::YukariEntityCap, policy::AddressFilterPolicy,
    publish_table::PublishedCandidate, quota::ProbeQuotaConfig,
};
use yukari_wire::{
    frame::{
        candidate_address::CandidateAddressFrame, pair_path::PairPathFrame,
        withdraw_candidate_address::WithdrawCandidateAddressFrame,
    },
    reachability::Reachability,
    transport_parameter::MaxCandidateAddresses,
};

use super::{
    fixtures::{
        AppClose, Client, ClientChoices, ClientStarts, ClientTokens, Parts, Primary, Server,
        ServerChoices, ServerStarts, addr, aead_tokens, endpoint_config, run, spawn_binding_driver,
        target, thresholds, wait_until, within,
    },
    raw_frames::{
        seal_and_send_client_on_path_zero, seal_and_send_server_on_path_zero, server_target,
    },
    support::{Harness, pair_addrs},
};

/// Regression test for HP-2:
/// Under `AddressFilterPolicy::new(false)`, the entity rejects PAIR_PATH active
/// probes targeting NAT64-embedded loopback/private/link-local, RFC 8215 local
/// NAT64, SIIT IPv4-translated, deprecated site-local, and discard-only IPv6
/// prefixes, while continuing to allow legitimate public NAT64 targets such as
/// `[64:ff9b::1.1.1.1]`.
#[test]
fn entity_filter_rejects_nat64_embedded_internal_and_special_ipv6_while_allowing_public_nat64() {
    run(async {
        let server_v6 = addr("[2001:db8::1]:443");
        let client_v6 = addr("[2001:db8::2]:50000");
        let net = MemoryNetwork::new(TokioClock, 212, server_v6, Impairments::default());

        let mp_args = || MultipathConnectionArgs {
            budget: Some(PathBudget::new(NonZeroU64::new(20).unwrap(), None).unwrap()),
            policy: OnePathAtATime,
        };
        let strict_entity = YukariArgs::entity(
            ProbeQuotaConfig::standard(),
            AddressFilterPolicy::new(false),
        );
        let strict_client = YukariArgs::client(
            MaxCandidateAddresses::new(VarInt::from(8u8)).unwrap(),
            ProbeQuotaConfig::standard(),
            AddressFilterPolicy::new(false),
        );

        let server_cfg = ServerConnectionConfig::new(
            ServerStarts,
            ServerCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 4096,
            },
            thresholds(),
            list![v1_config!(ServerChoices, Parts), mp_args(), strict_entity],
        )
        .unwrap();
        let crate::host::Listening {
            endpoint: server_endpoint,
            mut incoming,
            service,
        } = crate::host::server(
            endpoint_config(0x5e5e_5100_0000_0000),
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
            ),
            super::fixtures::DEADLINE,
        );
        let (_, server_binding_driver) = server_endpoint
            .add_accepting_binding::<_, Primary>(
                net.bind(server_v6),
                BindingDeclarations::default(),
            )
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
            list![v1_config!(ClientChoices, Parts), mp_args(), strict_client],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let client_endpoint = crate::host::client(endpoint_config(0xc11e_5100_0000_0000));
        let (client_handle, client_binding_driver) = client_endpoint
            .add_connect_only_binding::<_, Primary>(
                net.bind(client_v6),
                BindingDeclarations::default(),
            )
            .unwrap();

        let mut tasks = vec![
            service,
            spawn_binding_driver(server_binding_driver),
            spawn_binding_driver(client_binding_driver),
        ];

        let outgoing = within("client v6 initial", client_handle.connect_link(server_v6))
            .await
            .unwrap();
        let link_0 = outgoing.link().clone();
        let sakuya_test_support::driving::SharedStart {
            connection: client_state,
            driver: client_work,
        } = crate::host::share(
            outgoing
                .configure::<Client>(client_cfg, target())
                .start()
                .unwrap(),
        );
        let client_conn = ConnectionHandle::new(client_state.clone());
        tasks.push(crate::host::spawn(client_work));

        let input = within("incoming v6", incoming.recv()).await.unwrap();
        let sakuya_test_support::driving::SharedStart {
            connection: server_state,
            driver: server_work,
        } = crate::host::share(input.configure::<Server>(server_cfg).start().unwrap());
        let server_conn = ConnectionHandle::new(server_state.clone());
        tasks.push(crate::host::spawn(server_work));

        within("client hs", client_conn.handshake_completed())
            .await
            .unwrap();
        within("server hs", server_conn.handshake_completed())
            .await
            .unwrap();
        wait_until("yukari enabled and paths 1..=14 prepared", || {
            let enabled = server_conn
                .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(
                    |l| match l {
                        ConnectionLoan::Live(g) => g.negotiation().is_some(),
                        _ => false,
                    },
                );
            enabled
                && (1u32..=14).all(|id| {
                    server_target(&server_state, PathId::new(id))
                        == Some(PathIdStatus::Live(PathState::Prepared))
                })
        })
        .await;

        server_conn.lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| {
            let ConnectionLoan::Live(mut g) = l else {
                panic!("server ended");
            };
            g.sync_desired(&[PublishedCandidate {
                address: server_v6,
                reachability: Reachability::Punch,
            }])
            .unwrap();
        });

        let rejected_targets = [
            addr("[64:ff9b::127.0.0.1]:55555"),
            addr("[64:ff9b::10.0.0.1]:55555"),
            addr("[64:ff9b::169.254.169.254]:55555"),
            addr("[64:ff9b:1::10.0.0.1]:55555"),
            addr("[::ffff:0:127.0.0.1]:55555"),
            addr("[fec0::1]:55555"),
            addr("[100::1]:55555"),
            addr("[2002:7f00:0001::1]:55555"), // 6to4 loopback
            addr("[2002:0a00:0001::1]:55555"), // 6to4 RFC1918
            addr("[2001:0:4136:e378:8000:63bf:80ff:fffe]:55555"), // Teredo ~127.0.0.1
            addr("[2001:0:4136:e378:8000:63bf:f5ff:fffe]:55555"), // Teredo ~10.0.0.1
        ];
        let allowed_public_targets = [
            addr("[64:ff9b::1.1.1.1]:55555"),
            addr("[2002:0101:0101::1]:55555"),
            addr("[2001:0:4136:e378:8000:63bf:fefe:fefe]:55555"),
        ];

        let _ = seal_and_send_client_on_path_zero(&client_state, &server_state, &link_0, |buf| {
            for (idx, &target_addr) in rejected_targets.iter().enumerate() {
                PairPathFrame::new(
                    VarIntField::shortest(PathId::new((idx + 1) as u32)),
                    pair_addrs(server_v6, target_addr),
                )
                .write_to(buf);
            }
            for (offset, &target_addr) in allowed_public_targets.iter().enumerate() {
                let id = (rejected_targets.len() + offset + 1) as u32;
                PairPathFrame::new(
                    VarIntField::shortest(PathId::new(id)),
                    pair_addrs(server_v6, target_addr),
                )
                .write_to(buf);
            }
        });

        // Only the 3 public NAT64/6to4/Teredo targets (paths 12..=14) must enter pending_probes.
        wait_until(
            "server queues only the public NAT64/6to4/Teredo probes",
            || {
                server_conn.lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(
                    |l| match l {
                        ConnectionLoan::Live(g) => g
                            .pending_probes()
                            .iter()
                            .any(|p| p.path_id() == PathId::new(14)),
                        _ => false,
                    },
                )
            },
        )
        .await;

        let queued = server_conn
            .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(g) = l else {
                    panic!("server ended");
                };
                g.pending_probes()
            });
        let queued_pairs: Vec<_> = queued
            .iter()
            .map(|p| (p.path_id(), p.addresses().client()))
            .collect();
        assert_eq!(
            queued_pairs,
            vec![
                (PathId::new(12), allowed_public_targets[0]),
                (PathId::new(13), allowed_public_targets[1]),
                (PathId::new(14), allowed_public_targets[2]),
            ]
        );

        client_conn.close(AppClose(0));
        let _ = within("client close", client_conn.closed()).await;
        drop((incoming, client_handle));
        server_endpoint.close();
        client_endpoint.close();
        for task in tasks {
            within("task end", task).await.unwrap();
        }
    });
}

/// Regression test for HP-3:
/// Repeated `WITHDRAW_CANDIDATE_ADDRESS` frames targeting an already-empty slot
/// still advance the slot's replay-protection generation, but must NOT wake
/// client observers. Withdrawing an occupied slot must still wake observers.
#[test]
fn empty_slot_withdraw_does_not_wake_client_observers_while_occupied_withdraw_does() {
    run(async {
        let h = Harness::connect_enabled().await;
        let epoch_before = h.lend_client(|g| g.observer_epoch());
        assert_eq!(
            h.lend_client(|g| g.candidates().unwrap().effective_candidates().len()),
            0
        );

        let spam_count = 20u64;
        for generation in 1..=spam_count {
            let _ = seal_and_send_server_on_path_zero(
                &h.net,
                h.server_addr,
                h.client_addr,
                &h.server_state,
                &h.client_state,
                |buf| {
                    WithdrawCandidateAddressFrame::new(
                        VarIntField::shortest(VarInt::from(0u8)),
                        VarIntField::shortest(VarInt::new(generation).unwrap()),
                    )
                    .write_to(buf);
                },
            );
        }

        wait_until("client applies generation 20 on empty slot 0", || {
            h.lend_client(|g| {
                g.candidates()
                    .and_then(|c| c.slot(VarInt::from(0u8)).map(|s| s.last_generation))
                    == Some(VarInt::new(spam_count).unwrap())
            })
        })
        .await;

        assert_eq!(
            h.lend_client(|g| g.observer_epoch()),
            epoch_before,
            "empty-slot withdraw spam must not wake client observers"
        );
        assert_eq!(
            h.lend_client(|g| g.candidates().unwrap().effective_candidates().len()),
            0
        );

        // Now populate slot 0 with generation 21, then withdraw it with generation 22.
        let _ = seal_and_send_server_on_path_zero(
            &h.net,
            h.server_addr,
            h.client_addr,
            &h.server_state,
            &h.client_state,
            |buf| {
                CandidateAddressFrame::new(
                    Reachability::Open,
                    VarIntField::shortest(VarInt::from(0u8)),
                    VarIntField::shortest(VarInt::from(21u8)),
                    h.server_addr,
                )
                .write_to(buf);
            },
        );
        wait_until("client sees populated candidate in slot 0", || {
            h.lend_client(|g| {
                g.candidates()
                    .is_some_and(|c| c.effective_candidates().len() == 1)
            })
        })
        .await;
        let epoch_when_occupied = h.lend_client(|g| g.observer_epoch());
        assert!(epoch_when_occupied > epoch_before);

        let _ = seal_and_send_server_on_path_zero(
            &h.net,
            h.server_addr,
            h.client_addr,
            &h.server_state,
            &h.client_state,
            |buf| {
                WithdrawCandidateAddressFrame::new(
                    VarIntField::shortest(VarInt::from(0u8)),
                    VarIntField::shortest(VarInt::from(22u8)),
                )
                .write_to(buf);
            },
        );
        wait_until(
            "withdrawing occupied slot clears candidate and wakes observers",
            || {
                h.lend_client(|g| {
                    g.candidates()
                        .is_some_and(|c| c.effective_candidates().is_empty())
                        && g.observer_epoch() > epoch_when_occupied
                })
            },
        )
        .await;

        h.shut_down().await;
    });
}
