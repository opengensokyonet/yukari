//! Protocol audit regression and end-to-end compliance tests.

use core::time::Duration;

use nitori_driver::driver::ViewField;
use sakuya_connection::{
    kind::{LocalAbandon, LogicalPath},
    prelude::*,
    v1::{close::CloseReasonRecord, driver_declarations::KeyAddress},
};
use sakuya_connection_multipath::paths::PathIdStatus;
use sakuya_stream_v1::connection::{CloseReason, ImmediateClose};
use sakuya_test_support::network::Direction;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_multipath::{
    frame::path_abandon::{PathAbandonFrame, codec::write_path_abandon_frame},
    path_id::PathId,
};
use sakuya_wire_v1::{frame::write::DelimitedFrame as _, transport_error::TransportErrorCode};
use yukari_connection::publish_table::PublishedCandidate;
use yukari_wire::{
    codepoint,
    frame::{
        candidate_address::CandidateAddressFrame, pair_path::PairPathFrame,
        request_pairing::RequestPairingFrame,
    },
    reachability::Reachability,
};

use super::{
    fixtures::{Parts, ServerChoices, addr, run, wait_until, within},
    raw_frames::{
        seal_and_send_client_on_path_zero, seal_and_send_server_on_path_zero, server_target,
    },
    support::{Harness, pair_addrs},
};

/// Regression test for WF-1:
/// While a path is still `PathIdStatus::Held` after its `LogicalPath` retention
/// ends (because `LocalAbandon` has not yet been ACKed), `seen_pairs` must
/// remain intact until `PathEntry` itself ends:
/// 1. A legitimate retransmit of the original `PAIR_PATH(p, A)` is ignored.
/// 2. A conflicting `PAIR_PATH(p, B != A)` closes the connection with
///    `PROTOCOL_VIOLATION` (`C(08)`).
#[test]
fn held_path_after_logical_path_end_ignores_retransmit_and_rejects_conflict() {
    run(async {
        let h = Harness::connect_enabled().await;
        h.lend_entity(|g| {
            g.sync_desired(&[PublishedCandidate {
                address: h.server_addr,
                reachability: Reachability::Open,
            }])
        })
        .unwrap();
        wait_until("path 1 prepared on server", || {
            server_target(&h.server_state, PathId::new(1))
                == Some(PathIdStatus::Live(
                    sakuya_connection_multipath::paths::State::Prepared,
                ))
        })
        .await;

        let link_0 = within("client link 0", h.client_handle.connect_link(h.server_addr))
            .await
            .unwrap()
            .link()
            .clone();
        let pair_a = pair_addrs(h.server_addr, addr("192.0.2.10:50010"));
        let pair_b = pair_addrs(h.server_addr, addr("192.0.2.11:50011"));

        // 1. Send valid PAIR_PATH(1, A) so server records seen_pairs[1] = A.
        let _ =
            seal_and_send_client_on_path_zero(&h.client_state, &h.server_state, &link_0, |buf| {
                PairPathFrame::new(VarIntField::shortest(PathId::new(1)), pair_a).write_to(buf);
            });
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 2. Drop server -> client packets so server's AnswerAbandon stays unACKed,
        //    holding PathEntry(1) in PathIdStatus::Held after LogicalPath(1)'s
        //    3*PTO retention ends.
        h.net.set_path_mtu(Direction::ToClient, Some(16));
        let _ =
            seal_and_send_client_on_path_zero(&h.client_state, &h.server_state, &link_0, |buf| {
                let abandon = PathAbandonFrame::new(
                    VarIntField::shortest(PathId::new(1)),
                    VarIntField::shortest(TransportErrorCode::NO_ERROR),
                );
                write_path_abandon_frame(buf, abandon);
            });

        wait_until(
            "LogicalPath(1) ends while LocalAbandon(1) keeps PathEntry(1) Held",
            || {
                let has_logical = h
                    .server_state
                    .borrow_mut()
                    .operate(
                        &LogicalPath::<ServerChoices, Parts>::at(PathId::new(1)),
                        |_| (),
                    )
                    .unwrap()
                    .is_some();
                let has_local_abandon = h
                    .server_state
                    .borrow_mut()
                    .operate(
                        &LocalAbandon::<ServerChoices, Parts>::at(PathId::new(1)),
                        |_| (),
                    )
                    .unwrap()
                    .is_some();
                !has_logical
                    && has_local_abandon
                    && server_target(&h.server_state, PathId::new(1)) == Some(PathIdStatus::Held)
            },
        )
        .await;

        // 3. Legitimate retransmit of PAIR_PATH(1, A) during Held MUST be ignored.
        let _ =
            seal_and_send_client_on_path_zero(&h.client_state, &h.server_state, &link_0, |buf| {
                PairPathFrame::new(VarIntField::shortest(PathId::new(1)), pair_a).write_to(buf);
            });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let closed_after_retransmit = h
            .server_state
            .borrow_mut()
            .operate(
                &KeyAddress::<sakuya_connection::kind::Connection<ServerChoices, Parts>, _>::here(),
                |view| {
                    ViewField::<
                        CloseReasonRecord<
                            sakuya_connection::v1::CloseCauseOf<ServerChoices, Parts>,
                        >,
                    >::field(&view)
                    .is_written()
                },
            )
            .unwrap()
            .unwrap();
        assert!(
            !closed_after_retransmit,
            "legitimate PAIR_PATH retransmit during Held must be ignored"
        );

        // 4. Conflicting PAIR_PATH(1, B != A) during Held MUST trigger PROTOCOL_VIOLATION.
        h.net.set_path_mtu(Direction::ToClient, None);
        let _ =
            seal_and_send_client_on_path_zero(&h.client_state, &h.server_state, &link_0, |buf| {
                PairPathFrame::new(VarIntField::shortest(PathId::new(1)), pair_b).write_to(buf);
            });

        let reason = within(
            "server closes on conflicting Held PAIR_PATH",
            h.server_conn.closed(),
        )
        .await;
        match &reason {
            CloseReason::Local(cause) => {
                let immediate = cause.immediate_close().expect("transport immediate close");
                assert!(
                    matches!(
                        &immediate,
                        ImmediateClose::Transport(t)
                            if t.code == TransportErrorCode::PROTOCOL_VIOLATION
                                && t.frame_type == Some(codepoint(0x08))
                    ),
                    "expected PROTOCOL_VIOLATION on frame C(08), got {immediate:?}"
                );
            }
            other => panic!("expected local PROTOCOL_VIOLATION close on server, got {other:?}"),
        }

        h.shut_down().await;
    });
}

#[test]
fn disabled_yukari_frame_closes_with_protocol_violation() {
    run(async {
        let h = Harness::connect_with(false, true, 8).await;
        let link_0 = within("client link 0", h.client_handle.connect_link(h.server_addr))
            .await
            .unwrap()
            .link()
            .clone();
        let addrs = pair_addrs(h.server_addr, h.client_addr);
        let _ =
            seal_and_send_client_on_path_zero(&h.client_state, &h.server_state, &link_0, |buf| {
                PairPathFrame::new(VarIntField::shortest(PathId::new(1)), addrs).write_to(buf);
            });
        let client_close = within(
            "client observes server PROTOCOL_VIOLATION",
            h.client_conn.closed(),
        )
        .await;
        assert!(
            matches!(
                &client_close,
                CloseReason::Peer(ImmediateClose::Transport(t))
                    if t.code == TransportErrorCode::PROTOCOL_VIOLATION
                        && t.frame_type == Some(codepoint(0x08))
            ),
            "expected peer PROTOCOL_VIOLATION on C(08), got {client_close:?}"
        );
        h.shut_down().await;
    });
}

#[test]
fn wrong_direction_yukari_frame_closes_with_protocol_violation() {
    run(async {
        let h = Harness::connect_enabled().await;
        let link_0 = within("client link 0", h.client_handle.connect_link(h.server_addr))
            .await
            .unwrap()
            .link()
            .clone();
        let _ =
            seal_and_send_client_on_path_zero(&h.client_state, &h.server_state, &link_0, |buf| {
                RequestPairingFrame::OPTIONAL.write_to(buf);
            });
        let client_close = within(
            "client observes server PROTOCOL_VIOLATION",
            h.client_conn.closed(),
        )
        .await;
        assert!(
            matches!(
                &client_close,
                CloseReason::Peer(ImmediateClose::Transport(t))
                    if t.code == TransportErrorCode::PROTOCOL_VIOLATION
            ),
            "expected peer PROTOCOL_VIOLATION, got {client_close:?}"
        );
        h.shut_down().await;
    });
}

#[test]
fn pair_path_zero_and_over_limit_close_with_protocol_violation() {
    for bad_path_id in [PathId::ZERO, PathId::new(100)] {
        run(async move {
            let h = Harness::connect_enabled().await;
            let link_0 = within("client link 0", h.client_handle.connect_link(h.server_addr))
                .await
                .unwrap()
                .link()
                .clone();
            let addrs = pair_addrs(h.server_addr, h.client_addr);
            let _ = seal_and_send_client_on_path_zero(
                &h.client_state,
                &h.server_state,
                &link_0,
                |buf| {
                    PairPathFrame::new(VarIntField::shortest(bad_path_id), addrs).write_to(buf);
                },
            );
            let client_close = within(
                "client observes server PROTOCOL_VIOLATION",
                h.client_conn.closed(),
            )
            .await;
            assert!(
                matches!(
                    &client_close,
                    CloseReason::Peer(ImmediateClose::Transport(t))
                        if t.code == TransportErrorCode::PROTOCOL_VIOLATION
                            && t.frame_type == Some(codepoint(0x08))
                ),
                "bad_path_id={bad_path_id:?}: expected peer PROTOCOL_VIOLATION on C(08), got {client_close:?}"
            );
            h.shut_down().await;
        });
    }
}

#[test]
fn candidate_slot_index_out_of_range_closes_with_protocol_violation() {
    run(async {
        let h = Harness::connect_enabled().await;
        // Client advertised N = 8, so index 8 is out of range.
        let bad_frame = CandidateAddressFrame::new(
            Reachability::Open,
            VarIntField::shortest(VarInt::from(8u8)),
            VarIntField::shortest(VarInt::from(1u8)),
            h.server_addr,
        );
        let _ = seal_and_send_server_on_path_zero(
            &h.net,
            h.server_addr,
            h.client_addr,
            &h.server_state,
            &h.client_state,
            |buf| {
                bad_frame.write_to(buf);
            },
        );
        let server_close = within(
            "server observes client PROTOCOL_VIOLATION",
            h.server_conn.closed(),
        )
        .await;
        assert!(
            matches!(
                &server_close,
                CloseReason::Peer(ImmediateClose::Transport(t))
                    if t.code == TransportErrorCode::PROTOCOL_VIOLATION
                        && t.frame_type == Some(codepoint(0x02))
            ),
            "expected peer PROTOCOL_VIOLATION on C(02), got {server_close:?}"
        );
        h.shut_down().await;
    });
}
