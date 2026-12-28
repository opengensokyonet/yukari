use super::{
    fixtures::{run, within},
    support::Harness,
};
use core::{
    pin::Pin,
    task::{Context, Waker},
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
    task::Wake,
};

struct Panics;

impl Wake for Panics {
    fn wake(self: Arc<Self>) {
        panic!("pairing observer");
    }
}

#[test]
fn a_panicking_observer_cannot_skip_request_pairing_transmission() {
    run(async {
        let h = Harness::connect_enabled().await;
        let mut changed = h.lend_entity(|g| g.observer_changed());
        let task = Waker::from(Arc::new(Panics));
        assert!(
            Pin::new(&mut changed)
                .poll(&mut Context::from_waker(&task))
                .is_pending()
        );

        h.lend_entity(|g| {
            // Keep the connection live by catching inside the same loan.
            let result = catch_unwind(AssertUnwindSafe(|| g.request_pairing(true)));
            let panic = result.unwrap_err();
            assert_eq!(panic.downcast_ref::<&str>(), Some(&"pairing observer"));
            assert!(g.request_pairing_state().unwrap().is_required());
        });
        // No retry, ping or other control traffic to restart the sender.
        within(
            "client receives required REQUEST_PAIRING after observer panic",
            async {
                loop {
                    let changed = h.lend_client(|g| {
                        (!g.request_pairing().unwrap().is_required()).then(|| g.observer_changed())
                    });
                    let Some(wait) = changed else { break };
                    wait.await;
                }
            },
        )
        .await;
        h.shut_down().await;
    });
}

#[test]
fn first_packet_write_notifies_the_entity_without_polling_the_table() {
    use sakuya_var_int::VarInt;
    use yukari_connection::publish_table::{OutboundCandidateFrame, PublishedCandidate};
    use yukari_wire::reachability::Reachability;

    run(async {
        let h = Harness::connect_enabled().await;
        let (generation, changed) = h.lend_entity(|guard| {
            guard
                .set_slot(
                    VarInt::ZERO,
                    PublishedCandidate {
                        address: h.server_addr,
                        reachability: Reachability::Punch,
                    },
                )
                .unwrap();
            let Some(OutboundCandidateFrame::Candidate(frame)) =
                guard.publish_table().unwrap().peek_pending_frame()
            else {
                panic!("expected an advertisement")
            };
            (frame.generation().get(), guard.observer_changed())
        });
        within("first packet write", changed).await;
        assert!(h.lend_entity(|guard| {
            guard
                .publish_table()
                .unwrap()
                .packet_written(VarInt::ZERO, generation)
        }));
        h.shut_down().await;
    });
}
