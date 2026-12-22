//! Closing the connection while a take is pending.

use super::*;

pub(super) async fn close_cancels_pending_take() {
    let polled = Arc::new(AtomicBool::new(false));
    let dropped = Arc::new(AtomicBool::new(false));
    let (mut probing, link_2, _link_3) = Probing::start(
        BlockedConnectBeside::Pending {
            peer: CLIENT_ADDR_2,
            polled: Arc::clone(&polled),
            dropped: Arc::clone(&dropped),
        },
        standard_entity_yukari(),
    )
    .await;
    let first = probing.first_pairing(link_2).await;
    probing.spawn_probes();
    await_pending_take(&polled, &dropped).await;

    assert!(probing.net.sent_to(auxiliary_peer()).is_empty());
    probing.server_conn.close(AppClose(1));
    within("probe observes close", first.wait).await;
    assert!(matches!(
        first.request.observe(),
        EntityProbeObservation::Decided(EntityProbeOutcome::ConnectionClosed)
    ));
    wait_until("pending probe cancelled on close", || {
        dropped.load(Ordering::Acquire)
    })
    .await;
    probing.shutdown("task ended after close").await;
}
