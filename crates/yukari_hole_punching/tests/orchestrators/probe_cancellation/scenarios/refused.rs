//! The first take is refused or fails, and a second driver takes the request
//! over.

use super::*;

pub(super) async fn another_driver_takes_over(fail: bool) {
    let attempts = Arc::new(Mutex::new(Vec::new()));
    let (mut probing, link_2, link_3) = Probing::start(
        BlockedConnectBeside::RefuseOnce {
            fail,
            peer: CLIENT_ADDR_2,
            attempts: attempts.clone(),
        },
        standard_entity_yukari(),
    )
    .await;
    let first = probing.first_pairing(link_2).await;
    probing.spawn_probes();
    wait_until("server tries connect_beside for PathId(1)", || {
        !attempts.lock().unwrap().is_empty()
    })
    .await;

    let p2 = probing.second_pairing(link_3);
    probing.second_probe_sent().await;

    // The second pairing progressed without releasing the first client's packets.
    assert_eq!(attempts.lock().unwrap().len(), 1);
    assert!(probing.net.sent_to(CLIENT_ADDR_2).is_empty());
    assert_eq!(
        probing.server_path_state(first.path),
        Some(PathState::Prepared)
    );
    assert!(
        pending_probe(&probing.server_conn, first.path)
            .unwrap()
            .same_request(&first.request)
    );
    assert!(matches!(
        first.request.observe(),
        EntityProbeObservation::Waiting(_)
    ));
    probing.spawn_probes();

    within("independent probe decision", first.wait).await;
    let EntityProbeObservation::Decided(outcome) = first.request.observe() else {
        panic!("the first decision must be retained");
    };
    assert!(matches!(outcome, EntityProbeOutcome::Started { .. }));
    assert_eq!(attempts.lock().unwrap().len(), 2);
    probing.gate.release(CLIENT_ADDR_2);
    probing.open_both_paths(first.path, p2).await;
}
