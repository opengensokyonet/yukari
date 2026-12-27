//! Candidates withdrawn for lack of probe quota come back with the current
//! address, after a network change or once the bucket refills.

use super::*;

const DELAY: Duration = Duration::from_millis(100);

#[derive(Clone, Copy)]
pub(super) enum Recovery {
    NetworkChange,
    Refill,
}

type Candidates = HashSet<(SocketAddr, Reachability)>;

async fn expect_candidates(client_conn: &ClientConnection, expected: &Candidates) {
    let deadline = tokio::time::Instant::now() + crate::orchestrators::fixtures::DEADLINE;
    loop {
        let actual = candidates(client_conn);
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

fn candidates(client_conn: &ClientConnection) -> Candidates {
    client_conn.lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|loan| {
        let ConnectionLoan::Live(mut g) = loan else {
            panic!("client ended");
        };
        g.candidates()
            .unwrap()
            .effective_candidates()
            .into_iter()
            .map(|entry| (entry.address, entry.reachability))
            .collect::<HashSet<_>>()
    })
}

pub(super) fn probe_quota(
    server_conn: &EntityConnection,
) -> yukari_connection::capabilities::ProbeQuotaSnapshot<std::time::Instant> {
    server_conn.lend_connection::<Cap<YukariEntityCap<PendingServerChoices, Parts>>, (), _>(
        |loan| {
            let ConnectionLoan::Live(g) = loan else {
                panic!("server ended");
            };
            g.probe_quota().unwrap()
        },
    )
}

/// A quota that pays for exactly one probe and refills after two seconds.
fn single_probe_entity() -> YukariArgs {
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
}

pub(super) async fn candidates_return_after_withdrawal(recovery: Recovery) {
    let (mut probing, link_2, _link_3) =
        Probing::start(BlockedConnectBeside::None, single_probe_entity()).await;
    let first = probing.first_pairing(link_2).await;

    let relay = (addr("198.51.100.2:443"), Reachability::Relay);
    let open = (addr("198.51.100.3:443"), Reachability::Open);
    let original = (SERVER_ADDR, Reachability::Punch);
    let replacement = (addr("198.51.100.4:443"), Reachability::Punch);
    probing.table.writer.set_relay_addresses([relay.0]);
    probing.table.writer.set_open_addresses([OpenAddress {
        address: open.0,
        local: None,
    }]);
    let publisher = drive_entity_publisher(
        probing.server_conn.clone(),
        probing.table.reader.clone(),
        probing.table.reader.clone(),
        DELAY,
    );
    probing.tasks.push(tokio::task::spawn_local(
        async move { publisher.await.unwrap() },
    ));
    let initial = HashSet::from([original, relay, open]);
    expect_candidates(&probing.client_conn, &initial).await;
    let full = probe_quota(&probing.server_conn);
    assert_eq!(full.available_bytes, full.config.prepaid_per_probe());
    probing.spawn_probes();
    within("entity commits the only probe", first.wait).await;
    assert!(matches!(
        first.request.observe(),
        EntityProbeObservation::Decided(EntityProbeOutcome::Started { .. })
    ));
    let empty = probe_quota(&probing.server_conn);
    assert_eq!(empty.available_bytes, 0);
    let refill = empty.next_refill_at.unwrap();
    tokio::time::sleep(DELAY / 2).await;
    assert_eq!(candidates(&probing.client_conn), initial);
    let retained = HashSet::from([relay, open]);
    expect_candidates(&probing.client_conn, &retained).await;
    let withdrawn = probe_quota(&probing.server_conn);
    assert!(withdrawn.observed_at - empty.observed_at >= DELAY);
    assert_eq!(withdrawn.available_bytes, 0);

    probing
        .table
        .writer
        .set_local_punch_addresses([LocalPunchAddress {
            address: replacement.0,
            local: SERVER_ADDR,
        }]);
    tokio::time::sleep(DELAY).await;
    assert_eq!(candidates(&probing.client_conn), retained);
    assert!(probe_quota(&probing.server_conn).observed_at < refill);
    if let Recovery::NetworkChange = recovery {
        probing.table.writer.notify_network_change();
    }
    let restored = HashSet::from([replacement, relay, open]);
    expect_candidates(&probing.client_conn, &restored).await;
    let recovered = probe_quota(&probing.server_conn);
    assert_eq!(recovered.available_bytes, full.available_bytes);
    match recovery {
        Recovery::NetworkChange => assert!(recovered.observed_at < refill),
        Recovery::Refill => assert!(recovered.observed_at >= refill),
    }

    probing.close_client().await;
    probing.shutdown("driver task ended after recovery").await;
}
