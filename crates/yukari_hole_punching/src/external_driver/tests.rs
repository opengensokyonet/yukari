use super::{PublishedCandidate, PublishedSnapshot};
use crate::NoAddressLink;
use yukari_address::shared::{LocalPunchAddress, shared_address_table};
use yukari_wire::reachability::Reachability;

#[test]
fn changing_only_the_local_end_leaves_the_wire_candidate_unchanged() {
    let table = shared_address_table::<NoAddressLink>();
    let address = "198.51.100.1:443".parse().unwrap();
    let local = "10.0.0.1:4443".parse().unwrap();
    table
        .writer
        .set_local_punch_addresses([LocalPunchAddress { address, local }]);

    let PublishedSnapshot {
        desired: mapped,
        version,
    } = PublishedSnapshot::collect::<NoAddressLink>(&table.reader);
    assert_eq!(
        mapped,
        [PublishedCandidate {
            address,
            reachability: Reachability::Punch,
        }]
    );

    table.writer.set_local_punch_addresses([LocalPunchAddress {
        address,
        local: "10.0.0.2:4443".parse().unwrap(),
    }]);
    let changed = PublishedSnapshot::collect::<NoAddressLink>(&table.reader);
    assert!(changed.version > version);
    assert_eq!(mapped, changed.desired);
}

#[test]
fn shortage_waits_for_a_full_charge_and_restarts_after_coalesced_recovery() {
    use super::{ProbeQuotaSnapshot, publication_deadline};
    use core::time::Duration;
    use yukari_connection::quota::{ProbeQuotaConfig, ReachabilityReserve};

    let config = ProbeQuotaConfig::new(
        512,
        128,
        Duration::from_secs(3),
        512,
        ReachabilityReserve::new(0, 0, 0).unwrap(),
    )
    .unwrap();
    let mut shortfall = None;
    let mut update = |epoch, now, available_bytes, next: Option<u64>, delay, withdrawn| {
        let mut desired = [Reachability::Relay, Reachability::Open, Reachability::Punch]
            .into_iter()
            .enumerate()
            .map(|(index, reachability)| PublishedCandidate {
                address: format!("198.51.100.1:{}", index + 1).parse().unwrap(),
                reachability,
            })
            .collect();
        let deadline = publication_deadline(
            &mut shortfall,
            ProbeQuotaSnapshot {
                observed_at: Duration::from_secs(now),
                available_bytes,
                config,
                next_refill_at: next.map(Duration::from_secs),
            },
            epoch,
            Duration::from_secs(delay),
            &mut desired,
            |at, by| at.checked_add(by),
        );
        assert_eq!(desired.len(), if withdrawn { 2 } else { 3 });
        assert_eq!(desired[0].reachability, Reachability::Relay);
        assert_eq!(desired[1].reachability, Reachability::Open);
        deadline.map(|at| at.as_secs())
    };
    assert_eq!(update(1, 0, 0, Some(3), 5, false), Some(3));
    assert_eq!(update(1, 3, 128, Some(6), 5, false), Some(5));
    // Another task refills and immediately spends the balance. The first
    // deadline (5) and first estimated recovery (12) are both obsolete.
    assert_eq!(update(3, 4, 0, Some(7), 5, false), Some(7));
    assert_eq!(update(3, 5, 0, Some(7), 5, false), Some(7));
    assert_eq!(update(3, 7, 128, Some(10), 5, false), Some(9));
    assert_eq!(update(3, 9, 128, Some(10), 5, true), Some(10));
    assert_eq!(update(3, 12, 256, Some(13), 5, true), Some(13));
    // A timed refill can also be fully spent before the publisher wakes.
    assert_eq!(update(4, 16, 0, Some(19), 5, false), Some(19));
    assert_eq!(update(5, 17, 512, None, 5, false), None);
    assert_eq!(update(6, 18, 0, Some(21), 0, true), Some(21));
    assert_eq!(update(6, 30, 512, None, 0, false), None);
    assert_eq!(update(7, 31, 384, Some(34), 5, false), Some(34));
}

#[test]
fn unrepresentable_deadlines_do_not_trigger_immediate_withdrawal() {
    use super::{ProbeQuotaSnapshot, publication_deadline};
    use core::time::Duration;
    use yukari_connection::quota::ProbeQuotaConfig;

    let mut desired = vec![PublishedCandidate {
        address: "198.51.100.1:443".parse().unwrap(),
        reachability: Reachability::Punch,
    }];
    let wake_at = publication_deadline(
        &mut None,
        ProbeQuotaSnapshot {
            observed_at: Duration::MAX,
            available_bytes: 0,
            config: ProbeQuotaConfig::standard(),
            next_refill_at: None,
        },
        0,
        Duration::from_secs(1),
        &mut desired,
        |at, by| at.checked_add(by),
    );
    assert_eq!(wake_at, None);
    assert_eq!(desired.len(), 1);
}
