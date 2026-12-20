use core::net::SocketAddr;

use nitori_hetero::sum::{Sum1, Sum2};
use yukari_address::shared::{LocalPunchAddress, shared_address_table};
use yukari_wire::reachability::Reachability;

use super::{PublishedCandidate, collect_published_candidates, connect_beside};
use crate::NoAddressLink;

#[test]
fn an_address_that_only_fits_another_peer_kind_starts_no_attempt() {
    let current = Sum2::<u8, SocketAddr>::V0(7);
    let address = "198.51.100.1:443".parse().unwrap();
    let attempt = connect_beside(&current, address, |_| -> Option<core::future::Ready<()>> {
        panic!("the active peer cannot take a socket address")
    });
    assert!(attempt.is_none());
}

#[test]
fn repeated_socket_address_types_keep_the_active_peer_kind() {
    let current = Sum2::<SocketAddr, SocketAddr>::V1("192.0.2.1:443".parse().unwrap());
    let address = "198.51.100.1:443".parse().unwrap();
    let attempt = connect_beside(&current, address, |peer| {
        assert_eq!(peer, Sum2::V1(address));
        Some(core::future::ready(()))
    });
    assert!(attempt.is_some());
}

#[test]
fn published_candidate_keeps_its_address_even_without_a_matching_local_alternative() {
    let table = shared_address_table::<NoAddressLink>();
    let address = "198.51.100.1:443".parse().unwrap();
    let local = "10.0.0.1:4443".parse().unwrap();
    table
        .writer
        .set_local_punch_addresses([LocalPunchAddress { address, local }]);

    let (mapped, version) = collect_published_candidates::<_, Sum2<u8, SocketAddr>>(&table.reader);
    assert_eq!(
        mapped,
        [PublishedCandidate {
            address,
            local: Some(Sum2::V1(local)),
            reachability: Reachability::Punch,
        }]
    );

    let (unmapped, same_version) = collect_published_candidates::<_, Sum1<u8>>(&table.reader);
    assert_eq!(version, same_version);
    assert_eq!(
        unmapped,
        [PublishedCandidate {
            address,
            local: None,
            reachability: Reachability::Punch,
        }]
    );
}
