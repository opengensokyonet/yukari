use super::{PublishedCandidate, PublishedSnapshot};
use crate::NoAddressLink;
use core::net::SocketAddr;
use nitori_hetero::sum::{Sum1, Sum2};
use yukari_address::shared::{LocalPunchAddress, shared_address_table};
use yukari_wire::reachability::Reachability;

#[test]
fn published_candidate_keeps_its_address_even_without_a_matching_local_alternative() {
    let table = shared_address_table::<NoAddressLink>();
    let address = "198.51.100.1:443".parse().unwrap();
    let local = "10.0.0.1:4443".parse().unwrap();
    table
        .writer
        .set_local_punch_addresses([LocalPunchAddress { address, local }]);

    let PublishedSnapshot {
        desired: mapped,
        version,
    } = PublishedSnapshot::<Sum2<u8, SocketAddr>>::collect::<NoAddressLink>(&table.reader);
    assert_eq!(
        mapped,
        [PublishedCandidate {
            address,
            local: Some(Sum2::V1(local)),
            reachability: Reachability::Punch,
        }]
    );

    let PublishedSnapshot {
        desired: unmapped,
        version: same_version,
    } = PublishedSnapshot::<Sum1<u8>>::collect::<NoAddressLink>(&table.reader);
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
