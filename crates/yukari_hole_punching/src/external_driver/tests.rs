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
