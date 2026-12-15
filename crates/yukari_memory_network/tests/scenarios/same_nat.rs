//! Two hosts behind one NAT.

use yukari_memory_network::{DatagramOutcome, FilteringBehavior, MappingBehavior, PortAssignment};

use crate::{common::*, scenarios::steps::*};

#[tokio::test(start_paused = true)]
async fn hosts_in_one_realm_reach_each_other_directly_without_a_mapping() {
    let lab = Lab::new(1);
    let behavior = nat(
        MappingBehavior::EndpointIndependent,
        FilteringBehavior::AddressAndPortDependent,
        PortAssignment::Sequential,
    );
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", behavior);
    let first = lab.socket(home, "192.168.1.10:40000");
    let second = lab.socket(home, "192.168.1.11:40000");
    first.send_to(b"direct", second.local_addr()).expect("sent");
    let datagram = received(&second);
    assert_eq!(datagram.source, addr("192.168.1.10:40000"));
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Delivered {
            source_seen: addr("192.168.1.10:40000"),
            destination_seen: addr("192.168.1.11:40000"),
        }
    );
    // the NAT held nothing for it: the first mapping the first socket gets
    // later is the first port
    let server = lab.socket(lab.internet, "198.51.100.1:1000");
    first.send_to(b"out", server.local_addr()).expect("sent");
    assert_eq!(received(&server).source, addr("203.0.113.7:1024"));
}

#[tokio::test(start_paused = true)]
async fn the_same_pair_through_the_external_address_sees_external_sources() {
    let lab = Lab::new(1);
    let behavior = nat(
        MappingBehavior::EndpointIndependent,
        FilteringBehavior::EndpointIndependent,
        PortAssignment::Sequential,
    );
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", behavior);
    let server = lab.socket(lab.internet, "198.51.100.1:1000");
    let first = lab.socket(home, "192.168.1.10:40000");
    let second = lab.socket(home, "192.168.1.11:40000");
    second.send_to(b"out", server.local_addr()).expect("sent");
    let second_external = received(&server).source;
    first.send_to(b"direct", second.local_addr()).expect("sent");
    first.send_to(b"hairpin", second_external).expect("sent");
    let direct = received(&second);
    let hairpin = received(&second);
    assert_eq!(direct.source, addr("192.168.1.10:40000"));
    assert_eq!(hairpin.source.ip(), ip("203.0.113.7"));
}

#[tokio::test(start_paused = true)]
async fn nats_in_separate_realms_may_use_the_same_private_addresses() {
    let lab = Lab::new(1);
    let (_, left) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let (_, right) = lab.nat_behind(lab.internet, "203.0.113.8", home_router());
    let server = lab.socket(lab.internet, "198.51.100.1:1000");
    let one = lab.socket(left, "192.168.1.10:40000");
    let other = lab.socket(right, "192.168.1.10:40000");
    one.send_to(b"1", server.local_addr()).expect("sent");
    other.send_to(b"2", server.local_addr()).expect("sent");
    assert_eq!(received(&server).source, addr("203.0.113.7:40000"));
    assert_eq!(received(&server).source, addr("203.0.113.8:40000"));
}
