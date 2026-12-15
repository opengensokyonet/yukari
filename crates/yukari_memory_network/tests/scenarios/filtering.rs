//! Filtering behavior: which datagrams from outside a gateway lets in
//! (RFC 4787 section 5).

use yukari_memory_network::{
    DatagramOutcome, DropCause, FilteringBehavior, MappingBehavior, PortAssignment,
};

use crate::{common::*, scenarios::steps::*};

/// Which of three outside senders get a datagram to a client that has sent
/// to the first only: the first itself, another port of its address, and
/// another address.
async fn admitted_senders(filtering: FilteringBehavior) -> [bool; 3] {
    let lab = Lab::new(1);
    let behavior = nat(
        MappingBehavior::EndpointIndependent,
        filtering,
        PortAssignment::Preserving,
    );
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", behavior);
    let first_host = lab.host(lab.internet, "198.51.100.1");
    let senders = [
        lab.bind(first_host, lab.internet, "198.51.100.1:1000"),
        lab.bind(first_host, lab.internet, "198.51.100.1:2000"),
        lab.socket(lab.internet, "198.51.100.2:1000"),
    ];
    let client = lab.socket(home, "192.168.1.10:40000");
    client
        .send_to(b"out", senders[0].local_addr())
        .expect("sent");
    let external = received(&senders[0]).source;
    assert_eq!(external, addr("203.0.113.7:40000"));
    let mut admitted = [false; 3];
    for (index, sender) in senders.iter().enumerate() {
        sender.send_to(b"in", external).expect("sent");
        admitted[index] = client.try_recv_from().expect("bound").is_some();
        if !admitted[index] {
            assert_eq!(
                last_outcome(&lab.net),
                DatagramOutcome::Dropped(DropCause::Filtered)
            );
        }
    }
    admitted
}

#[tokio::test(start_paused = true)]
async fn endpoint_independent_filtering_admits_every_sender() {
    let admitted = admitted_senders(FilteringBehavior::EndpointIndependent).await;
    assert_eq!(admitted, [true, true, true]);
}

#[tokio::test(start_paused = true)]
async fn address_dependent_filtering_admits_the_addresses_sent_to() {
    let admitted = admitted_senders(FilteringBehavior::AddressDependent).await;
    assert_eq!(admitted, [true, true, false]);
}

#[tokio::test(start_paused = true)]
async fn address_and_port_dependent_filtering_admits_the_endpoints_sent_to() {
    let admitted = admitted_senders(FilteringBehavior::AddressAndPortDependent).await;
    assert_eq!(admitted, [true, false, false]);
}

#[tokio::test(start_paused = true)]
async fn a_datagram_to_a_port_without_a_mapping_is_dropped_for_having_none() {
    let lab = Lab::new(1);
    let (_, _home) = lab.nat_behind(
        lab.internet,
        "203.0.113.7",
        nat(
            MappingBehavior::EndpointIndependent,
            FilteringBehavior::EndpointIndependent,
            PortAssignment::Preserving,
        ),
    );
    let outsider = lab.socket(lab.internet, "198.51.100.1:1000");
    outsider
        .send_to(b"in", addr("203.0.113.7:40000"))
        .expect("sent");
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::NoMapping)
    );
}

#[tokio::test(start_paused = true)]
async fn one_mapping_admits_every_endpoint_its_client_sent_to() {
    // two destinations of an endpoint-independent mapping: both may reply
    let lab = Lab::new(1);
    let behavior = nat(
        MappingBehavior::EndpointIndependent,
        FilteringBehavior::AddressAndPortDependent,
        PortAssignment::Preserving,
    );
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", behavior);
    let first = lab.socket(lab.internet, "198.51.100.1:1000");
    let second = lab.socket(lab.internet, "198.51.100.2:1000");
    let client = lab.socket(home, "192.168.1.10:40000");
    client.send_to(b"1", first.local_addr()).expect("sent");
    client.send_to(b"2", second.local_addr()).expect("sent");
    let external = received(&first).source;
    first.send_to(b"a", external).expect("sent");
    second.send_to(b"b", external).expect("sent");
    assert_eq!(received(&client).payload, &b"a"[..]);
    assert_eq!(received(&client).payload, &b"b"[..]);
}
