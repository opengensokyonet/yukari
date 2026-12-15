//! Mapping behavior: when one external port serves several destinations
//! (RFC 4787 section 4.1).

use std::net::SocketAddr;

use yukari_memory_network::{FilteringBehavior, MappingBehavior, PortAllocation};

use crate::{common::*, scenarios::steps::*};

/// The sources that three servers see from one inside socket: two ports of
/// one address, and another address.
async fn sources_seen_by_three_servers(mapping: MappingBehavior) -> [SocketAddr; 3] {
    let lab = Lab::new(1);
    let behavior = nat(
        mapping,
        FilteringBehavior::EndpointIndependent,
        PortAllocation::Sequential,
    );
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", behavior);
    let first = lab.host(lab.internet, "198.51.100.1");
    let second = lab.host(lab.internet, "198.51.100.2");
    let servers = [
        lab.bind(first, lab.internet, "198.51.100.1:1000"),
        lab.bind(first, lab.internet, "198.51.100.1:2000"),
        lab.bind(second, lab.internet, "198.51.100.2:1000"),
    ];
    let client = lab.socket(home, "192.168.1.10:40000");
    for server in &servers {
        client.send_to(b"hello", server.local_addr()).expect("sent");
    }
    servers.each_ref().map(|server| received(server).source)
}

#[tokio::test(start_paused = true)]
async fn endpoint_independent_mapping_reuses_one_port_for_every_destination() {
    let [a, b, c] = sources_seen_by_three_servers(MappingBehavior::EndpointIndependent).await;
    assert_eq!(a, addr("203.0.113.7:1024"));
    assert_eq!(b, a);
    assert_eq!(c, a);
}

#[tokio::test(start_paused = true)]
async fn address_dependent_mapping_reuses_a_port_for_one_address_only() {
    let [a, b, c] = sources_seen_by_three_servers(MappingBehavior::AddressDependent).await;
    assert_eq!(a, addr("203.0.113.7:1024"));
    assert_eq!(b, a, "another port of the same address");
    assert_eq!(c, addr("203.0.113.7:1025"), "another address");
}

#[tokio::test(start_paused = true)]
async fn address_and_port_dependent_mapping_gives_each_endpoint_its_own_port() {
    let [a, b, c] = sources_seen_by_three_servers(MappingBehavior::AddressAndPortDependent).await;
    assert_eq!(a, addr("203.0.113.7:1024"));
    assert_eq!(b, addr("203.0.113.7:1025"));
    assert_eq!(c, addr("203.0.113.7:1026"));
}

#[tokio::test(start_paused = true)]
async fn two_inside_sockets_get_different_mappings_under_every_behavior() {
    for mapping in [
        MappingBehavior::EndpointIndependent,
        MappingBehavior::AddressDependent,
        MappingBehavior::AddressAndPortDependent,
    ] {
        let lab = Lab::new(1);
        let behavior = nat(
            mapping,
            FilteringBehavior::EndpointIndependent,
            PortAllocation::Sequential,
        );
        let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", behavior);
        let server = lab.socket(lab.internet, "198.51.100.1:1000");
        let host = lab.host(home, "192.168.1.10");
        let first = lab.bind(host, home, "192.168.1.10:40000");
        let second = lab.bind(host, home, "192.168.1.10:40001");
        first.send_to(b"1", server.local_addr()).expect("sent");
        second.send_to(b"2", server.local_addr()).expect("sent");
        assert_ne!(received(&server).source, received(&server).source);
    }
}
