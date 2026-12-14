//! Port allocation (RFC 4787 section 4.2).

use yukari_memory_network::{FilteringBehavior, MappingBehavior, PortAllocation};

use crate::common::*;

/// The external ports that `count` sockets of one inside host get when each
/// sends to a server, from ports 40000 on.
async fn external_ports(seed: u64, allocation: PortAllocation, count: u16) -> Vec<u16> {
    let lab = Lab::new(seed);
    let behavior = nat(
        MappingBehavior::EndpointIndependent,
        FilteringBehavior::EndpointIndependent,
        allocation,
    );
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", behavior);
    let server = lab.socket(lab.internet, "198.51.100.1:1000");
    let host = lab.host(home, "192.168.1.10");
    let mut ports = Vec::new();
    // the sockets stay bound, so that their ports stay taken
    let mut sockets = Vec::new();
    for offset in 0..count {
        let socket = lab.bind(host, home, &format!("192.168.1.10:{}", 40_000 + offset));
        socket.send_to(b"out", server.local_addr()).expect("sent");
        ports.push(received(&server).source.port());
        sockets.push(socket);
    }
    ports
}

#[tokio::test(start_paused = true)]
async fn preserving_allocation_keeps_the_inside_port() {
    let ports = external_ports(1, PortAllocation::Preserving, 3).await;
    assert_eq!(ports, [40_000, 40_001, 40_002]);
}

#[tokio::test(start_paused = true)]
async fn preserving_allocation_falls_back_to_the_next_free_port_when_the_port_is_taken() {
    let lab = Lab::new(1);
    let behavior = nat(
        MappingBehavior::EndpointIndependent,
        FilteringBehavior::EndpointIndependent,
        PortAllocation::Preserving,
    );
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", behavior);
    let server = lab.socket(lab.internet, "198.51.100.1:1000");
    let first = lab.socket(home, "192.168.1.10:40000");
    let second = lab.socket(home, "192.168.1.11:40000");
    let third = lab.socket(home, "192.168.1.12:40000");
    first.send_to(b"1", server.local_addr()).expect("sent");
    second.send_to(b"2", server.local_addr()).expect("sent");
    third.send_to(b"3", server.local_addr()).expect("sent");
    let ports: Vec<u16> = (0..3).map(|_| received(&server).source.port()).collect();
    assert_eq!(ports, [40_000, 1024, 1025]);
}

#[tokio::test(start_paused = true)]
async fn sequential_allocation_counts_up_from_1024_whatever_the_inside_ports() {
    let ports = external_ports(1, PortAllocation::Sequential, 3).await;
    assert_eq!(ports, [1024, 1025, 1026]);
}

#[tokio::test(start_paused = true)]
async fn random_allocation_draws_distinct_ports_from_the_seed() {
    let ports = external_ports(7, PortAllocation::Random, 8).await;
    assert!(ports.iter().all(|port| *port >= 1024));
    let mut distinct = ports.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), ports.len(), "no port twice: {ports:?}");
    assert_ne!(ports, [1024, 1025, 1026, 1027, 1028, 1029, 1030, 1031]);
    assert_eq!(ports, external_ports(7, PortAllocation::Random, 8).await);
    assert_ne!(ports, external_ports(8, PortAllocation::Random, 8).await);
}
