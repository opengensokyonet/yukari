//! Port allocation (RFC 4787 section 4.2).

use yukari_memory_network::{FilteringBehavior, MappingBehavior, PortAssignment};

use crate::{common::*, scenarios::steps::*};

/// The external ports that `count` sockets of one inside host get when each
/// sends to a server, from ports 40000 on.
async fn external_ports(seed: u64, allocation: PortAssignment, count: u16) -> Vec<u16> {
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
    let ports = external_ports(1, PortAssignment::Preserving, 3).await;
    assert_eq!(ports, [40_000, 40_001, 40_002]);
}

#[tokio::test(start_paused = true)]
async fn preserving_allocation_falls_back_to_the_sequence_from_1024_when_a_port_from_1024_on_is_taken()
 {
    let lab = Lab::new(1);
    let behavior = nat(
        MappingBehavior::EndpointIndependent,
        FilteringBehavior::EndpointIndependent,
        PortAssignment::Preserving,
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

/// The external ports of sockets of several inside hosts at `port` each,
/// behind one NAT that allocates as `allocation`.
async fn ports_at(seed: u64, allocation: PortAssignment, port: u16, count: u8) -> Vec<u16> {
    let lab = Lab::new(seed);
    let behavior = nat(
        MappingBehavior::EndpointIndependent,
        FilteringBehavior::EndpointIndependent,
        allocation,
    );
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", behavior);
    let server = lab.socket(lab.internet, "198.51.100.1:1000");
    let sockets: Vec<_> = (1..=count)
        .map(|host| lab.socket(home, &format!("192.168.1.{host}:{port}")))
        .collect();
    for socket in &sockets {
        socket.send_to(b"out", server.local_addr()).expect("sent");
    }
    (0..count)
        .map(|_| received(&server).source.port())
        .collect()
}

async fn preserved_ports(port: u16, count: u8) -> Vec<u16> {
    ports_at(1, PortAssignment::Preserving, port, count).await
}

#[tokio::test(start_paused = true)]
async fn preserving_allocation_keeps_a_system_port_in_the_system_ports_when_it_is_taken() {
    // RFC 4787 section 4.2.1 requirement 3: a port below 1024 that is taken
    // gets a free port below 1024, the next one after it
    assert_eq!(preserved_ports(80, 3).await, [80, 81, 82]);
}

#[tokio::test(start_paused = true)]
async fn preserving_allocation_wraps_round_in_the_system_ports() {
    assert_eq!(preserved_ports(1023, 3).await, [1023, 1, 2]);
}

#[tokio::test(start_paused = true)]
async fn sequential_allocation_counts_up_from_1024_whatever_the_inside_ports() {
    let ports = external_ports(1, PortAssignment::Sequential, 3).await;
    assert_eq!(ports, [1024, 1025, 1026]);
}

#[tokio::test(start_paused = true)]
async fn random_allocation_draws_distinct_ports_from_the_seed() {
    let ports = external_ports(7, PortAssignment::Random, 8).await;
    assert!(ports.iter().all(|port| *port >= 1024));
    let mut distinct = ports.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), ports.len(), "no port twice: {ports:?}");
    assert_ne!(ports, [1024, 1025, 1026, 1027, 1028, 1029, 1030, 1031]);
    assert_eq!(ports, external_ports(7, PortAssignment::Random, 8).await);
    assert_ne!(ports, external_ports(8, PortAssignment::Random, 8).await);
}

#[tokio::test(start_paused = true)]
async fn sequential_allocation_keeps_a_system_port_in_the_system_ports() {
    // RFC 4787 section 4.2.1 requirement 3: the ports below 1024 have a
    // count of their own, from 1
    let ports = ports_at(1, PortAssignment::Sequential, 80, 3).await;
    assert_eq!(ports, [1, 2, 3]);
}

#[tokio::test(start_paused = true)]
async fn sequential_allocation_counts_the_two_ranges_apart() {
    let lab = Lab::new(1);
    let behavior = nat(
        MappingBehavior::EndpointIndependent,
        FilteringBehavior::EndpointIndependent,
        PortAssignment::Sequential,
    );
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", behavior);
    let server = lab.socket(lab.internet, "198.51.100.1:1000");
    let sockets = [
        lab.socket(home, "192.168.1.1:80"),
        lab.socket(home, "192.168.1.2:40000"),
        lab.socket(home, "192.168.1.3:443"),
        lab.socket(home, "192.168.1.4:40000"),
    ];
    for socket in &sockets {
        socket.send_to(b"out", server.local_addr()).expect("sent");
    }
    let ports: Vec<u16> = (0..sockets.len())
        .map(|_| received(&server).source.port())
        .collect();
    assert_eq!(ports, [1, 1024, 2, 1025]);
}

#[tokio::test(start_paused = true)]
async fn random_allocation_keeps_a_system_port_in_the_system_ports() {
    let ports = ports_at(7, PortAssignment::Random, 80, 8).await;
    assert!(
        ports.iter().all(|port| (1..=1023).contains(port)),
        "{ports:?}"
    );
    let mut distinct = ports.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), ports.len(), "no port twice: {ports:?}");
    assert_eq!(ports, ports_at(7, PortAssignment::Random, 80, 8).await);
    assert_ne!(ports, ports_at(8, PortAssignment::Random, 80, 8).await);
}
