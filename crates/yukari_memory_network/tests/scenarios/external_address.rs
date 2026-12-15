//! The external address a socket would have toward an observer.

use yukari_memory_network::{
    ExternalAddressError, FilteringBehavior, GatewayBehavior, Hairpinning, MappingBehavior,
    OutboundError, PortAllocation, Translation,
};

use crate::{common::*, scenarios::steps::*};

#[tokio::test(start_paused = true)]
async fn the_query_gives_the_source_a_real_datagram_has() {
    let lab = Lab::new(1);
    let carrier = nat(
        MappingBehavior::AddressAndPortDependent,
        FilteringBehavior::AddressAndPortDependent,
        PortAllocation::Random,
    );
    let (_, carrier_realm) = lab.nat_behind(lab.internet, "203.0.113.7", carrier);
    let (_, home) = lab.nat_behind(carrier_realm, "100.64.0.2", home_router());
    let client = lab.socket(home, "192.168.1.10:40000");
    let first = lab.host(lab.internet, "198.51.100.1");
    let observers = [
        lab.bind(first, lab.internet, "198.51.100.1:1000"),
        lab.bind(first, lab.internet, "198.51.100.1:2000"),
        lab.socket(lab.internet, "198.51.100.2:1000"),
    ];
    for observer in &observers {
        let queried = client
            .external_address(observer.local_addr())
            .expect("an address");
        client.send_to(b"x", observer.local_addr()).expect("sent");
        assert_eq!(
            received(observer).source,
            queried,
            "{}",
            observer.local_addr()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn the_query_delivers_nothing_and_has_no_fate() {
    let lab = Lab::new(1);
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let client = lab.socket(home, "192.168.1.10:40000");
    let observer = lab.socket(lab.internet, "198.51.100.1:1000");
    client
        .external_address(observer.local_addr())
        .expect("an address");
    assert_silent(&observer);
    assert!(lab.net.fates().is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_query_makes_the_mapping_and_the_note_that_sending_makes() {
    let lab = Lab::new(1);
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let client = lab.socket(home, "192.168.1.10:40000");
    let observer = lab.socket(lab.internet, "198.51.100.1:1000");
    let external = client
        .external_address(observer.local_addr())
        .expect("an address");
    observer.send_to(b"in", external).expect("sent");
    assert_eq!(received(&client).payload, &b"in"[..]);
}

#[tokio::test(start_paused = true)]
async fn the_query_refreshes_a_mapping_that_would_expire() {
    let lab = Lab::new(1);
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let client = lab.socket(home, "192.168.1.10:40000");
    let observer = lab.socket(lab.internet, "198.51.100.1:1000");
    let external = client
        .external_address(observer.local_addr())
        .expect("an address");
    tokio::time::advance(TIMEOUT - std::time::Duration::from_secs(10)).await;
    client
        .external_address(observer.local_addr())
        .expect("an address");
    tokio::time::advance(TIMEOUT - std::time::Duration::from_secs(10)).await;
    observer.send_to(b"in", external).expect("sent");
    assert_eq!(received(&client).payload, &b"in"[..]);
}

#[tokio::test(start_paused = true)]
async fn an_observer_in_the_sockets_own_realm_sees_its_own_address() {
    let lab = Lab::new(1);
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let client = lab.socket(home, "192.168.1.10:40000");
    let neighbor = lab.socket(home, "192.168.1.11:40000");
    assert_eq!(
        client.external_address(neighbor.local_addr()),
        Ok(client.local_addr())
    );
}

#[tokio::test(start_paused = true)]
async fn an_observer_nowhere_in_the_network_is_unreachable() {
    let lab = Lab::new(1);
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let client = lab.socket(home, "192.168.1.10:40000");
    let observer = addr("198.51.100.99:1000");
    assert_eq!(
        client.external_address(observer),
        Err(ExternalAddressError::ObserverUnreachable { observer })
    );
}

#[tokio::test(start_paused = true)]
async fn an_observer_at_the_gateways_own_address_depends_on_hairpinning() {
    let lab = Lab::new(1);
    let behavior = GatewayBehavior {
        translation: Translation::Nat44 {
            mapping: MappingBehavior::EndpointIndependent,
            port_allocation: PortAllocation::Preserving,
            hairpinning: Hairpinning::Unsupported,
        },
        ..home_router()
    };
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", behavior);
    let client = lab.socket(home, "192.168.1.10:40000");
    assert_eq!(
        client.external_address(addr("203.0.113.7:5000")),
        Err(ExternalAddressError::Outbound {
            source: OutboundError::HairpinUnsupported
        })
    );
}
