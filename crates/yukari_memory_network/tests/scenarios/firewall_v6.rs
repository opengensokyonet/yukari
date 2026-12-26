//! IPv6 behind a firewall that does not translate (RFC 6092).

use yukari_memory_network::{
    DatagramOutcome, DropCause, FilteringBehavior, HostId, IpVersion, MappingBehavior,
    PortAssignment, RealmId,
};

use crate::{common::*, scenarios::steps::*};

struct Dual {
    lab: Lab,
    public6: RealmId,
    /// The host of the server.
    server_host: HostId,
    /// The client's IPv6 socket in the firewall's inside realm.
    client: TestSocket,
    server: TestSocket,
}

fn dual() -> Dual {
    let lab = Lab::new(1);
    let public6 = lab.net.add_realm(IpVersion::V6);
    let lan6 = lab.net.add_realm(IpVersion::V6);
    lab.net
        .add_gateway(
            lan6,
            public6,
            ip("2001:db8::1"),
            firewall(FilteringBehavior::AddressAndPortDependent),
        )
        .expect("a firewall");
    let server_host = lab.host(public6, "2001:db8:2::1");
    let server = lab.bind(server_host, public6, "[2001:db8:2::1]:1000");
    let client = lab.socket(lan6, "[2001:db8:1::10]:40000");
    Dual {
        lab,
        public6,
        server_host,
        client,
        server,
    }
}

#[tokio::test(start_paused = true)]
async fn an_inbound_datagram_needs_an_outbound_one_first() {
    let Dual {
        lab,
        client,
        server,
        ..
    } = dual();
    server
        .send_to(b"unsolicited", client.local_addr())
        .expect("sent");
    assert_silent(&client);
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::Filtered)
    );
}

#[tokio::test(start_paused = true)]
async fn the_source_is_unchanged_and_the_reply_comes_in() {
    let Dual { client, server, .. } = dual();
    client.send_to(b"out", server.local_addr()).expect("sent");
    assert_eq!(received(&server).source, client.local_addr());
    server.send_to(b"in", client.local_addr()).expect("sent");
    assert_eq!(received(&client).payload, &b"in"[..]);
}

#[tokio::test(start_paused = true)]
async fn only_the_endpoint_sent_to_gets_in_under_address_and_port_filtering() {
    let Dual {
        lab,
        public6,
        server_host,
        client,
        server,
    } = dual();
    client.send_to(b"out", server.local_addr()).expect("sent");
    let other_port = lab.bind(server_host, public6, "[2001:db8:2::1]:2000");
    other_port
        .send_to(b"in", client.local_addr())
        .expect("sent");
    assert_silent(&client);
    let other_address = lab.socket(public6, "[2001:db8:2::2]:1000");
    other_address
        .send_to(b"in", client.local_addr())
        .expect("sent");
    assert_silent(&client);
    server.send_to(b"in", client.local_addr()).expect("sent");
    assert_eq!(received(&client).payload, &b"in"[..]);
}

#[tokio::test(start_paused = true)]
async fn the_pinhole_closes_after_its_timeout() {
    let Dual {
        lab,
        client,
        server,
        ..
    } = dual();
    client.send_to(b"out", server.local_addr()).expect("sent");
    tokio::time::advance(TIMEOUT + std::time::Duration::from_secs(1)).await;
    server.send_to(b"late", client.local_addr()).expect("sent");
    assert_silent(&client);
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::Filtered)
    );
}

#[tokio::test(start_paused = true)]
async fn a_dual_stack_host_is_translated_in_one_realm_and_not_in_the_other() {
    let Dual {
        lab,
        client: client6,
        server: server6,
        ..
    } = dual();
    // the same host also has an IPv4 address behind a NAT
    let (_, home) = lab.nat_behind(
        lab.internet,
        "203.0.113.7",
        nat(
            MappingBehavior::EndpointIndependent,
            FilteringBehavior::EndpointIndependent,
            PortAssignment::Preserving,
        ),
    );
    let host = lab.host(home, "192.168.1.10");
    let client4 = lab.bind(host, home, "192.168.1.10:40000");
    let server4 = lab.socket(lab.internet, "198.51.100.1:1000");
    client4.send_to(b"v4", server4.local_addr()).expect("sent");
    client6.send_to(b"v6", server6.local_addr()).expect("sent");
    assert_eq!(received(&server4).source, addr("203.0.113.7:40000"));
    assert_eq!(received(&server6).source, addr("[2001:db8:1::10]:40000"));
}

#[tokio::test(start_paused = true)]
async fn an_ipv4_destination_is_refused_by_an_ipv6_socket() {
    let Dual { client, .. } = dual();
    let error = client
        .send_to(b"x", addr("198.51.100.1:1000"))
        .expect_err("a version mismatch");
    assert!(matches!(
        error,
        yukari_memory_network::SendError::DestinationVersionMismatch { .. }
    ));
}

#[tokio::test(start_paused = true)]
async fn ipv6_flowinfo_does_not_select_a_firewall_pinhole_or_permit() {
    let Dual { client, server, .. } = dual();
    client
        .send_to(b"out", with_flowinfo(server.local_addr(), 42))
        .expect("sent");
    assert_eq!(received(&server).source, client.local_addr());
    server
        .send_to(b"in", with_flowinfo(client.local_addr(), 7))
        .expect("sent");
    assert_eq!(received(&client).payload, &b"in"[..]);
}
