//! Idle timeouts and refresh (RFC 4787 sections 4.2 and 4.3).

use std::time::Duration;

use tokio::time::advance;
use yukari_memory_network::{
    DatagramOutcome, DropCause, FilteringBehavior, GatewayBehavior, MappingBehavior,
    MappingRefresh, PortAssignment,
};

use crate::{common::*, scenarios::steps::*};

const SECOND: Duration = Duration::from_secs(1);

struct Setup {
    lab: Lab,
    client: TestSocket,
    server: TestSocket,
}

fn setup(behavior: GatewayBehavior) -> Setup {
    let lab = Lab::new(1);
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", behavior);
    let server = lab.socket(lab.internet, "198.51.100.1:1000");
    let client = lab.socket(home, "192.168.1.10:40000");
    Setup {
        lab,
        client,
        server,
    }
}

fn nat_with(refresh: MappingRefresh) -> GatewayBehavior {
    GatewayBehavior {
        refresh,
        ..nat(
            MappingBehavior::EndpointIndependent,
            FilteringBehavior::AddressAndPortDependent,
            PortAssignment::Sequential,
        )
    }
}

#[tokio::test(start_paused = true)]
async fn a_mapping_admits_a_reply_before_its_timeout() {
    let Setup {
        lab,
        client,
        server,
    } = setup(nat_with(MappingRefresh::OutboundOnly));
    client.send_to(b"out", server.local_addr()).expect("sent");
    let external = received(&server).source;
    advance(TIMEOUT - SECOND).await;
    server.send_to(b"in", external).expect("sent");
    assert_eq!(received(&client).payload, &b"in"[..]);
    drop(lab);
}

#[tokio::test(start_paused = true)]
async fn a_mapping_is_gone_after_its_timeout() {
    let Setup {
        lab,
        client,
        server,
    } = setup(nat_with(MappingRefresh::OutboundOnly));
    client.send_to(b"out", server.local_addr()).expect("sent");
    let external = received(&server).source;
    advance(TIMEOUT + SECOND).await;
    server.send_to(b"in", external).expect("sent");
    assert_silent(&client);
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::NoMapping)
    );
}

#[tokio::test(start_paused = true)]
async fn a_datagram_out_refreshes_the_mapping() {
    let Setup {
        lab,
        client,
        server,
    } = setup(nat_with(MappingRefresh::OutboundOnly));
    client.send_to(b"out", server.local_addr()).expect("sent");
    let external = received(&server).source;
    advance(TIMEOUT - 20 * SECOND).await;
    client
        .send_to(b"keepalive", server.local_addr())
        .expect("sent");
    advance(TIMEOUT - 20 * SECOND).await;
    // 80 seconds after the first datagram, 40 after the second
    server.send_to(b"in", external).expect("sent");
    assert_eq!(received(&client).payload, &b"in"[..]);
    drop(lab);
}

#[tokio::test(start_paused = true)]
async fn a_new_mapping_after_the_timeout_gets_another_port() {
    let Setup {
        lab,
        client,
        server,
    } = setup(nat_with(MappingRefresh::OutboundOnly));
    client.send_to(b"out", server.local_addr()).expect("sent");
    let first = received(&server).source;
    advance(TIMEOUT + SECOND).await;
    client.send_to(b"again", server.local_addr()).expect("sent");
    let second = received(&server).source;
    assert_eq!(first, addr("203.0.113.7:1024"));
    assert_eq!(second, addr("203.0.113.7:1025"));
    drop(lab);
}

#[tokio::test(start_paused = true)]
async fn a_datagram_in_does_not_refresh_when_only_outbound_refreshes() {
    let Setup {
        lab,
        client,
        server,
    } = setup(nat_with(MappingRefresh::OutboundOnly));
    client.send_to(b"out", server.local_addr()).expect("sent");
    let external = received(&server).source;
    advance(TIMEOUT - 20 * SECOND).await;
    server.send_to(b"in", external).expect("sent");
    assert_eq!(received(&client).payload, &b"in"[..]);
    advance(40 * SECOND).await;
    server.send_to(b"later", external).expect("sent");
    assert_silent(&client);
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::NoMapping)
    );
}

#[tokio::test(start_paused = true)]
async fn a_datagram_in_refreshes_when_inbound_refreshes_too() {
    let Setup {
        lab,
        client,
        server,
    } = setup(nat_with(MappingRefresh::OutboundAndInbound));
    client.send_to(b"out", server.local_addr()).expect("sent");
    let external = received(&server).source;
    advance(TIMEOUT - 20 * SECOND).await;
    server.send_to(b"in", external).expect("sent");
    assert_eq!(received(&client).payload, &b"in"[..]);
    advance(40 * SECOND).await;
    server.send_to(b"later", external).expect("sent");
    assert_eq!(received(&client).payload, &b"later"[..]);
    drop(lab);
}

#[tokio::test(start_paused = true)]
async fn a_note_of_a_destination_expires_before_the_mapping_when_its_timeout_is_shorter() {
    let behavior = GatewayBehavior {
        filtering_timeout: 20 * SECOND,
        ..nat_with(MappingRefresh::OutboundOnly)
    };
    let Setup {
        lab,
        client,
        server,
    } = setup(behavior);
    client.send_to(b"out", server.local_addr()).expect("sent");
    let external = received(&server).source;
    advance(30 * SECOND).await;
    server.send_to(b"in", external).expect("sent");
    assert_silent(&client);
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::Filtered),
        "the mapping is there; the note of the server is not"
    );
    client.send_to(b"again", server.local_addr()).expect("sent");
    assert_eq!(received(&server).source, external, "the same mapping");
    server.send_to(b"in", external).expect("sent");
    assert_eq!(received(&client).payload, &b"in"[..]);
}
