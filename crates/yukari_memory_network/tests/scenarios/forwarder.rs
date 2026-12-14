//! The forwarder node on the public network.

use yukari_memory_network::{DropReason, FORWARDER_REGISTRATION_PAYLOAD, Outcome};

use crate::common::*;

struct Relay {
    lab: Lab,
    forwarder: yukari_memory_network::Forwarder<nitori_clock_tokio::TokioClock>,
    entity: TestSocket,
    client: TestSocket,
}

/// A forwarder at 192.0.2.1:443; an entity and a client, each behind
/// its own home router.
fn relay() -> Relay {
    let lab = Lab::new(1);
    let host = lab.host(lab.internet, "192.0.2.1");
    let forwarder = lab
        .net
        .bind_forwarder(host, lab.internet, addr("192.0.2.1:443"))
        .expect("a forwarder");
    let (_, left) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let (_, right) = lab.nat_behind(lab.internet, "203.0.113.8", home_router());
    let entity = lab.socket(left, "192.168.1.10:40000");
    let client = lab.socket(right, "192.168.1.10:40001");
    Relay {
        lab,
        forwarder,
        entity,
        client,
    }
}

#[tokio::test(start_paused = true)]
async fn registration_makes_the_sender_the_accepting_side() {
    let Relay {
        forwarder, entity, ..
    } = relay();
    assert_eq!(forwarder.entity(), None);
    entity
        .send_to(FORWARDER_REGISTRATION_PAYLOAD, forwarder.local_addr())
        .expect("sent");
    assert_eq!(forwarder.entity(), Some(addr("203.0.113.7:40000")));
}

#[tokio::test(start_paused = true)]
async fn datagrams_are_forwarded_both_ways_unread() {
    let Relay {
        lab,
        forwarder,
        entity,
        client,
    } = relay();
    entity
        .send_to(FORWARDER_REGISTRATION_PAYLOAD, forwarder.local_addr())
        .expect("sent");
    client
        .send_to(b"\xc0\x00quic", forwarder.local_addr())
        .expect("sent");
    let to_entity = received(&entity);
    assert_eq!(to_entity.payload, &b"\xc0\x00quic"[..]);
    assert_eq!(to_entity.source, forwarder.local_addr());
    assert_eq!(forwarder.client(), Some(addr("203.0.113.8:40001")));

    entity
        .send_to(b"answer", forwarder.local_addr())
        .expect("sent");
    let to_client = received(&client);
    assert_eq!(to_client.payload, &b"answer"[..]);
    assert_eq!(to_client.source, forwarder.local_addr());

    // the datagram a forwarder sends on has a fate of its own
    let delivered = lab
        .net
        .fates()
        .into_iter()
        .filter(|fate| matches!(fate.outcome, Outcome::Delivered { .. }))
        .count();
    assert_eq!(delivered, 5, "register, to the forwarder, on, back, on");
}

#[tokio::test(start_paused = true)]
async fn the_registration_itself_is_not_forwarded() {
    let Relay {
        forwarder,
        entity,
        client,
        ..
    } = relay();
    entity
        .send_to(FORWARDER_REGISTRATION_PAYLOAD, forwarder.local_addr())
        .expect("sent");
    client
        .send_to(FORWARDER_REGISTRATION_PAYLOAD, forwarder.local_addr())
        .expect("sent");
    assert_silent(&entity);
    assert_eq!(
        forwarder.entity(),
        Some(addr("203.0.113.8:40001")),
        "the last one"
    );
}

#[tokio::test(start_paused = true)]
async fn the_client_gets_nothing_before_an_entity_registers() {
    let Relay {
        forwarder,
        client,
        lab,
        entity,
    } = relay();
    client
        .send_to(b"hello", forwarder.local_addr())
        .expect("sent");
    assert_silent(&entity);
    assert_silent(&client);
    assert_eq!(forwarder.client(), Some(addr("203.0.113.8:40001")));
    assert_eq!(lab.net.fates().len(), 1, "nothing was forwarded");
}

#[tokio::test(start_paused = true)]
async fn the_path_through_the_forwarder_needs_the_nat_mapping_of_the_entity() {
    let Relay {
        lab,
        forwarder,
        entity,
        client,
    } = relay();
    entity
        .send_to(FORWARDER_REGISTRATION_PAYLOAD, forwarder.local_addr())
        .expect("sent");
    // the entity's mapping and note are gone after the timeout, so what
    // the forwarder sends to it is filtered
    tokio::time::advance(TIMEOUT + std::time::Duration::from_secs(1)).await;
    client
        .send_to(b"late", forwarder.local_addr())
        .expect("sent");
    assert_silent(&entity);
    assert_eq!(
        last_outcome(&lab.net),
        Outcome::Dropped(DropReason::NoMapping)
    );
}
