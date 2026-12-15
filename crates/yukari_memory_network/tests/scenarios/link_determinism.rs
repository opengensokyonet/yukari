//! The same seed gives the same links and the same datagrams on them.

use std::{net::SocketAddr, time::Duration};

use yukari_memory_network::{
    Attachment, DatagramFate, FilteringBehavior, Impairment, MappingBehavior, PortAssignment,
    Probability, RandomLoss,
};

use crate::{common::*, scenarios::steps::*};

/// Four clients behind one NAT with random ports, and a lossy connection;
/// the server's links with what arrived on each, and every fate.
async fn run(seed: u64) -> (Vec<(SocketAddr, Vec<u8>)>, Vec<DatagramFate>) {
    let lab = Lab::new(seed);
    let behavior = nat(
        MappingBehavior::AddressAndPortDependent,
        FilteringBehavior::AddressAndPortDependent,
        PortAssignment::Random,
    );
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", behavior);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let client_host = lab.host(home, "192.168.1.10");
    let mut links = Vec::new();
    for offset in 0..4 {
        let client = lab
            .bind(
                client_host,
                home,
                &format!("192.168.1.10:{}", 40000 + offset),
            )
            .into_link_binding();
        links.push(client.connect(*server.local()).await.expect("a link"));
    }
    lab.net
        .set_impairment(
            Attachment::Host {
                host: client_host,
                realm: home,
            },
            Impairment {
                delay: Duration::from_millis(20),
                loss: Some(RandomLoss {
                    rate: Probability::percent(40).expect("a probability"),
                    burst: 3,
                }),
                max_payload: None,
            },
        )
        .expect("a connection");
    for round in 0..40_u32 {
        let link = &links[usize::try_from(round % 4).expect("small")];
        send_on(link, &round.to_be_bytes()).await;
        tokio::time::advance(Duration::from_millis(5)).await;
    }
    tokio::time::advance(QUIET).await;
    let mut received = Vec::new();
    while let Some(link) = now_or_never(server.accept()) {
        let link = link.expect("a link");
        while let Some(datagram) = now_or_never(link.recv()) {
            let datagram = datagram.expect("a datagram");
            received.push((link.id().peer, datagram.payload()[..].to_vec()));
        }
    }
    (received, lab.net.fates())
}

#[tokio::test(start_paused = true)]
async fn a_second_run_with_the_same_seed_has_the_same_links_and_datagrams() {
    let first = run(5).await;
    assert!(!first.0.is_empty());
    assert_eq!(first, run(5).await);
}

#[tokio::test(start_paused = true)]
async fn a_run_with_another_seed_has_other_links_and_datagrams() {
    assert_ne!(run(5).await, run(6).await);
}
