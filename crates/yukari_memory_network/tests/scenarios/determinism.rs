//! The same seed gives the same fates.

use std::time::Duration;

use yukari_memory_network::{
    Attachment, DatagramFate, FilteringBehavior, Impairment, MappingBehavior, PortAssignment,
    Probability, RandomLoss,
};

use crate::common::*;

/// A run with random ports and random loss on the client's connection;
/// every datagram's fate.
async fn run(seed: u64) -> Vec<DatagramFate> {
    let lab = Lab::new(seed);
    let behavior = nat(
        MappingBehavior::AddressAndPortDependent,
        FilteringBehavior::AddressAndPortDependent,
        PortAssignment::Random,
    );
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", behavior);
    let server_host = lab.host(lab.internet, "198.51.100.1");
    let client_host = lab.host(home, "192.168.1.10");
    let clients: Vec<_> = (0..4)
        .map(|offset| {
            lab.bind(
                client_host,
                home,
                &format!("192.168.1.10:{}", 40000 + offset),
            )
        })
        .collect();
    let server = lab.bind(server_host, lab.internet, "198.51.100.1:1000");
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
        let client = &clients[usize::try_from(round % 4).expect("small")];
        client
            .send_to(&round.to_be_bytes(), server.local_addr())
            .expect("sent");
        tokio::time::advance(Duration::from_millis(5)).await;
    }
    // the last datagrams are on their way for the connection's delay yet
    tokio::time::advance(Duration::from_millis(100)).await;
    lab.net.fates()
}

#[tokio::test(start_paused = true)]
async fn a_second_run_with_the_same_seed_has_the_same_fates() {
    let first = run(5).await;
    let second = run(5).await;
    assert_eq!(first.len(), 40);
    assert_eq!(first, second);
}

#[tokio::test(start_paused = true)]
async fn a_run_with_another_seed_has_other_fates() {
    assert_ne!(run(5).await, run(6).await);
}
