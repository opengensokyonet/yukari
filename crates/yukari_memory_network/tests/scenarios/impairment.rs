//! Delay, loss, the largest payload and breaking connections.

use std::time::Duration;

use tokio::time::{Instant, advance};
use yukari_memory_network::{
    Attachment, DatagramOutcome, DropCause, Impairment, Probability, ProbabilityError, RandomLoss,
};

use crate::{common::*, scenarios::steps::*};

const MILLISECOND: Duration = Duration::from_millis(1);

struct Pair {
    lab: Lab,
    a: TestSocket,
    b: TestSocket,
    a_link: Attachment,
}

/// Two hosts in the public network.
fn pair() -> Pair {
    let lab = Lab::new(1);
    let a_host = lab.host(lab.internet, "198.51.100.1");
    let b_host = lab.host(lab.internet, "198.51.100.2");
    let a = lab.bind(a_host, lab.internet, "198.51.100.1:1000");
    let b = lab.bind(b_host, lab.internet, "198.51.100.2:1000");
    let a_link = Attachment::Host {
        host: a_host,
        realm: lab.internet,
    };
    Pair { lab, a, b, a_link }
}

fn delay(delay: Duration) -> Impairment {
    Impairment {
        delay,
        ..Impairment::default()
    }
}

#[tokio::test(start_paused = true)]
async fn a_datagram_is_received_once_the_delay_has_passed() {
    let Pair { lab, a, b, a_link } = pair();
    lab.net
        .set_impairment(a_link, delay(50 * MILLISECOND))
        .expect("a connection");
    a.send_to(b"x", b.local_addr()).expect("sent");
    assert_silent(&b);
    advance(49 * MILLISECOND).await;
    assert_silent(&b);
    advance(MILLISECOND).await;
    assert_eq!(received(&b).payload, &b"x"[..]);
}

#[tokio::test(start_paused = true)]
async fn waiting_for_a_datagram_sleeps_until_it_is_due() {
    let Pair { lab, a, b, a_link } = pair();
    lab.net
        .set_impairment(a_link, delay(50 * MILLISECOND))
        .expect("a connection");
    let start = Instant::now();
    a.send_to(b"x", b.local_addr()).expect("sent");
    let datagram = b.recv_from().await.expect("a datagram");
    assert_eq!(datagram.payload, &b"x"[..]);
    assert_eq!(Instant::now() - start, 50 * MILLISECOND);
}

#[tokio::test(start_paused = true)]
async fn a_datagram_that_comes_while_waiting_is_received_when_due_if_it_is_due_sooner() {
    let lab = Lab::new(1);
    let slow_host = lab.host(lab.internet, "198.51.100.1");
    let fast_host = lab.host(lab.internet, "198.51.100.3");
    let receiver_host = lab.host(lab.internet, "198.51.100.2");
    let slow = lab.bind(slow_host, lab.internet, "198.51.100.1:1000");
    let fast = lab.bind(fast_host, lab.internet, "198.51.100.3:1000");
    let receiver = lab.bind(receiver_host, lab.internet, "198.51.100.2:1000");
    lab.net
        .set_impairment(
            Attachment::Host {
                host: slow_host,
                realm: lab.internet,
            },
            delay(100 * MILLISECOND),
        )
        .expect("a connection");
    lab.net
        .set_impairment(
            Attachment::Host {
                host: fast_host,
                realm: lab.internet,
            },
            delay(10 * MILLISECOND),
        )
        .expect("a connection");
    let start = Instant::now();
    let receive = async {
        let first = receiver.recv_from().await.expect("a datagram");
        let first_at = Instant::now() - start;
        let second = receiver.recv_from().await.expect("a datagram");
        (first, first_at, second)
    };
    let send = async {
        slow.send_to(b"slow", receiver.local_addr()).expect("sent");
        tokio::time::sleep(MILLISECOND).await;
        fast.send_to(b"fast", receiver.local_addr()).expect("sent");
    };
    let ((first, first_at, second), ()) = tokio::join!(receive, send);
    assert_eq!(first.payload, &b"fast"[..]);
    assert_eq!(first_at, 11 * MILLISECOND);
    assert_eq!(second.payload, &b"slow"[..]);
}

#[tokio::test(start_paused = true)]
async fn the_delays_of_the_connections_a_datagram_crosses_add_up() {
    let lab = Lab::new(1);
    let (gateway, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let server_host = lab.host(lab.internet, "198.51.100.1");
    let client_host = lab.host(home, "192.168.1.10");
    let server = lab.bind(server_host, lab.internet, "198.51.100.1:1000");
    let client = lab.bind(client_host, home, "192.168.1.10:40000");
    for (attachment, ms) in [
        (
            Attachment::Host {
                host: client_host,
                realm: home,
            },
            5,
        ),
        (Attachment::GatewayUplink(gateway), 20),
        (
            Attachment::Host {
                host: server_host,
                realm: lab.internet,
            },
            7,
        ),
    ] {
        lab.net
            .set_impairment(attachment, delay(ms * MILLISECOND))
            .expect("a connection");
    }
    let start = Instant::now();
    client.send_to(b"x", server.local_addr()).expect("sent");
    server.recv_from().await.expect("a datagram");
    assert_eq!(Instant::now() - start, 32 * MILLISECOND);
}

#[tokio::test(start_paused = true)]
async fn a_loss_of_every_datagram_stops_at_its_burst_limit() {
    let Pair { lab, a, b, a_link } = pair();
    let loss = RandomLoss {
        rate: Probability::ALWAYS,
        burst: 2,
    };
    lab.net
        .set_impairment(
            a_link,
            Impairment {
                loss: Some(loss),
                ..Impairment::default()
            },
        )
        .expect("a connection");
    let mut arrived = Vec::new();
    for round in 0..6_u8 {
        a.send_to(&[round], b.local_addr()).expect("sent");
        arrived.push(b.try_recv_from().expect("bound").is_some());
    }
    assert_eq!(arrived, [false, false, true, false, false, true]);
    assert_eq!(
        lab.net.fates()[0].outcome,
        DatagramOutcome::Dropped(DropCause::RandomLoss)
    );
}

#[tokio::test(start_paused = true)]
async fn a_datagram_over_the_max_payload_is_dropped() {
    let Pair { lab, a, b, a_link } = pair();
    lab.net
        .set_impairment(
            a_link,
            Impairment {
                max_payload: Some(1200),
                ..Impairment::default()
            },
        )
        .expect("a connection");
    a.send_to(&[0; 1201], b.local_addr()).expect("sent");
    assert_silent(&b);
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::MaxPayloadExceeded)
    );
    a.send_to(&[0; 1200], b.local_addr()).expect("sent");
    assert_eq!(received(&b).payload.len(), 1200);
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_is_down_drops_everything_until_it_is_up_again() {
    let Pair { lab, a, b, a_link } = pair();
    lab.net.set_connected(a_link, false).expect("a connection");
    a.send_to(b"x", b.local_addr()).expect("sent");
    assert_silent(&b);
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::Disconnected)
    );
    lab.net.set_connected(a_link, true).expect("a connection");
    a.send_to(b"y", b.local_addr()).expect("sent");
    assert_eq!(received(&b).payload, &b"y"[..]);
}

#[tokio::test(start_paused = true)]
async fn the_receivers_connection_that_is_down_drops_what_comes_to_it() {
    let lab = Lab::new(1);
    let a_host = lab.host(lab.internet, "198.51.100.1");
    let b_host = lab.host(lab.internet, "198.51.100.2");
    let a = lab.bind(a_host, lab.internet, "198.51.100.1:1000");
    let b = lab.bind(b_host, lab.internet, "198.51.100.2:1000");
    lab.net
        .set_connected(
            Attachment::Host {
                host: b_host,
                realm: lab.internet,
            },
            false,
        )
        .expect("a connection");
    a.send_to(b"x", b.local_addr()).expect("sent");
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::Disconnected)
    );
}

#[tokio::test(start_paused = true)]
async fn the_uplink_of_a_gateway_going_down_cuts_the_realm_off() {
    let lab = Lab::new(1);
    let (gateway, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let server = lab.socket(lab.internet, "198.51.100.1:1000");
    let client = lab.socket(home, "192.168.1.10:40000");
    let neighbor = lab.socket(home, "192.168.1.11:40000");
    lab.net
        .set_connected(Attachment::GatewayUplink(gateway), false)
        .expect("a connection");
    client.send_to(b"x", server.local_addr()).expect("sent");
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::Disconnected)
    );
    client.send_to(b"y", neighbor.local_addr()).expect("sent");
    assert_eq!(received(&neighbor).payload, &b"y"[..], "inside still works");
}

#[test]
fn probabilities_above_one_are_refused() {
    assert_eq!(
        Probability::percent(101),
        Err(ProbabilityError::PercentOutOfRange { percent: 101 })
    );
    assert_eq!(
        Probability::per_million(1_000_001),
        Err(ProbabilityError::PerMillionOutOfRange {
            per_million: 1_000_001
        })
    );
    assert_eq!(Probability::percent(100), Ok(Probability::ALWAYS));
}
