//! Two hosts, each behind a NAT of its own, send to each other's external
//! address: what each filtering lets through, and how the time that the
//! datagrams take decides it.

use std::time::Duration;

use tokio::time::advance;
use yukari_memory_network::{
    Attachment, DropReason, FilteringBehavior, GatewayId, HostId, Impairment, MappingBehavior,
    Outcome, PortAllocation, RealmId,
};

use crate::{common::*, scenarios::steps::*};

const MILLISECOND: Duration = Duration::from_millis(1);

const FILTERINGS: [FilteringBehavior; 3] = [
    FilteringBehavior::EndpointIndependent,
    FilteringBehavior::AddressDependent,
    FilteringBehavior::AddressAndPortDependent,
];

/// A at 192.168.1.10:40000 behind a NAT whose external address is
/// 203.0.113.1, B at 192.168.2.10:40000 behind one with 198.51.100.1. Both
/// NATs keep the inside port, so each socket's external address is its own
/// port at its NAT's address.
struct Punch {
    lab: Lab,
    gateways: [GatewayId; 2],
    a_host: HostId,
    a_home: RealmId,
    b_host: HostId,
    b_home: RealmId,
    a: TestSocket,
    b: TestSocket,
}

const A_EXTERNAL: &str = "203.0.113.1:40000";
const B_EXTERNAL: &str = "198.51.100.1:40000";

fn punch(filtering: FilteringBehavior) -> Punch {
    let lab = Lab::new(1);
    let behavior = nat(
        MappingBehavior::EndpointIndependent,
        filtering,
        PortAllocation::Preserving,
    );
    let (a_gateway, a_home) = lab.nat_behind(lab.internet, "203.0.113.1", behavior);
    let (b_gateway, b_home) = lab.nat_behind(lab.internet, "198.51.100.1", behavior);
    let a_host = lab.host(a_home, "192.168.1.10");
    let b_host = lab.host(b_home, "192.168.2.10");
    let a = lab.bind(a_host, a_home, "192.168.1.10:40000");
    let b = lab.bind(b_host, b_home, "192.168.2.10:40000");
    Punch {
        lab,
        gateways: [a_gateway, b_gateway],
        a_host,
        a_home,
        b_host,
        b_home,
        a,
        b,
    }
}

impl Punch {
    fn delay_hosts(&self, delay: Duration) {
        for (host, realm) in [(self.a_host, self.a_home), (self.b_host, self.b_home)] {
            self.lab
                .net
                .set_impairment(
                    Attachment::Host { host, realm },
                    Impairment {
                        delay,
                        ..Impairment::default()
                    },
                )
                .expect("a connection");
        }
    }

    /// The gateways take a time of their own too, so that what a datagram
    /// does at a NAT is never at the very time another datagram does.
    fn delay_gateways(&self, delay: Duration) {
        for gateway in self.gateways {
            self.lab
                .net
                .set_impairment(
                    Attachment::GatewayUplink(gateway),
                    Impairment {
                        delay,
                        ..Impairment::default()
                    },
                )
                .expect("a connection");
        }
    }
}

/// How the datagrams from `source` to `destination` ended, in the order they
/// ended.
fn outcomes(lab: &Lab, source: &str, destination: &str) -> Vec<Outcome> {
    let (source, destination) = (addr(source), addr(destination));
    lab.net
        .fates()
        .into_iter()
        .filter(|fate| fate.source == source && fate.destination == destination)
        .map(|fate| fate.outcome)
        .collect()
}

fn delivered(source_seen: &str, arrived_at: &str) -> Outcome {
    Outcome::Delivered {
        source_seen: addr(source_seen),
        arrived_at: addr(arrived_at),
    }
}

fn dropped(reason: DropReason) -> Outcome {
    Outcome::Dropped(reason)
}

#[tokio::test(start_paused = true)]
async fn the_first_datagram_finds_no_mapping_and_the_reply_goes_in_whatever_the_filtering() {
    for filtering in FILTERINGS {
        let punch = punch(filtering);
        let Punch { lab, a, b, .. } = &punch;
        a.send_to(b"knock", addr(B_EXTERNAL)).expect("sent");
        assert_silent(b);
        assert_eq!(
            outcomes(lab, "192.168.1.10:40000", B_EXTERNAL),
            [dropped(DropReason::NoMapping)],
            "{filtering:?}"
        );
        b.send_to(b"reply", addr(A_EXTERNAL)).expect("sent");
        let at_a = received(a);
        assert_eq!(at_a.payload, &b"reply"[..], "{filtering:?}");
        assert_eq!(at_a.source, addr(B_EXTERNAL), "{filtering:?}");
        assert_eq!(
            outcomes(lab, "192.168.2.10:40000", A_EXTERNAL),
            [delivered(B_EXTERNAL, "192.168.1.10:40000")],
            "{filtering:?}"
        );
        // both have a hole now
        a.send_to(b"again", addr(B_EXTERNAL)).expect("sent");
        assert_eq!(received(b).source, addr(A_EXTERNAL), "{filtering:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_datagram_alone_gets_nowhere_however_often_it_is_sent() {
    for filtering in FILTERINGS {
        let Punch { lab, a, b, .. } = punch(filtering);
        for _ in 0..3 {
            a.send_to(b"knock", addr(B_EXTERNAL)).expect("sent");
            advance(MILLISECOND).await;
        }
        assert_silent(&b);
        assert_eq!(
            outcomes(&lab, "192.168.1.10:40000", B_EXTERNAL),
            [dropped(DropReason::NoMapping); 3],
            "{filtering:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn opening_at_the_same_time_with_delays_gets_both_through_whatever_the_filtering() {
    for filtering in FILTERINGS {
        let punch = punch(filtering);
        punch.delay_hosts(10 * MILLISECOND);
        punch.delay_gateways(5 * MILLISECOND);
        let Punch { lab, a, b, .. } = &punch;
        a.send_to(b"from a", addr(B_EXTERNAL)).expect("sent");
        b.send_to(b"from b", addr(A_EXTERNAL)).expect("sent");
        // each datagram passes its own NAT at 15 ms, and the other one at
        // 20 ms, and is at the host at 30 ms
        advance(29 * MILLISECOND).await;
        assert_silent(a);
        assert_silent(b);
        advance(MILLISECOND).await;
        let at_a = received(a);
        assert_eq!(at_a.payload, &b"from b"[..], "{filtering:?}");
        assert_eq!(at_a.source, addr(B_EXTERNAL), "{filtering:?}");
        let at_b = received(b);
        assert_eq!(at_b.payload, &b"from a"[..], "{filtering:?}");
        assert_eq!(at_b.source, addr(A_EXTERNAL), "{filtering:?}");
        assert_eq!(
            outcomes(lab, "192.168.1.10:40000", B_EXTERNAL),
            [delivered(A_EXTERNAL, "192.168.2.10:40000")],
            "{filtering:?}"
        );
        assert_eq!(
            outcomes(lab, "192.168.2.10:40000", A_EXTERNAL),
            [delivered(B_EXTERNAL, "192.168.1.10:40000")],
            "{filtering:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_reply_sent_after_the_first_datagram_got_to_the_nat_is_no_simultaneous_opening() {
    for filtering in FILTERINGS {
        let punch = punch(filtering);
        punch.delay_hosts(10 * MILLISECOND);
        punch.delay_gateways(5 * MILLISECOND);
        let Punch { lab, a, b, .. } = &punch;
        a.send_to(b"knock", addr(B_EXTERNAL)).expect("sent");
        // it gets to B's NAT at 20 ms, where nothing is held yet
        advance(50 * MILLISECOND).await;
        assert_silent(b);
        b.send_to(b"reply", addr(A_EXTERNAL)).expect("sent");
        advance(50 * MILLISECOND).await;
        assert_eq!(received(a).payload, &b"reply"[..], "{filtering:?}");
        assert_eq!(
            outcomes(lab, "192.168.1.10:40000", B_EXTERNAL),
            [dropped(DropReason::NoMapping)],
            "{filtering:?}"
        );
        assert_eq!(
            outcomes(lab, "192.168.2.10:40000", A_EXTERNAL),
            [delivered(B_EXTERNAL, "192.168.1.10:40000")],
            "{filtering:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_hole_is_there_only_once_the_datagram_that_makes_it_got_to_the_nat() {
    for filtering in FILTERINGS {
        let lab = Lab::new(1);
        let behavior = nat(
            MappingBehavior::EndpointIndependent,
            filtering,
            PortAllocation::Preserving,
        );
        let (_, home) = lab.nat_behind(lab.internet, "203.0.113.1", behavior);
        let host = lab.host(home, "192.168.1.10");
        let a = lab.bind(host, home, "192.168.1.10:40000");
        let earlier = lab.socket(lab.internet, "192.0.2.6:7000");
        let peer = lab.socket(lab.internet, "192.0.2.5:7000");
        // a mapping, as an earlier datagram to another peer made it
        a.send_to(b"hello", earlier.local_addr()).expect("sent");
        received(&earlier);
        lab.net
            .set_impairment(
                Attachment::Host { host, realm: home },
                Impairment {
                    delay: 100 * MILLISECOND,
                    ..Impairment::default()
                },
            )
            .expect("a connection");
        // a datagram to the peer, which is at the NAT at 100 ms
        a.send_to(b"to peer", peer.local_addr()).expect("sent");
        advance(10 * MILLISECOND).await;
        peer.send_to(b"too early", addr(A_EXTERNAL)).expect("sent");
        advance(100 * MILLISECOND).await;
        peer.send_to(b"in time", addr(A_EXTERNAL)).expect("sent");
        // the second goes through the host's connection too
        advance(200 * MILLISECOND).await;
        let early = if filtering == FilteringBehavior::EndpointIndependent {
            delivered("192.0.2.5:7000", "192.168.1.10:40000")
        } else {
            dropped(DropReason::Filtered)
        };
        assert_eq!(
            outcomes(&lab, "192.0.2.5:7000", A_EXTERNAL),
            [early, delivered("192.0.2.5:7000", "192.168.1.10:40000")],
            "{filtering:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn after_the_opening_the_filtering_decides_who_else_gets_in() {
    // another port of B's NAT, and a host that is not B at all
    let expected = [
        (
            FilteringBehavior::EndpointIndependent,
            delivered("198.51.100.1:40001", "192.168.1.10:40000"),
            delivered("192.0.2.9:40000", "192.168.1.10:40000"),
        ),
        (
            FilteringBehavior::AddressDependent,
            delivered("198.51.100.1:40001", "192.168.1.10:40000"),
            dropped(DropReason::Filtered),
        ),
        (
            FilteringBehavior::AddressAndPortDependent,
            dropped(DropReason::Filtered),
            dropped(DropReason::Filtered),
        ),
    ];
    for (filtering, from_other_port, from_other_host) in expected {
        let Punch {
            lab,
            b_host,
            b_home,
            a,
            b,
            ..
        } = punch(filtering);
        let other_port = lab.bind(b_host, b_home, "192.168.2.10:40001");
        let stranger = lab.socket(lab.internet, "192.0.2.9:40000");
        // A opens toward B's address, which gets nowhere; B answers, so that
        // A's NAT has the hole A made for B
        a.send_to(b"knock", addr(B_EXTERNAL)).expect("sent");
        b.send_to(b"reply", addr(A_EXTERNAL)).expect("sent");
        received(&a);
        other_port
            .send_to(b"other port", addr(A_EXTERNAL))
            .expect("sent");
        stranger
            .send_to(b"stranger", addr(A_EXTERNAL))
            .expect("sent");
        assert_eq!(
            outcomes(&lab, "192.168.2.10:40001", A_EXTERNAL),
            [from_other_port],
            "{filtering:?}"
        );
        assert_eq!(
            outcomes(&lab, "192.0.2.9:40000", A_EXTERNAL),
            [from_other_host],
            "{filtering:?}"
        );
    }
}
