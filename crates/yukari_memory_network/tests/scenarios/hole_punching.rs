//! Two hosts, each behind a NAT of its own, send to each other's external
//! address: what each filtering lets through, and how the time that the
//! datagrams take decides it.

use std::time::Duration;

use tokio::time::advance;
use yukari_memory_network::{
    Attachment, Datagram, DatagramOutcome, DropCause, FilteringBehavior, GatewayBehavior,
    GatewayId, HostId, Impairment, MappingBehavior, PortAssignment, RealmId,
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
    let behavior = nat(
        MappingBehavior::EndpointIndependent,
        filtering,
        PortAssignment::Preserving,
    );
    punch_between(behavior, behavior)
}

/// As [`punch`], with a NAT of its own behavior at each end.
fn punch_between(a_behavior: GatewayBehavior, b_behavior: GatewayBehavior) -> Punch {
    let lab = Lab::new(1);
    let (a_gateway, a_home) = lab.nat_behind(lab.internet, "203.0.113.1", a_behavior);
    let (b_gateway, b_home) = lab.nat_behind(lab.internet, "198.51.100.1", b_behavior);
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
fn outcomes(lab: &Lab, source: &str, destination: &str) -> Vec<DatagramOutcome> {
    let (source, destination) = (addr(source), addr(destination));
    lab.net
        .fates()
        .into_iter()
        .filter(|fate| fate.source == source && fate.destination == destination)
        .map(|fate| fate.outcome)
        .collect()
}

fn delivered(source_seen: &str, destination_seen: &str) -> DatagramOutcome {
    DatagramOutcome::Delivered {
        source_seen: addr(source_seen),
        destination_seen: addr(destination_seen),
    }
}

fn dropped(reason: DropCause) -> DatagramOutcome {
    DatagramOutcome::Dropped(reason)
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
            [dropped(DropCause::NoMapping)],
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
            [dropped(DropCause::NoMapping); 3],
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
        // each datagram passes its own NAT at 10 ms, the other one at 20 ms
        // (10 ms of the host's connection and 5 ms each of the two NATs'),
        // and is at the host at 30 ms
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
            [dropped(DropCause::NoMapping)],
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
            PortAssignment::Preserving,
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
            dropped(DropCause::Filtered)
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
            dropped(DropCause::Filtered),
        ),
        (
            FilteringBehavior::AddressAndPortDependent,
            dropped(DropCause::Filtered),
            dropped(DropCause::Filtered),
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

const MAPPINGS: [MappingBehavior; 3] = [
    MappingBehavior::EndpointIndependent,
    MappingBehavior::AddressDependent,
    MappingBehavior::AddressAndPortDependent,
];

/// The observer that each end learns its external address from.
const OBSERVER: &str = "192.0.2.9:7000";

/// What a NAT at one end does, apart from keeping the inside port.
#[derive(Debug, Clone, Copy)]
struct End {
    mapping: MappingBehavior,
    filtering: FilteringBehavior,
}

impl End {
    fn behavior(self) -> GatewayBehavior {
        nat(self.mapping, self.filtering, PortAssignment::Preserving)
    }
}

/// One end of a punch.
struct Side {
    /// The inside address of the end's socket.
    inside: &'static str,
    /// The external address that the observer sees it from, which is the one
    /// the other end sends to.
    predicted: &'static str,
    /// The external address of a second mapping of the socket: the NAT keeps
    /// the inside port only for the first, so the next one has the first of
    /// the ports from 1024 on.
    second_mapping: &'static str,
}

const A_SIDE: Side = Side {
    inside: "192.168.1.10:40000",
    predicted: A_EXTERNAL,
    second_mapping: "203.0.113.1:1024",
};
const B_SIDE: Side = Side {
    inside: "192.168.2.10:40000",
    predicted: B_EXTERNAL,
    second_mapping: "198.51.100.1:1024",
};

/// What came of a punch: how the datagram of each end to the predicted
/// address of the other ended, and what each end received.
struct Punched {
    a_to_b: Vec<DatagramOutcome>,
    b_to_a: Vec<DatagramOutcome>,
    at_a: Option<Datagram>,
    at_b: Option<Datagram>,
}

/// Each end sends to the observer, and so learns the external address that it
/// predicts for the other end, to which both then send at once, each datagram
/// passing its own NAT before it gets to the other one.
async fn punched(a: End, b: End) -> Punched {
    let punch = punch_between(a.behavior(), b.behavior());
    let Punch {
        lab,
        a: socket_a,
        b: socket_b,
        ..
    } = &punch;
    let observer = lab.socket(lab.internet, OBSERVER);
    socket_a
        .send_to(b"observe", observer.local_addr())
        .expect("sent");
    socket_b
        .send_to(b"observe", observer.local_addr())
        .expect("sent");
    // the first mapping of each, which keeps the inside port
    assert_eq!(received(&observer).source, addr(A_SIDE.predicted));
    assert_eq!(received(&observer).source, addr(B_SIDE.predicted));
    punch.delay_hosts(10 * MILLISECOND);
    punch.delay_gateways(5 * MILLISECOND);
    socket_a
        .send_to(b"from a", addr(B_SIDE.predicted))
        .expect("sent");
    socket_b
        .send_to(b"from b", addr(A_SIDE.predicted))
        .expect("sent");
    advance(30 * MILLISECOND).await;
    Punched {
        a_to_b: outcomes(lab, A_SIDE.inside, B_SIDE.predicted),
        b_to_a: outcomes(lab, B_SIDE.inside, A_SIDE.predicted),
        at_a: socket_a.try_recv_from().expect("bound"),
        at_b: socket_b.try_recv_from().expect("bound"),
    }
}

/// What the other end sees as the source of a datagram of the end `side`,
/// which has the NAT `end`, to the other end's predicted address (RFC 4787
/// section 4.1): the mapping of the datagram to the observer when the NAT
/// maps independently of the destination, and a new one when it does not,
/// because the destination is not the observer.
fn source_seen(end: End, side: &Side) -> &'static str {
    match end.mapping {
        MappingBehavior::EndpointIndependent => side.predicted,
        MappingBehavior::AddressDependent | MappingBehavior::AddressAndPortDependent => {
            side.second_mapping
        }
    }
}

/// Whether the NAT `to` of one end lets in the datagram of the other end,
/// whose NAT is `from` and whose side is `from_side` (RFC 4787 section 5). It
/// comes to the predicted port of `to`, which is the mapping that the
/// datagram to the observer made. That mapping holds the permit for the other end's predicted address,
/// to which `to` also sent, only if the NAT maps independently of the
/// destination, so that this datagram used the same mapping.
fn lets_in(to: End, from: End, from_side: &Side) -> bool {
    let mut sent_to = vec![addr(OBSERVER)];
    if to.mapping == MappingBehavior::EndpointIndependent {
        sent_to.push(addr(from_side.predicted));
    }
    let source = addr(source_seen(from, from_side));
    match to.filtering {
        FilteringBehavior::EndpointIndependent => true,
        FilteringBehavior::AddressDependent => sent_to.iter().any(|sent| sent.ip() == source.ip()),
        FilteringBehavior::AddressAndPortDependent => sent_to.contains(&source),
    }
}

fn ends() -> Vec<End> {
    MAPPINGS
        .into_iter()
        .flat_map(|mapping| {
            FILTERINGS
                .into_iter()
                .map(move |filtering| End { mapping, filtering })
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn each_mapping_against_each_filtering_decides_what_a_punch_to_the_predicted_address_gets() {
    for a in ends() {
        for b in ends() {
            let punched = punched(a, b).await;
            let label = format!("{a:?} against {b:?}");
            for (outcomes, datagram, from, from_side, to, to_side) in [
                (&punched.a_to_b, &punched.at_b, a, &A_SIDE, b, &B_SIDE),
                (&punched.b_to_a, &punched.at_a, b, &B_SIDE, a, &A_SIDE),
            ] {
                let source = source_seen(from, from_side);
                if lets_in(to, from, from_side) {
                    assert_eq!(outcomes, &[delivered(source, to_side.inside)], "{label}");
                    assert_eq!(
                        datagram.as_ref().map(|datagram| datagram.source),
                        Some(addr(source)),
                        "{label}"
                    );
                } else {
                    assert_eq!(outcomes, &[dropped(DropCause::Filtered)], "{label}");
                    assert_eq!(datagram, &None, "{label}");
                }
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn some_pairs_of_nats_punch_through_and_others_do_not() {
    use FilteringBehavior::{
        AddressAndPortDependent as Port, AddressDependent as Address, EndpointIndependent as Any,
    };
    use MappingBehavior::{
        AddressAndPortDependent as PerPort, AddressDependent as PerAddress,
        EndpointIndependent as Same,
    };
    let end = |mapping, filtering| End { mapping, filtering };
    // (A, B, what A's datagram gets at B, what B's gets at A): the source
    // seen by the receiver when it is let in
    let cases = [
        // the same mapping and a permit for the address and port that the
        // other predicts: both ways in
        (
            end(Same, Port),
            end(Same, Port),
            Some("203.0.113.1:40000"),
            Some("198.51.100.1:40000"),
        ),
        // a mapping for each destination: the datagram has another port than
        // predicted, and a filtering by address and port refuses it; the
        // other way, the filtering by nothing lets it in
        (
            end(PerPort, Any),
            end(Same, Port),
            None,
            Some("198.51.100.1:40000"),
        ),
        // filtering by address lets in a datagram from the address that
        // the end sent to, whatever its port: B's datagram comes from
        // another port than predicted and gets in at A; A's finds no permit
        // at B, whose mapping for the observer's address holds only that
        // address
        (
            end(Same, Address),
            end(PerAddress, Address),
            None,
            Some("198.51.100.1:1024"),
        ),
        // both for each destination and each by address and port: neither
        // datagram finds a permit, as at two symmetric NATs
        (end(PerPort, Port), end(PerPort, Port), None, None),
    ];
    for (a, b, to_b, to_a) in cases {
        let punched = punched(a, b).await;
        let label = format!("{a:?} against {b:?}");
        let sources = [
            (&punched.at_b, to_b, &punched.a_to_b, B_SIDE.inside),
            (&punched.at_a, to_a, &punched.b_to_a, A_SIDE.inside),
        ];
        for (datagram, source, outcomes, inside) in sources {
            match source {
                Some(source) => {
                    assert_eq!(outcomes, &[delivered(source, inside)], "{label}");
                    assert_eq!(
                        datagram.as_ref().map(|datagram| datagram.source),
                        Some(addr(source)),
                        "{label}"
                    );
                }
                None => {
                    assert_eq!(outcomes, &[dropped(DropCause::Filtered)], "{label}");
                    assert_eq!(datagram, &None, "{label}");
                }
            }
        }
    }
}
