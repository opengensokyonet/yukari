//! Hairpinning: a datagram to the gateway's own external address (RFC 4787
//! section 6).

use yukari_memory_network::{
    DatagramOutcome, DropCause, FilteringBehavior, GatewayBehavior, Hairpinning, MappingBehavior,
    PortAssignment, Translation,
};

use crate::{common::*, scenarios::steps::*};

fn nat_hairpinning(hairpinning: Hairpinning) -> GatewayBehavior {
    GatewayBehavior {
        translation: Translation::Nat44 {
            mapping: MappingBehavior::EndpointIndependent,
            port_assignment: PortAssignment::Sequential,
            hairpinning,
        },
        ..nat(
            MappingBehavior::EndpointIndependent,
            FilteringBehavior::EndpointIndependent,
            PortAssignment::Sequential,
        )
    }
}

struct Pair {
    lab: Lab,
    first: TestSocket,
    second: TestSocket,
    /// The external address of the second.
    second_external: std::net::SocketAddr,
}

/// Two sockets behind one NAT; the second has a mapping, which a server saw.
fn pair(hairpinning: Hairpinning) -> Pair {
    let lab = Lab::new(1);
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", nat_hairpinning(hairpinning));
    let server = lab.socket(lab.internet, "198.51.100.1:1000");
    let first = lab.socket(home, "192.168.1.10:40000");
    let second = lab.socket(home, "192.168.1.11:40000");
    second.send_to(b"out", server.local_addr()).expect("sent");
    let second_external = received(&server).source;
    Pair {
        lab,
        first,
        second,
        second_external,
    }
}

#[tokio::test(start_paused = true)]
async fn a_hairpinning_gateway_loops_the_datagram_back_with_the_senders_external_source() {
    let Pair {
        lab,
        first,
        second,
        second_external,
    } = pair(Hairpinning::Supported);
    assert_eq!(second_external, addr("203.0.113.7:1024"));
    first.send_to(b"hairpin", second_external).expect("sent");
    let datagram = received(&second);
    assert_eq!(datagram.payload, &b"hairpin"[..]);
    assert_eq!(
        datagram.source,
        addr("203.0.113.7:1025"),
        "not 192.168.1.10"
    );
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Delivered {
            source_seen: addr("203.0.113.7:1025"),
            destination_seen: addr("192.168.1.11:40000"),
        }
    );
}

#[tokio::test(start_paused = true)]
async fn a_gateway_without_hairpinning_drops_the_datagram() {
    let Pair {
        lab,
        first,
        second,
        second_external,
    } = pair(Hairpinning::Unsupported);
    first.send_to(b"hairpin", second_external).expect("sent");
    assert_silent(&second);
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::HairpinUnsupported)
    );
}

#[tokio::test(start_paused = true)]
async fn the_reply_to_a_hairpinned_datagram_hairpins_too() {
    let Pair {
        first,
        second,
        second_external,
        ..
    } = pair(Hairpinning::Supported);
    first.send_to(b"ping", second_external).expect("sent");
    let source = received(&second).source;
    second.send_to(b"pong", source).expect("sent");
    let reply = received(&first);
    assert_eq!(reply.payload, &b"pong"[..]);
    assert_eq!(reply.source, second_external);
}
