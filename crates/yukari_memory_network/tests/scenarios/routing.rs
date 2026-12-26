//! Where datagrams go in the public network.

use yukari_memory_network::{DatagramOutcome, DropCause, IpVersion};

use crate::{common::*, scenarios::steps::*};

#[tokio::test(start_paused = true)]
async fn hosts_in_the_public_network_reach_each_other_directly() {
    let lab = Lab::new(1);
    let a = lab.socket(lab.internet, "198.51.100.1:1000");
    let b = lab.socket(lab.internet, "198.51.100.2:1000");
    a.send_to(b"x", b.local_addr()).expect("sent");
    assert_eq!(received(&b).source, a.local_addr());
    let fate = lab.net.fates()[0];
    assert_eq!(fate.source, a.local_addr());
    assert_eq!(fate.destination, b.local_addr());
    assert_eq!(fate.sent_at, std::time::Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn an_address_that_no_host_has_has_no_route() {
    let lab = Lab::new(1);
    let a = lab.socket(lab.internet, "198.51.100.1:1000");
    a.send_to(b"x", addr("198.51.100.77:1000")).expect("sent");
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::NoRoute)
    );
}

#[tokio::test(start_paused = true)]
async fn a_port_nothing_listens_at_has_no_route() {
    let lab = Lab::new(1);
    let a = lab.socket(lab.internet, "198.51.100.1:1000");
    let _b = lab.socket(lab.internet, "198.51.100.2:1000");
    a.send_to(b"x", addr("198.51.100.2:2000")).expect("sent");
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::NoRoute)
    );
}

#[tokio::test(start_paused = true)]
async fn port_zero_binds_a_free_port_and_a_dropped_socket_frees_it() {
    let lab = Lab::new(1);
    let host = lab.host(lab.internet, "198.51.100.1");
    let first = lab.bind(host, lab.internet, "198.51.100.1:0");
    let second = lab.bind(host, lab.internet, "198.51.100.1:0");
    assert_eq!(first.local_addr(), addr("198.51.100.1:49152"));
    assert_eq!(second.local_addr(), addr("198.51.100.1:49153"));
    drop(first);
    let third = lab.bind(host, lab.internet, "198.51.100.1:0");
    assert_eq!(third.local_addr(), addr("198.51.100.1:49152"));
}

#[tokio::test(start_paused = true)]
async fn datagrams_are_received_in_the_order_they_are_due() {
    let lab = Lab::new(1);
    let a = lab.socket(lab.internet, "198.51.100.1:1000");
    let b = lab.socket(lab.internet, "198.51.100.2:1000");
    for round in 0..3_u8 {
        a.send_to(&[round], b.local_addr()).expect("sent");
    }
    let order: Vec<u8> = (0..3).map(|_| received(&b).payload[0]).collect();
    assert_eq!(order, [0, 1, 2]);
}

#[tokio::test(start_paused = true)]
async fn ipv6_flowinfo_is_recorded_but_does_not_select_the_listener() {
    let lab = Lab::new(1);
    let realm = lab.net.add_realm(IpVersion::V6);
    let sender = lab.socket(realm, "[2001:db8::1]:1000");
    let listener = lab.socket(realm, "[2001:db8::2]:1000");
    for flowinfo in [0, 42] {
        let destination = with_flowinfo(listener.local_addr(), flowinfo);
        sender.send_to(b"x", destination).expect("sent");
        assert_eq!(received(&listener).payload, &b"x"[..]);
        let fate = *lab.net.fates().last().expect("a fate");
        assert_eq!(fate.destination, destination);
        assert_eq!(
            fate.outcome,
            DatagramOutcome::Delivered {
                source_seen: sender.local_addr(),
                destination_seen: destination,
            }
        );
    }
}

#[tokio::test(start_paused = true)]
async fn ipv6_scope_id_still_distinguishes_listeners() {
    let lab = Lab::new(1);
    let realm = lab.net.add_realm(IpVersion::V6);
    let sender = lab.socket(realm, "[fe80::1]:1000");
    let listener = lab.socket(realm, "[fe80::2]:1000");
    let scoped = addr("[fe80::2%3]:1000");
    sender
        .send_to(b"x", with_flowinfo(scoped, 42))
        .expect("sent");
    assert_silent(&listener);
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::NoRoute)
    );
}
