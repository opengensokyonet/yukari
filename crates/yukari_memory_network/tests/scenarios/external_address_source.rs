//! What a socket's external address is toward an observer, and when it
//! changes.

use std::{
    future::Future,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Wake, Waker},
    time::Duration,
};

use nitori_clock_tokio::TokioClock;
use tokio::time::Instant;
use yukari_address::{ExternalAddressChange, ExternalAddressSource};
use yukari_memory_network::{
    AddressRemovedError, AddressVersionMismatchError, BindingEndedError, DatagramOutcome,
    DropCause, ExternalAddressError, ExternalAddressWatchError, FilteringBehavior, GatewayBehavior,
    IpVersion, MappingBehavior, PortAssignment, RealmAddress, SocketExternalAddressSource,
};

use crate::{common::*, scenarios::steps::*};

type Change = ExternalAddressChange<TestLink>;

fn observed(local: &str, external: &str) -> Change {
    ExternalAddressChange::Observed {
        local: addr(local),
        external: addr(external),
    }
}

fn lost(local: &str) -> Change {
    ExternalAddressChange::Lost { local: addr(local) }
}

/// The next change, which must come.
async fn next(source: &mut SocketExternalAddressSource<TokioClock>) -> Change {
    source.next_change().await.expect("the source goes on")
}

struct Setup {
    lab: Lab,
    gateway: yukari_memory_network::GatewayId,
    client: BoundLinkBinding,
    server: BoundLinkBinding,
}

/// A client behind a NAT with the given behavior and a server on the public
/// network.
fn setup(behavior: GatewayBehavior) -> Setup {
    let lab = Lab::new(1);
    let (gateway, home) = lab.nat_behind(lab.internet, "203.0.113.7", behavior);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let client = link_binding(&lab, home, "192.168.1.10:40000");
    Setup {
        lab,
        gateway,
        client,
        server,
    }
}

fn renumbering() -> GatewayBehavior {
    nat(
        MappingBehavior::EndpointIndependent,
        FilteringBehavior::AddressAndPortDependent,
        PortAssignment::Sequential,
    )
}

/// The client's socket sends a datagram to the server, as a link does.
async fn client_sends(setup: &Setup) {
    let link = setup
        .client
        .connect(setup.server.local)
        .await
        .expect("a link");
    send_on(&link, b"x").await;
}

#[tokio::test(start_paused = true)]
async fn nothing_is_reported_before_the_socket_sends() {
    let setup = setup(home_router());
    let mut source = setup
        .client
        .external_address_source(setup.server.local)
        .expect("a source");
    assert!(stays_pending(source.next_change()).await);
    assert!(
        setup.lab.net.fates().is_empty(),
        "it sent nothing and made no mapping"
    );
    assert!(stays_pending(source.next_change()).await);
}

#[tokio::test(start_paused = true)]
async fn the_mapping_a_send_makes_is_observed_as_the_source_the_observer_sees() {
    let setup = setup(home_router());
    let mut source = setup
        .client
        .external_address_source(setup.server.local)
        .expect("a source");
    assert_eq!(source.observer(), setup.server.local);
    client_sends(&setup).await;
    let change = next(&mut source).await;
    let at_server = accepted(&setup.server);
    assert_eq!(
        change,
        ExternalAddressChange::Observed {
            local: addr("192.168.1.10:40000"),
            external: at_server.id().peer
        }
    );
    assert_eq!(at_server.id().peer, addr("203.0.113.7:40000"));
}

#[tokio::test(start_paused = true)]
async fn a_waiting_source_wakes_when_the_socket_sends() {
    let setup = setup(home_router());
    let mut source = setup
        .client
        .external_address_source(setup.server.local)
        .expect("a source");
    let (change, ()) = tokio::join!(next(&mut source), async {
        tokio::task::yield_now().await;
        client_sends(&setup).await;
    });
    assert_eq!(change, observed("192.168.1.10:40000", "203.0.113.7:40000"));
}

#[tokio::test(start_paused = true)]
async fn an_address_seen_again_is_not_reported_again() {
    let setup = setup(home_router());
    let mut source = setup
        .client
        .external_address_source(setup.server.local)
        .expect("a source");
    client_sends(&setup).await;
    next(&mut source).await;
    client_sends(&setup).await;
    assert!(stays_pending(source.next_change()).await);
}

#[tokio::test(start_paused = true)]
async fn a_mapping_that_expires_is_lost_when_it_has_been_idle_for_its_timeout() {
    let setup = setup(home_router());
    let mut source = setup
        .client
        .external_address_source(setup.server.local)
        .expect("a source");
    client_sends(&setup).await;
    let sent_at = Instant::now();
    next(&mut source).await;
    // the source only looks: it keeps nothing alive
    assert_eq!(next(&mut source).await, lost("192.168.1.10:40000"));
    assert_eq!(sent_at.elapsed(), TIMEOUT);
    assert!(stays_pending(source.next_change()).await, "lost once");
}

#[tokio::test(start_paused = true)]
async fn sending_again_pushes_the_expiry_back() {
    let setup = setup(home_router());
    let mut source = setup
        .client
        .external_address_source(setup.server.local)
        .expect("a source");
    client_sends(&setup).await;
    let first_sent = Instant::now();
    next(&mut source).await;
    let waiting = Duration::from_secs(40);
    let (lost_change, ()) = tokio::join!(next(&mut source), async {
        tokio::time::sleep(waiting).await;
        client_sends(&setup).await;
    });
    assert_eq!(lost_change, lost("192.168.1.10:40000"));
    assert_eq!(first_sent.elapsed(), waiting + TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn a_gateway_that_forgets_its_mappings_makes_the_address_lost() {
    let setup = setup(renumbering());
    let mut source = setup
        .client
        .external_address_source(setup.server.local)
        .expect("a source");
    client_sends(&setup).await;
    assert_eq!(
        next(&mut source).await,
        observed("192.168.1.10:40000", "203.0.113.7:1024")
    );
    setup
        .lab
        .net
        .restart_gateway(setup.gateway)
        .expect("restarted");
    assert_eq!(next(&mut source).await, lost("192.168.1.10:40000"));
    client_sends(&setup).await;
    assert_eq!(
        next(&mut source).await,
        observed("192.168.1.10:40000", "203.0.113.7:1025"),
        "another port: a change"
    );
}

#[tokio::test(start_paused = true)]
async fn a_new_mapping_made_before_the_source_looks_is_a_change_of_address() {
    let setup = setup(renumbering());
    let mut source = setup
        .client
        .external_address_source(setup.server.local)
        .expect("a source");
    client_sends(&setup).await;
    next(&mut source).await;
    setup
        .lab
        .net
        .restart_gateway(setup.gateway)
        .expect("restarted");
    client_sends(&setup).await;
    assert_eq!(
        next(&mut source).await,
        observed("192.168.1.10:40000", "203.0.113.7:1025")
    );
}

#[tokio::test(start_paused = true)]
async fn a_new_mapping_with_the_same_port_is_not_a_change() {
    let setup = setup(home_router());
    let mut source = setup
        .client
        .external_address_source(setup.server.local)
        .expect("a source");
    client_sends(&setup).await;
    next(&mut source).await;
    setup
        .lab
        .net
        .restart_gateway(setup.gateway)
        .expect("restarted");
    client_sends(&setup).await;
    assert!(stays_pending(source.next_change()).await);
}

#[tokio::test(start_paused = true)]
async fn dropping_a_pending_future_after_the_change_loses_no_change() {
    let setup = setup(home_router());
    let mut source = setup
        .client
        .external_address_source(setup.server.local)
        .expect("a source");
    {
        let mut pending = pin!(source.next_change());
        let polled = pending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        assert!(polled.is_pending(), "nothing is held yet");
        // the change comes while the future waits, and the future is
        // dropped without being polled again
        client_sends(&setup).await;
    }
    assert_eq!(
        next(&mut source).await,
        observed("192.168.1.10:40000", "203.0.113.7:40000")
    );
}

#[tokio::test(start_paused = true)]
async fn a_source_that_starts_after_the_mapping_reports_it_at_once() {
    let setup = setup(home_router());
    client_sends(&setup).await;
    let mut source = setup
        .client
        .external_address_source(setup.server.local)
        .expect("a source");
    let change = now_or_never(source.next_change())
        .expect("ready")
        .expect("no error");
    assert_eq!(change, observed("192.168.1.10:40000", "203.0.113.7:40000"));
}

#[tokio::test(start_paused = true)]
async fn the_address_agrees_with_what_real_datagrams_show_through_two_nats() {
    let lab = Lab::new(7);
    let carrier = nat(
        MappingBehavior::AddressAndPortDependent,
        FilteringBehavior::AddressAndPortDependent,
        PortAssignment::Random,
    );
    let (_, carrier_realm) = lab.nat_behind(lab.internet, "203.0.113.7", carrier);
    let (_, home) = lab.nat_behind(carrier_realm, "100.64.0.2", home_router());
    let client = link_binding(&lab, home, "192.168.1.10:40000");
    let first_host = lab.host(lab.internet, "198.51.100.1");
    let servers = [
        lab.bind(first_host, lab.internet, "198.51.100.1:1000")
            .into_bound(),
        lab.bind(first_host, lab.internet, "198.51.100.1:2000")
            .into_bound(),
        link_binding(&lab, lab.internet, "198.51.100.2:1000"),
    ];
    let mut sources: Vec<_> = servers
        .iter()
        .map(|server| {
            client
                .external_address_source(server.local)
                .expect("a source")
        })
        .collect();
    for server in &servers {
        let link = client.connect(server.local).await.expect("a link");
        send_on(&link, b"x").await;
    }
    for (server, source) in servers.iter().zip(&mut sources) {
        let seen = accepted(server).id().peer;
        assert_eq!(
            next(source).await,
            ExternalAddressChange::Observed {
                local: addr("192.168.1.10:40000"),
                external: seen
            },
            "{}",
            server.local
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_observer_in_the_sockets_realm_sees_its_own_address() {
    let lab = Lab::new(1);
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let client = link_binding(&lab, home, "192.168.1.10:40000");
    let neighbor = link_binding(&lab, home, "192.168.1.11:40000");
    let mut source = client
        .external_address_source(neighbor.local)
        .expect("a source");
    assert_eq!(
        next(&mut source).await,
        observed("192.168.1.10:40000", "192.168.1.10:40000")
    );
    assert!(stays_pending(source.next_change()).await);
}

#[tokio::test(start_paused = true)]
async fn a_firewall_pinhole_counts_like_a_mapping() {
    let lab = Lab::new(1);
    let inside = lab.net.add_realm(IpVersion::V4);
    lab.net
        .add_gateway(
            inside,
            lab.internet,
            ip("203.0.113.1"),
            firewall(FilteringBehavior::AddressAndPortDependent),
        )
        .expect("a firewall");
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let client = link_binding(&lab, inside, "192.168.1.10:40000");
    let mut source = client
        .external_address_source(server.local)
        .expect("a source");
    assert!(stays_pending(source.next_change()).await, "no pinhole yet");
    let link = client.connect(server.local).await.expect("a link");
    send_on(&link, b"x").await;
    assert_eq!(
        next(&mut source).await,
        observed("192.168.1.10:40000", "192.168.1.10:40000"),
        "the firewall changes no address"
    );
    assert_eq!(next(&mut source).await, lost("192.168.1.10:40000"));
}

#[tokio::test(start_paused = true)]
async fn a_nat_that_does_not_loop_back_holds_nothing_toward_its_own_address() {
    let lab = Lab::new(1);
    let behavior = GatewayBehavior {
        translation: yukari_memory_network::Translation::Nat44 {
            mapping: MappingBehavior::EndpointIndependent,
            port_assignment: PortAssignment::Preserving,
            hairpinning: yukari_memory_network::Hairpinning::Unsupported,
        },
        ..home_router()
    };
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", behavior);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let client = link_binding(&lab, home, "192.168.1.10:40000");
    let mut toward_server = client
        .external_address_source(server.local)
        .expect("a source");
    let mut toward_gateway = client
        .external_address_source(addr("203.0.113.7:5000"))
        .expect("a source");
    let link = client.connect(server.local).await.expect("a link");
    send_on(&link, b"x").await;
    next(&mut toward_server).await;
    assert!(stays_pending(toward_gateway.next_change()).await);
}

#[tokio::test(start_paused = true)]
async fn an_observer_nowhere_in_the_network_sees_nothing() {
    let setup = setup(home_router());
    let mut source = setup
        .client
        .external_address_source(addr("198.51.100.99:1000"))
        .expect("a source");
    client_sends(&setup).await;
    assert!(stays_pending(source.next_change()).await);
}

#[tokio::test(start_paused = true)]
async fn an_observer_of_another_ip_version_is_refused() {
    let setup = setup(home_router());
    let observer = addr("[2001:db8::1]:1000");
    let refused = setup
        .client
        .external_address_source(observer)
        .err()
        .expect("another version");
    assert_eq!(
        refused,
        ExternalAddressWatchError::ObserverVersionMismatch {
            source: AddressVersionMismatchError {
                address: observer.ip(),
                realm_version: IpVersion::V4
            }
        }
    );
}

#[tokio::test(start_paused = true)]
async fn a_source_of_a_socket_whose_address_was_removed_fails() {
    let lab = Lab::new(1);
    let host = lab.host(lab.internet, "198.51.100.1");
    let client = lab
        .bind(host, lab.internet, "198.51.100.1:1000")
        .into_bound();
    let neighbor = link_binding(&lab, lab.internet, "198.51.100.2:1000");
    let mut source = client
        .external_address_source(neighbor.local)
        .expect("a source");
    assert_eq!(
        next(&mut source).await,
        observed("198.51.100.1:1000", "198.51.100.1:1000")
    );
    lab.net
        .remove_host_address(
            host,
            RealmAddress {
                realm: lab.internet,
                ip: ip("198.51.100.1"),
            },
        )
        .expect("removed");
    let error = ExternalAddressWatchError::BindingEnded {
        source: BindingEndedError::AddressRemoved {
            source: AddressRemovedError,
        },
    };
    assert_eq!(source.next_change().await, Err(error));
    assert_eq!(
        client.external_address_source(neighbor.local).err(),
        Some(error)
    );
}

#[derive(Default)]
struct SourceWake(AtomicBool);

impl Wake for SourceWake {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

#[tokio::test(start_paused = true)]
async fn adding_a_firewall_wakes_a_source_outside_the_observers_realm() {
    let lab = Lab::new(1);
    let inside = lab.net.add_realm(IpVersion::V4);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let observer = lab.socket(inside, "192.168.1.10:40000");
    let mut source = server
        .external_address_source(observer.local_addr())
        .unwrap();
    let mut change = pin!(source.next_change());
    let flag = Arc::new(SourceWake::default());
    let waker = Waker::from(flag.clone());
    assert!(
        change
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert!(!flag.0.load(Ordering::Acquire));

    lab.net
        .add_gateway(
            inside,
            lab.internet,
            ip("203.0.113.1"),
            firewall(FilteringBehavior::AddressAndPortDependent),
        )
        .unwrap();

    assert!(flag.0.load(Ordering::Acquire));
    assert_eq!(
        now_or_never(change),
        Some(Ok(Change::Observed {
            local: server.local,
            external: server.local,
        }))
    );
}

#[tokio::test(start_paused = true)]
async fn ending_wakes_the_source_and_invalidates_even_an_unreported_observation() {
    let lab = Lab::new(1);
    let host = lab.host(lab.internet, "198.51.100.1");
    let client = lab
        .bind(host, lab.internet, "198.51.100.1:1000")
        .into_bound();
    let peer = lab.socket(lab.internet, "198.51.100.2:1000");
    let observer = peer.local_addr();
    let mut reported = client.external_address_source(observer).unwrap();
    let mut unreported = client.external_address_source(observer).unwrap();
    assert_eq!(
        next(&mut reported).await,
        observed("198.51.100.1:1000", "198.51.100.1:1000")
    );

    let mut change = pin!(reported.next_change());
    let flag = Arc::new(SourceWake::default());
    let waker = Waker::from(flag.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(change.as_mut().poll(&mut cx).is_pending());
    assert!(!flag.0.load(Ordering::Acquire));
    client.end();
    assert!(flag.0.load(Ordering::Acquire), "the source was not woken");

    let error = ExternalAddressWatchError::BindingEnded {
        source: BindingEndedError::Requested,
    };
    assert_eq!(now_or_never(change), Some(Err(error)));
    assert_eq!(client.external_address_source(observer).err(), Some(error));

    lab.net
        .remove_host_address(
            host,
            RealmAddress {
                realm: lab.internet,
                ip: client.local.ip(),
            },
        )
        .expect("removed");
    assert_eq!(now_or_never(unreported.next_change()), Some(Err(error)));
    assert_eq!(client.external_address_source(observer).err(), Some(error));
}

#[tokio::test(start_paused = true)]
async fn ending_before_the_first_mapping_terminates_the_waiting_source() {
    let setup = setup(home_router());
    let mut source = setup
        .client
        .external_address_source(setup.server.local)
        .unwrap();
    let mut change = pin!(source.next_change());
    assert!(now_or_never(change.as_mut()).is_none());
    setup.client.end();
    assert_eq!(
        now_or_never(change),
        Some(Err(ExternalAddressWatchError::BindingEnded {
            source: BindingEndedError::Requested,
        }))
    );
}

#[tokio::test(start_paused = true)]
async fn ending_a_binding_leaves_the_gateways_mapping_for_the_reused_address() {
    let lab = Lab::new(1);
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let host = lab.host(home, "192.168.1.10");
    let bind = || lab.bind(host, home, "192.168.1.10:40000").into_bound();
    let client = bind();
    let server = lab.socket(lab.internet, "198.51.100.1:1000");
    let link = client.connect(server.local_addr()).await.unwrap();
    send_on(&link, b"x").await;
    let external = received(&server).source;
    client.end();

    let replacement = bind();
    let mut source = replacement
        .external_address_source(server.local_addr())
        .unwrap();
    assert_eq!(
        now_or_never(source.next_change()),
        Some(Ok(ExternalAddressChange::Observed {
            local: replacement.local,
            external
        }))
    );
}

/// A run with random ports and a client that sends, loses its mappings and
/// sends again: what the source reports.
async fn reports(seed: u64) -> Vec<Change> {
    let lab = Lab::new(seed);
    let behavior = nat(
        MappingBehavior::AddressAndPortDependent,
        FilteringBehavior::AddressAndPortDependent,
        PortAssignment::Random,
    );
    let (gateway, home) = lab.nat_behind(lab.internet, "203.0.113.7", behavior);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let client = link_binding(&lab, home, "192.168.1.10:40000");
    let mut source = client
        .external_address_source(server.local)
        .expect("a source");
    let link = client.connect(server.local).await.expect("a link");
    let mut changes = Vec::new();
    for _ in 0..3 {
        send_on(&link, b"x").await;
        changes.push(next(&mut source).await);
        lab.net.restart_gateway(gateway).expect("restarted");
        changes.push(next(&mut source).await);
    }
    changes
}

#[tokio::test(start_paused = true)]
async fn a_second_run_with_the_same_seed_has_the_same_reports() {
    let first = reports(5).await;
    assert_eq!(first.len(), 6);
    assert_eq!(first, reports(5).await);
    assert_ne!(first, reports(6).await);
}

fn nested_client(lab: &Lab, realms: usize) -> TestSocket {
    let mut realm = lab.internet;
    for depth in 1..realms {
        let external = format!("203.0.113.{depth}");
        realm = lab.nat_behind(realm, &external, home_router()).1;
    }
    lab.socket(realm, "192.168.1.10:40000")
}

#[tokio::test(start_paused = true)]
async fn query_observation_and_delivery_reach_the_32nd_realm() {
    let lab = Lab::new(1);
    let observer = lab.socket(lab.internet, "198.51.100.1:1000");
    let client = nested_client(&lab, 32);
    let peer = observer.local_addr();
    let external = addr("203.0.113.1:40000");
    assert_eq!(client.external_address(peer), Ok(external));

    let client = client.into_bound();
    let mut source = client.external_address_source(peer).expect("a source");
    assert_eq!(
        now_or_never(source.next_change()),
        Some(Ok(ExternalAddressChange::Observed {
            local: client.local,
            external
        }))
    );
    let link = client.connect(peer).await.expect("a link");
    send_on(&link, b"x").await;
    assert_eq!(received(&observer).source, external);
}

#[tokio::test(start_paused = true)]
async fn query_observation_and_delivery_stop_before_the_33rd_realm() {
    let lab = Lab::new(1);
    let observer = lab.socket(lab.internet, "198.51.100.1:1000");
    let client = nested_client(&lab, 33);
    let peer = observer.local_addr();
    assert_eq!(
        client.external_address(peer),
        Err(ExternalAddressError::ObserverUnreachable { observer: peer })
    );

    let client = client.into_bound();
    let mut source = client.external_address_source(peer).expect("a source");
    let link = client.connect(peer).await.expect("a link");
    send_on(&link, b"x").await;
    assert_silent(&observer);
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::NoRoute)
    );
    // Even after the datagram made every mapping, the observer is too far away.
    assert!(now_or_never(source.next_change()).is_none());
}
