//! What the network refuses to be told.

use yukari_memory_network::{
    AddGatewayError, AddHostAddressError, BindError, FilteringBehavior, GatewayBehavior,
    GatewayBehaviorError, GatewayId, Hairpinning, HostId, IpVersion, MappingBehavior,
    PortAssignment, RealmAddress, RealmId, SetGatewayBehaviorError, Translation,
    UnknownGatewayError,
};

use crate::{common::*, scenarios::steps::*};

fn is<T>(result: Result<T, AddGatewayError>, matches: impl FnOnce(&AddGatewayError) -> bool) {
    match result {
        Ok(_) => panic!("the gateway was made"),
        Err(error) => assert!(matches(&error), "{error:?}"),
    }
}

/// The address `ip` in the public realm.
fn at(lab: &Lab, ip_text: &str) -> RealmAddress {
    RealmAddress {
        realm: lab.internet,
        ip: ip(ip_text),
    }
}

#[tokio::test(start_paused = true)]
async fn a_gateway_needs_two_realms_of_one_version_and_a_free_external_address() {
    let lab = Lab::new(1);
    let v6 = lab.net.add_realm(IpVersion::V6);
    let inside = lab.net.add_realm(IpVersion::V4);
    let add = |inner, outer, external: &str| {
        lab.net
            .add_gateway(inner, outer, ip(external), home_router())
    };
    is(add(unknown_realm(), lab.internet, "203.0.113.7"), |e| {
        matches!(e, AddGatewayError::UnknownInnerRealm { .. })
    });
    is(add(inside, unknown_realm(), "203.0.113.7"), |e| {
        matches!(e, AddGatewayError::UnknownOuterRealm { .. })
    });
    is(add(lab.internet, lab.internet, "203.0.113.7"), |e| {
        matches!(e, AddGatewayError::SameRealm { .. })
    });
    is(add(v6, lab.internet, "203.0.113.7"), |e| {
        matches!(e, AddGatewayError::RealmVersionMismatch { .. })
    });
    is(add(inside, lab.internet, "2001:db8::1"), |e| {
        matches!(e, AddGatewayError::ExternalAddressVersionMismatch { .. })
    });
    add(inside, lab.internet, "203.0.113.7").expect("a gateway");
    let another = lab.net.add_realm(IpVersion::V4);
    is(add(another, lab.internet, "203.0.113.7"), |e| {
        matches!(e, AddGatewayError::ExternalAddressInUse { .. })
    });
    is(add(inside, lab.internet, "203.0.113.8"), |e| {
        matches!(e, AddGatewayError::InnerAlreadyBehindGateway { .. })
    });
    is(add(lab.internet, inside, "10.0.0.1"), |e| {
        matches!(e, AddGatewayError::WouldCreateLoop { .. })
    });
}

/// An id that the network under test never gave: the sixth of a network
/// that made six.
fn unknown_realm() -> RealmId {
    let other = Lab::new(0);
    (0..5)
        .map(|_| other.net.add_realm(IpVersion::V4))
        .collect::<Vec<_>>()
        .pop()
        .expect("a realm")
}

fn unknown_host() -> HostId {
    let other = Lab::new(0);
    (0..5)
        .map(|_| other.net.add_host())
        .collect::<Vec<_>>()
        .pop()
        .expect("a host")
}

fn unknown_gateway() -> GatewayId {
    let other = Lab::new(0);
    let mut last = None;
    for index in 0..5 {
        let (gateway, _) = other.nat_behind(
            other.internet,
            &format!("203.0.113.{}", index + 1),
            home_router(),
        );
        last = Some(gateway);
    }
    last.expect("a gateway")
}

#[tokio::test(start_paused = true)]
async fn a_gateway_cannot_have_a_behavior_it_cannot_have() {
    let lab = Lab::new(1);
    let v6 = lab.net.add_realm(IpVersion::V6);
    let inside = lab.net.add_realm(IpVersion::V6);
    let nat44 = GatewayBehavior {
        translation: Translation::Nat44 {
            mapping: MappingBehavior::EndpointIndependent,
            port_assignment: PortAssignment::Preserving,
            hairpinning: Hairpinning::Supported,
        },
        ..firewall(FilteringBehavior::EndpointIndependent)
    };
    is(
        lab.net.add_gateway(inside, v6, ip("2001:db8::1"), nat44),
        |e| {
            matches!(
                e,
                AddGatewayError::InvalidBehavior {
                    source: GatewayBehaviorError::Nat44OnIpv6
                }
            )
        },
    );
    let no_mapping = GatewayBehavior {
        mapping_timeout: std::time::Duration::ZERO,
        ..firewall(FilteringBehavior::EndpointIndependent)
    };
    is(
        lab.net
            .add_gateway(inside, v6, ip("2001:db8::1"), no_mapping),
        |e| {
            matches!(
                e,
                AddGatewayError::InvalidBehavior {
                    source: GatewayBehaviorError::ZeroMappingTimeout
                }
            )
        },
    );
    let no_filtering = GatewayBehavior {
        filtering_timeout: std::time::Duration::ZERO,
        ..firewall(FilteringBehavior::EndpointIndependent)
    };
    is(
        lab.net
            .add_gateway(inside, v6, ip("2001:db8::1"), no_filtering),
        |e| {
            matches!(
                e,
                AddGatewayError::InvalidBehavior {
                    source: GatewayBehaviorError::ZeroFilteringTimeout
                }
            )
        },
    );
    let gateway = lab
        .net
        .add_gateway(
            inside,
            v6,
            ip("2001:db8::1"),
            firewall(FilteringBehavior::EndpointIndependent),
        )
        .expect("a firewall");
    assert!(matches!(
        lab.net.set_gateway_behavior(gateway, nat44),
        Err(SetGatewayBehaviorError::InvalidBehavior {
            source: GatewayBehaviorError::Nat44OnIpv6
        })
    ));
}

#[tokio::test(start_paused = true)]
async fn an_address_of_a_host_belongs_to_one_version_and_one_owner() {
    let lab = Lab::new(1);
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let host = lab.net.add_host();
    let in_realm = |realm, text: &str| RealmAddress {
        realm,
        ip: ip(text),
    };
    assert!(matches!(
        lab.net
            .add_host_address(host, in_realm(lab.internet, "2001:db8::1")),
        Err(AddHostAddressError::AddressVersionMismatch { .. })
    ));
    assert!(
        matches!(
            lab.net
                .add_host_address(host, in_realm(lab.internet, "203.0.113.7")),
            Err(AddHostAddressError::AddressInUse { .. })
        ),
        "the gateway has it"
    );
    lab.net
        .add_host_address(host, in_realm(home, "192.168.1.10"))
        .expect("an address");
    let other = lab.net.add_host();
    assert!(matches!(
        lab.net
            .add_host_address(other, in_realm(home, "192.168.1.10")),
        Err(AddHostAddressError::AddressInUse { .. })
    ));
    lab.net
        .add_host_address(other, in_realm(lab.internet, "192.168.1.10"))
        .expect("the same address in another realm");
}

#[tokio::test(start_paused = true)]
async fn things_the_network_does_not_have_are_refused() {
    let lab = Lab::new(1);
    let address = RealmAddress {
        realm: lab.internet,
        ip: ip("198.51.100.1"),
    };
    assert!(matches!(
        lab.net.add_host_address(unknown_host(), address),
        Err(AddHostAddressError::UnknownHost { .. })
    ));
    let host = lab.net.add_host();
    assert!(matches!(
        lab.net.add_host_address(
            host,
            RealmAddress {
                realm: unknown_realm(),
                ..address
            }
        ),
        Err(AddHostAddressError::UnknownRealm { .. })
    ));
    assert!(matches!(
        lab.net.bind(unknown_host(), at(&lab, "198.51.100.1"), 1),
        Err(BindError::UnknownHost { .. })
    ));
    let gateway = unknown_gateway();
    assert_eq!(
        lab.net.restart_gateway(gateway),
        Err(UnknownGatewayError { gateway })
    );
    assert!(matches!(
        lab.net.set_gateway_behavior(gateway, home_router()),
        Err(SetGatewayBehaviorError::UnknownGateway { .. })
    ));
}

#[tokio::test(start_paused = true)]
async fn a_socket_binds_to_an_address_of_its_host_and_a_free_port() {
    let lab = Lab::new(1);
    let host = lab.host(lab.internet, "198.51.100.1");
    let local = addr("198.51.100.1:1000");
    let first = lab.bind(host, lab.internet, "198.51.100.1:1000");
    assert!(matches!(
        lab.net.bind(host, at(&lab, "198.51.100.1"), 1000),
        Err(BindError::PortInUse { local: in_use }) if in_use == local
    ));
    assert!(matches!(
        lab.net.bind(host, at(&lab, "198.51.100.2"), 1000),
        Err(BindError::AddressNotOfHost { .. })
    ));
    drop(first);
    let _rebound = lab
        .net
        .bind(host, at(&lab, "198.51.100.1"), 1000)
        .expect("free again");
}
