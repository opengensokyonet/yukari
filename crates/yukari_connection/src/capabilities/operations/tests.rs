use super::{BeginPairAndProbeError, connect_beside, validate_client_source};
use core::net::SocketAddr;
use nitori_hetero::sum::Sum2;

#[test]
fn an_address_that_only_fits_another_peer_kind_starts_no_attempt() {
    let current = Sum2::<u8, SocketAddr>::V0(7);
    let address = "198.51.100.1:443".parse().unwrap();
    let attempt = connect_beside(&current, address, |_| -> Option<core::future::Ready<()>> {
        panic!("the active peer cannot take a socket address")
    });
    assert!(attempt.is_none());
}

#[test]
fn repeated_socket_address_types_keep_the_active_peer_kind() {
    let current = Sum2::<SocketAddr, SocketAddr>::V1("192.0.2.1:443".parse().unwrap());
    let address = "198.51.100.1:443".parse().unwrap();
    let attempt = connect_beside(&current, address, |peer| {
        assert_eq!(peer, Sum2::V1(address));
        Some(core::future::ready(()))
    });
    assert!(attempt.is_some());
}

#[test]
fn submissions_match_the_source_binding_local_end_and_peer_alternative() {
    use sakuya_link::{BindingId, LinkId};

    struct TestLink;
    type Peer = Sum2<SocketAddr, SocketAddr>;
    let binding = BindingId::new();
    let local = "192.0.2.1:5000".parse::<SocketAddr>().unwrap();
    let address = "198.51.100.2:443".parse::<SocketAddr>().unwrap();
    let peer = Peer::V1("198.51.100.1:443".parse().unwrap());
    let source = LinkId::new::<TestLink>(local, peer, &binding);
    let check = |end, peer, id: &BindingId| {
        let submitted = LinkId::new::<TestLink>(end, peer, id);
        validate_client_source::<_, _, !>([&source].into_iter(), &submitted, address)
    };
    let other = BindingId::new();
    for (end, target, binding) in [
        (local, Peer::V0(address), &binding),
        (local, peer, &binding),
        (local, Peer::V1(address), &other),
        (
            "192.0.2.1:5001".parse().unwrap(),
            Peer::V1(address),
            &binding,
        ),
    ] {
        assert!(matches!(
            check(end, target, binding),
            Err(BeginPairAndProbeError::LinkSourceMismatch)
        ));
    }
    check(local, Peer::V1(address), &binding).unwrap();

    let opaque = LinkId::new::<TestLink>(local, Sum2::<u8, SocketAddr>::V0(7), &binding);
    let socket = LinkId::new::<TestLink>(local, Sum2::V1(address), &binding);
    assert!(matches!(
        validate_client_source::<_, _, !>([&opaque].into_iter(), &socket, address),
        Err(BeginPairAndProbeError::LinkSourceMismatch)
    ));

    let other_family = "[2001:db8::1]:443".parse().unwrap();
    let v6 = LinkId::new::<TestLink>(local, Peer::V1(other_family), &binding);
    assert!(matches!(
        validate_client_source::<_, _, !>([&source].into_iter(), &v6, other_family),
        Err(BeginPairAndProbeError::LinkSourceMismatch)
    ));
}
