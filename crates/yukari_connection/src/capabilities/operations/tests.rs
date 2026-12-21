use super::connect_beside;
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
