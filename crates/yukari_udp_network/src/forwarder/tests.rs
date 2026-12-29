use std::{collections::VecDeque, error::Error as _};

use super::*;

fn address(port: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 1], port))
}

fn token() -> RegistrationToken {
    RegistrationToken::new("secret").expect("valid token")
}

fn registration() -> Vec<u8> {
    token().registration_datagram()
}

const WRONG_REGISTRATION: &[u8] = b"yukari-forwarder-registration:guess";

fn from_entity(to: Option<SocketAddr>) -> Disposition {
    Disposition::FromEntity { to }
}

fn from_client(to: Option<SocketAddr>, new_client: bool) -> Disposition {
    Disposition::FromClient { to, new_client }
}

/// A forwarder whose entity is at port 1 and whose client is at port 2.
fn joined() -> Forwarder {
    let mut forwarder = Forwarder::new(token());
    forwarder.receive(address(1), &registration());
    forwarder.receive(address(2), b"hello");
    forwarder
}

#[test]
fn a_datagram_with_no_other_side_is_dropped_but_names_the_client() {
    let mut forwarder = Forwarder::new(token());
    assert_eq!(
        forwarder.receive(address(2), b"early"),
        from_client(None, true)
    );
    assert_eq!(
        forwarder.receive(address(1), &registration()),
        Disposition::Registered
    );
    assert_eq!(
        forwarder.receive(address(1), b"reply"),
        from_entity(Some(address(2)))
    );
}

#[test]
fn the_two_sides_reach_each_other() {
    let mut forwarder = joined();
    assert_eq!(
        forwarder.receive(address(2), b"up"),
        from_client(Some(address(1)), false)
    );
    assert_eq!(
        forwarder.receive(address(1), b"down"),
        from_entity(Some(address(2)))
    );
}

#[test]
fn another_source_takes_over_as_the_client() {
    let mut forwarder = joined();
    assert_eq!(
        forwarder.receive(address(3), b"up"),
        from_client(Some(address(1)), true)
    );
    assert_eq!(
        forwarder.receive(address(1), b"down"),
        from_entity(Some(address(3)))
    );
}

#[test]
fn a_later_registration_replaces_the_entity() {
    let mut forwarder = joined();
    forwarder.receive(address(3), &registration());
    assert_eq!(
        forwarder.receive(address(2), b"up"),
        from_client(Some(address(3)), false)
    );
    // The replaced entity is now a source like any other.
    assert_eq!(
        forwarder.receive(address(1), b"late"),
        from_client(Some(address(3)), true)
    );
}

#[test]
fn a_wrong_token_changes_neither_side() {
    let mut forwarder = joined();
    for port in [1, 2, 3] {
        assert_eq!(
            forwarder.receive(address(port), WRONG_REGISTRATION),
            Disposition::RegistrationRejected
        );
    }
    assert_eq!(
        forwarder.receive(address(2), b"up"),
        from_client(Some(address(1)), false)
    );
    assert_eq!(
        forwarder.receive(address(1), b"down"),
        from_entity(Some(address(2)))
    );
}

#[test]
fn a_client_that_registers_stops_being_the_client() {
    let mut forwarder = joined();
    forwarder.receive(address(2), &registration());
    // Nothing is sent back to where it came from.
    assert_eq!(forwarder.receive(address(2), b"down"), from_entity(None));
    assert_eq!(
        forwarder.receive(address(1), b"up"),
        from_client(Some(address(2)), true)
    );
}

#[test]
fn registering_again_keeps_the_client() {
    let mut forwarder = joined();
    forwarder.receive(address(1), &registration());
    assert_eq!(
        forwarder.receive(address(1), b"down"),
        from_entity(Some(address(2)))
    );
}

type Received = io::Result<(Vec<u8>, SocketAddr)>;

/// Plays back what to receive and how each send ends, and fails for good once
/// there is nothing left to receive.
#[derive(Default)]
struct Script {
    received: VecDeque<Received>,
    send_errors: VecDeque<Option<io::ErrorKind>>,
    sent: Vec<(Vec<u8>, SocketAddr)>,
}

impl DatagramSocket for &mut Script {
    fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (datagram, source) = self
            .received
            .pop_front()
            .unwrap_or_else(|| Err(io::ErrorKind::NotConnected.into()))?;
        buffer[..datagram.len()].copy_from_slice(&datagram);
        Ok((datagram.len(), source))
    }

    fn send_to(&mut self, datagram: &[u8], to: SocketAddr) -> io::Result<usize> {
        match self.send_errors.pop_front().flatten() {
            Some(kind) => Err(kind.into()),
            None => {
                self.sent.push((datagram.to_vec(), to));
                Ok(datagram.len())
            }
        }
    }
}

#[test]
fn the_run_outlives_interrupts_resets_and_failed_sends() {
    let mut script = Script {
        received: VecDeque::from([
            Ok((registration(), address(1))),
            Err(io::ErrorKind::Interrupted.into()),
            Ok((b"lost".to_vec(), address(2))),
            Ok((b"retried".to_vec(), address(2))),
            // A previous destination closed its port after we sent to it.
            Err(io::ErrorKind::ConnectionReset.into()),
            Ok((WRONG_REGISTRATION.to_vec(), address(3))),
            Ok((b"down".to_vec(), address(1))),
        ]),
        send_errors: VecDeque::from([
            Some(io::ErrorKind::HostUnreachable),
            Some(io::ErrorKind::Interrupted),
        ]),
        sent: Vec::new(),
    };
    let mut failed = Vec::new();
    let Err(error) = Forwarder::new(token()).run_on(&mut script, |event| {
        if let Event::SendFailed { to, error } = event {
            failed.push((to, error.kind()));
        }
    });
    let source = error.source().and_then(|e| e.downcast_ref::<io::Error>());
    assert_eq!(
        source.map(io::Error::kind),
        Some(io::ErrorKind::NotConnected)
    );
    assert_eq!(failed, [(address(1), io::ErrorKind::HostUnreachable)]);
    assert_eq!(
        script.sent,
        [
            (b"retried".to_vec(), address(1)),
            (b"down".to_vec(), address(2)),
        ]
    );
}
