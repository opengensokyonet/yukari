//! The forwarder program over loopback UDP.
//!
//! The forwarder takes datagrams from its one socket in turn, and loopback
//! keeps the order they were sent in. So that a datagram was not passed on is
//! shown by sending a later one that is: it must be the next one to arrive.

use std::{
    io::{BufRead, BufReader, Read},
    net::{SocketAddr, UdpSocket},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::Duration,
};

const TOKEN: &str = "correct-horse-battery";
const TOKEN_VARIABLE: &str = "YUKARI_FORWARDER_TOKEN";
const DEADLINE: Duration = Duration::from_secs(10);
/// The largest payload of a UDP datagram over IPv4.
const MAX_IPV4_PAYLOAD: usize = 65_507;

fn program() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_yukari_udp_forwarder"));
    command.env(TOKEN_VARIABLE, TOKEN).stdin(Stdio::null());
    command
}

fn lines(stream: impl Read + Send + 'static) -> Receiver<String> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stream).lines() {
            let Ok(line) = line else { break };
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    receiver
}

struct Forwarder {
    child: Child,
    address: SocketAddr,
    log: Receiver<String>,
}

impl Forwarder {
    fn start() -> Self {
        let mut forwarder = Self::start_with_unread_log();
        forwarder.log = lines(forwarder.child.stderr.take().expect("piped stderr"));
        forwarder
    }

    /// Leaves the log in its pipe, which fills up.
    fn start_with_unread_log() -> Self {
        let child = program()
            .arg("127.0.0.1:0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the forwarder starts");
        // Owned before anything can fail, so that the child never outlives
        // the test.
        let mut forwarder = Self {
            child,
            address: SocketAddr::from(([127, 0, 0, 1], 0)),
            log: mpsc::channel().1,
        };
        let output = lines(forwarder.child.stdout.take().expect("piped stdout"));
        let line = output.recv_timeout(DEADLINE).expect("a listening line");
        forwarder.address = line
            .strip_prefix("listening on ")
            .and_then(|address| address.parse().ok())
            .unwrap_or_else(|| panic!("unexpected first line {line:?}"));
        forwarder
    }

    fn peer(&self) -> Peer {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("a free port");
        socket
            .set_read_timeout(Some(DEADLINE))
            .expect("a read timeout");
        Peer {
            socket,
            forwarder: self.address,
        }
    }

    #[track_caller]
    fn expect_log(&self, expected: &str) {
        let line = self.log.recv_timeout(DEADLINE).expect("a log line");
        assert_eq!(line, expected);
    }
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Peer {
    socket: UdpSocket,
    forwarder: SocketAddr,
}

impl Peer {
    fn address(&self) -> SocketAddr {
        self.socket.local_addr().expect("a bound socket")
    }

    #[track_caller]
    fn send(&self, datagram: &[u8]) {
        let sent = self
            .socket
            .send_to(datagram, self.forwarder)
            .expect("loopback takes the datagram");
        assert_eq!(sent, datagram.len());
    }

    fn register(&self) {
        self.send(format!("yukari-forwarder-registration:{TOKEN}").as_bytes());
    }

    /// The next datagram to arrive, which must come from the forwarder.
    #[track_caller]
    fn receive(&self) -> Vec<u8> {
        let mut buffer = vec![0; 1 << 16];
        let (len, source) = self
            .socket
            .recv_from(&mut buffer)
            .expect("a datagram before the deadline");
        assert_eq!(source, self.forwarder);
        buffer.truncate(len);
        buffer
    }
}

#[test]
fn client_datagrams_are_dropped_until_the_entity_registers() {
    let forwarder = Forwarder::start();
    let (entity, client) = (forwarder.peer(), forwarder.peer());

    client.send(b"too early");
    entity.register();
    client.send(b"after");

    assert_eq!(entity.receive(), b"after");
}

#[test]
fn the_two_sides_exchange_datagrams_unchanged() {
    let forwarder = Forwarder::start();
    let (entity, client) = (forwarder.peer(), forwarder.peer());
    let every_byte: Vec<u8> = (0..=u8::MAX).collect();
    let reversed: Vec<u8> = every_byte.iter().rev().copied().collect();

    entity.register();
    client.send(&every_byte);
    assert_eq!(entity.receive(), every_byte);
    entity.send(&reversed);
    assert_eq!(client.receive(), reversed);
    client.send(b"");
    assert_eq!(entity.receive(), b"");
}

#[test]
fn a_wrong_token_is_not_passed_on_and_changes_neither_side() {
    let forwarder = Forwarder::start();
    let (entity, client, other) = (forwarder.peer(), forwarder.peer(), forwarder.peer());
    entity.register();
    client.send(b"hello");
    assert_eq!(entity.receive(), b"hello");

    for sender in [&other, &client, &entity] {
        sender.send(b"yukari-forwarder-registration:guess");
    }
    // The client side first: a datagram from the client would name the client
    // again and hide a change to it.
    entity.send(b"down");
    assert_eq!(client.receive(), b"down");
    client.send(b"up");
    assert_eq!(entity.receive(), b"up");
}

#[test]
fn a_later_registration_replaces_the_entity() {
    let forwarder = Forwarder::start();
    let (first, second, client) = (forwarder.peer(), forwarder.peer(), forwarder.peer());
    first.register();
    client.send(b"to the first");
    assert_eq!(first.receive(), b"to the first");

    second.register();
    client.send(b"to the second");
    assert_eq!(second.receive(), b"to the second");
    second.send(b"from the second");
    assert_eq!(client.receive(), b"from the second");

    first.register();
    client.send(b"to the first again");
    assert_eq!(first.receive(), b"to the first again");
}

#[test]
fn the_latest_client_is_the_one_answered() {
    let forwarder = Forwarder::start();
    let (entity, first, second) = (forwarder.peer(), forwarder.peer(), forwarder.peer());
    entity.register();
    first.send(b"one");
    assert_eq!(entity.receive(), b"one");

    second.send(b"two");
    assert_eq!(entity.receive(), b"two");
    entity.send(b"to the second");
    assert_eq!(second.receive(), b"to the second");

    first.send(b"three");
    assert_eq!(entity.receive(), b"three");
    entity.send(b"to the first");
    assert_eq!(first.receive(), b"to the first");
}

#[test]
fn a_client_that_registers_is_not_sent_its_own_datagrams() {
    let forwarder = Forwarder::start();
    let (first, second, third) = (forwarder.peer(), forwarder.peer(), forwarder.peer());
    first.register();
    second.send(b"as a client");
    assert_eq!(first.receive(), b"as a client");

    second.register();
    second.send(b"nowhere to go");
    third.send(b"from a new client");
    assert_eq!(second.receive(), b"from a new client");
}

#[test]
fn the_largest_datagram_goes_both_ways() {
    let forwarder = Forwarder::start();
    let (entity, client) = (forwarder.peer(), forwarder.peer());
    let largest: Vec<u8> = (0..=250).cycle().take(MAX_IPV4_PAYLOAD).collect();

    entity.register();
    client.send(&largest);
    assert_eq!(entity.receive(), largest);
    entity.send(&largest);
    assert_eq!(client.receive(), largest);
}

#[test]
fn registrations_and_client_changes_are_logged_without_the_token() {
    let forwarder = Forwarder::start();
    let (entity, client) = (forwarder.peer(), forwarder.peer());

    entity.register();
    forwarder.expect_log(&format!("registered the entity at {}", entity.address()));
    client.send(b"yukari-forwarder-registration:guess");
    forwarder.expect_log(&format!(
        "rejected a registration from {}: wrong token",
        client.address()
    ));
    client.send(b"one");
    client.send(b"two");
    entity.register();
    forwarder.expect_log(&format!("the client is now {}", client.address()));
    forwarder.expect_log(&format!("registered the entity at {}", entity.address()));
}

#[test]
fn forwarding_goes_on_while_nobody_reads_the_log() {
    let forwarder = Forwarder::start_with_unread_log();
    let (entity, client) = (forwarder.peer(), forwarder.peer());
    entity.register();

    // Several times what the pipe and the forwarder hold back. The datagram
    // after each batch keeps the batches within the receive buffer.
    for batch in 0..50_u8 {
        for _ in 0..100 {
            client.send(b"yukari-forwarder-registration:wrong");
        }
        client.send(&[batch]);
        assert_eq!(entity.receive(), [batch]);
    }
}

#[track_caller]
fn fails(command: &mut Command, code: i32, message: &str) {
    let output = command.output().expect("the forwarder runs");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(code), "{stderr}");
    assert!(stderr.contains(message), "{stderr}");
    assert!(!stderr.contains(TOKEN), "{stderr}");
    assert!(output.stdout.is_empty());
}

#[test]
fn usage_errors_exit_with_status_2() {
    fails(&mut program(), 2, "no address to listen on");
    fails(program().arg("--listen"), 2, "--listen has no value");
    fails(
        program().args(["127.0.0.1:0", "--listen", "127.0.0.1:0"]),
        2,
        "more than one address",
    );
    fails(program().arg("--port"), 2, "unknown option --port");
    fails(
        program().arg("localhost"),
        2,
        "cannot listen on \"localhost\"",
    );
    fails(
        program().arg("127.0.0.1:0").env_remove(TOKEN_VARIABLE),
        2,
        "YUKARI_FORWARDER_TOKEN is not set",
    );
    fails(
        program().arg("127.0.0.1:0").env(TOKEN_VARIABLE, ""),
        2,
        "the token is empty",
    );
    fails(
        program()
            .arg("127.0.0.1:0")
            .env(TOKEN_VARIABLE, TOKEN.repeat(20)),
        2,
        "use at most",
    );
}

#[test]
fn a_taken_port_exits_with_status_1() {
    let taken = UdpSocket::bind("127.0.0.1:0").expect("a free port");
    let address = taken.local_addr().expect("a bound socket");

    fails(
        program().args(["--listen", &address.to_string()]),
        1,
        &format!("cannot listen on {address}"),
    );
}

#[test]
fn help_needs_neither_address_nor_token() {
    let output = program()
        .arg("--help")
        .env_remove(TOKEN_VARIABLE)
        .output()
        .expect("the forwarder runs");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Usage: yukari_udp_forwarder"), "{stdout}");
    assert!(stdout.contains(TOKEN_VARIABLE), "{stdout}");
}
