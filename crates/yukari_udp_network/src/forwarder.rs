//! The forwarder: it passes datagrams between two sides, without reading
//! them beyond telling a registration from the rest.
//!
//! It knows at most one address for each side.
//!
//! - A [registration](crate::registration) with the right token makes its
//!   source the entity, in place of any earlier one. If that source was the
//!   client, there is no client until another one sends.
//! - A registration with another token changes nothing.
//! - A datagram from the entity goes on to the client.
//! - A datagram from any other source makes that source the client, and goes
//!   on to the entity. An earlier entity that was replaced is such a source.
//!
//! No registration is passed on, and a datagram with no other side to go to
//! is dropped. [`Forwarder::receive`] decides without doing any I/O;
//! [`Forwarder::run`] drives it over a socket.

use std::{
    io,
    net::{SocketAddr, UdpSocket},
};

use snafu::{ResultExt, Snafu};

use crate::registration::{Recognition, RegistrationToken};

/// More than the payload of any UDP datagram without IPv6 jumbograms, so that
/// none is cut short on receive.
const RECEIVE_BUFFER_LEN: usize = 1 << 16;

/// The two sides a forwarder knows and the token it takes registrations with.
#[derive(Debug, Clone)]
pub struct Forwarder {
    token: RegistrationToken,
    entity: Option<SocketAddr>,
    client: Option<SocketAddr>,
}

impl Forwarder {
    /// A forwarder that knows neither side yet.
    pub fn new(token: RegistrationToken) -> Self {
        Self {
            token,
            entity: None,
            client: None,
        }
    }

    /// Takes a datagram that came from `source` and says what to do with it.
    pub fn receive(&mut self, source: SocketAddr, datagram: &[u8]) -> Disposition {
        match self.token.recognize(datagram) {
            Recognition::Accepted => {
                self.entity = Some(source);
                if self.client == Some(source) {
                    self.client = None;
                }
                Disposition::Registered
            }
            Recognition::Rejected => Disposition::RegistrationRejected,
            Recognition::NotRegistration if self.entity == Some(source) => {
                Disposition::FromEntity { to: self.client }
            }
            Recognition::NotRegistration => {
                let new_client = self.client.replace(source) != Some(source);
                Disposition::FromClient {
                    to: self.entity,
                    new_client,
                }
            }
        }
    }

    /// Forwards the datagrams that arrive on `socket`, which must be in
    /// blocking mode with no read timeout. Interrupts and connection resets
    /// are retried. Other receive errors end the run.
    ///
    /// `observe` is told what was made of each datagram, before it is sent
    /// on, and of each datagram that could not be sent. A failure to send
    /// concerns one destination or one datagram, so it does not end the run.
    pub fn run(self, socket: &UdpSocket, observe: impl FnMut(Event)) -> Result<!, ReceiveError> {
        self.run_on(socket, observe)
    }

    fn run_on(
        mut self,
        mut socket: impl DatagramSocket,
        mut observe: impl FnMut(Event),
    ) -> Result<!, ReceiveError> {
        let mut buffer = vec![0; RECEIVE_BUFFER_LEN];
        loop {
            let (len, source) = match socket.recv_from(&mut buffer) {
                Ok(received) => received,
                // Windows can report an unreachable port from a previous
                // send on the next receive. Other destinations remain usable.
                Err(error) => match error.kind() {
                    io::ErrorKind::Interrupted | io::ErrorKind::ConnectionReset => continue,
                    _ => return Err(error).context(ReceiveSnafu),
                },
            };
            let datagram = &buffer[..len];
            let disposition = self.receive(source, datagram);
            observe(Event::Received {
                source,
                disposition,
            });
            let (Disposition::FromEntity { to: Some(to) }
            | Disposition::FromClient { to: Some(to), .. }) = disposition
            else {
                continue;
            };
            let sent = loop {
                match socket.send_to(datagram, to) {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    sent => break sent,
                }
            };
            if let Err(error) = sent {
                observe(Event::SendFailed { to, error });
            }
        }
    }
}

/// What a forwarder makes of one datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// Its source is now the entity.
    Registered,
    /// A registration with a wrong token: nothing changed.
    RegistrationRejected,
    /// It came from the entity.
    FromEntity {
        /// The client to send it on to; with none, it is dropped.
        to: Option<SocketAddr>,
    },
    /// It came from the client.
    FromClient {
        /// The entity to send it on to; with none, it is dropped.
        to: Option<SocketAddr>,
        /// Whether its source became the client with this datagram.
        new_client: bool,
    },
}

/// Something [`Forwarder::run`] did.
#[derive(Debug)]
pub enum Event {
    /// A datagram arrived.
    Received {
        /// Where it came from.
        source: SocketAddr,
        /// What the forwarder makes of it.
        disposition: Disposition,
    },
    /// A datagram could not be sent on, and is lost.
    SendFailed {
        /// Where it was to go.
        to: SocketAddr,
        /// Why the socket did not take it.
        error: io::Error,
    },
}

/// The socket of a forwarder could not receive.
#[derive(Debug, Snafu)]
#[snafu(display("cannot receive on the socket"))]
pub struct ReceiveError {
    source: io::Error,
}

/// The socket operations a forwarder needs, so that tests can make them fail.
trait DatagramSocket {
    fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)>;

    fn send_to(&mut self, datagram: &[u8], to: SocketAddr) -> io::Result<usize>;
}

impl DatagramSocket for &UdpSocket {
    fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        UdpSocket::recv_from(self, buffer)
    }

    fn send_to(&mut self, datagram: &[u8], to: SocketAddr) -> io::Result<usize> {
        UdpSocket::send_to(self, datagram, to)
    }
}

#[cfg(test)]
mod tests;
