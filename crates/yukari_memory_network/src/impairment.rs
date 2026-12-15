//! What a connection does to the datagrams that cross it.
//!
//! A connection joins a host to a realm, or a gateway to its outside realm.
//! A datagram crosses every connection on its way, in both directions, so
//! delays add up and any one connection can drop it. A gateway is at the
//! inside end of its connection: a datagram that goes out has passed the
//! gateway, and what the gateway holds for it, before the connection can
//! delay or drop it; one that comes in has crossed the connection before the
//! gateway lets it in. A datagram that a gateway loops back to the inside
//! does not cross the connection.

use core::time::Duration;

use snafu::{Snafu, ensure};

use crate::{
    fate::DropCause,
    gateway::{GatewayId, UnknownGatewayError},
    host::{HostId, UnknownHostError},
    random::SplitMix64,
    realm::RealmId,
};

/// A probability in millionths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Probability(u32);

impl Probability {
    /// Never.
    pub const NEVER: Self = Self(0);
    /// Always.
    pub const ALWAYS: Self = Self(1_000_000);

    /// `per_million` in a million.
    pub fn per_million(per_million: u32) -> Result<Self, ProbabilityError> {
        use probability_error::*;
        ensure!(
            per_million <= 1_000_000,
            PerMillionOutOfRangeSnafu { per_million }
        );
        Ok(Self(per_million))
    }

    /// `percent` in a hundred.
    pub fn percent(percent: u8) -> Result<Self, ProbabilityError> {
        use probability_error::*;
        ensure!(percent <= 100, PercentOutOfRangeSnafu { percent });
        Ok(Self(u32::from(percent) * 10_000))
    }

    fn happens(self, random: &mut SplitMix64) -> bool {
        // one draw whatever the probability, so that later draws keep their
        // values
        random.below(1_000_000) < u64::from(self.0)
    }
}

/// A probability out of its range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(module(probability_error), visibility(pub(crate)))]
pub enum ProbabilityError {
    /// More than a million millionths.
    #[snafu(display("{per_million} in a million is more than one"))]
    PerMillionOutOfRange {
        /// The number given.
        per_million: u32,
    },
    /// More than a hundred percent.
    #[snafu(display("{percent} percent is more than a hundred"))]
    PercentOutOfRange {
        /// The number given.
        percent: u8,
    },
}

/// Dropping at a rate, at most `burst` in a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RandomLoss {
    /// How likely each datagram is dropped.
    pub rate: Probability,
    /// How many datagrams in a row may be dropped at most; zero drops none.
    pub burst: u32,
}

/// What a connection does to every datagram that crosses it, apart from
/// being down ([`Network::set_connected`](crate::Network::set_connected)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Impairment {
    /// How long a datagram takes to cross.
    pub delay: Duration,
    /// Dropping at random.
    pub loss: Option<RandomLoss>,
    /// The largest UDP payload, in bytes and without the IP and UDP
    /// headers, that the connection carries, silently dropping larger ones;
    /// `None` carries any.
    pub max_payload: Option<usize>,
}

/// Where a host or a gateway attaches to a realm: a host to a realm it has
/// an address in, or a gateway to its outside realm. Impairments, and being
/// connected or not, are set on an attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Attachment {
    /// A host attached to a realm it has an address in.
    Host {
        /// The host.
        host: HostId,
        /// The realm.
        realm: RealmId,
    },
    /// A gateway attached to its outside realm, at the outside end of the
    /// gateway.
    GatewayUplink(GatewayId),
}

/// An attachment that the network does not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(module(attachment_error), visibility(pub(crate)))]
pub enum AttachmentError {
    /// The host is not one of the network.
    #[snafu(display("no such attachment"))]
    UnknownHost {
        /// Why.
        source: UnknownHostError,
    },
    /// The host has no address in the realm.
    #[snafu(display("host {host:?} has no address in realm {realm:?}"))]
    HostNotInRealm {
        /// The host.
        host: HostId,
        /// The realm.
        realm: RealmId,
    },
    /// The gateway is not one of the network.
    #[snafu(display("no such attachment"))]
    UnknownGateway {
        /// Why.
        source: UnknownGatewayError,
    },
}

/// The state of one connection.
#[derive(Debug, Clone)]
pub(crate) struct AttachmentState {
    impairment: Impairment,
    connected: bool,
    random: SplitMix64,
    consecutive_losses: u32,
}

impl AttachmentState {
    pub(crate) fn new(random: SplitMix64) -> Self {
        Self {
            impairment: Impairment::default(),
            connected: true,
            random,
            consecutive_losses: 0,
        }
    }

    pub(crate) fn set_impairment(&mut self, impairment: Impairment) {
        self.impairment = impairment;
    }

    pub(crate) fn set_connected(&mut self, connected: bool) {
        self.connected = connected;
    }

    /// The delay of a datagram of `len` bytes crossing, or why it does not.
    pub(crate) fn cross(&mut self, len: usize) -> Result<Duration, DropCause> {
        // one draw for every crossing, so that later fates do not depend on
        // earlier verdicts
        let draw = self
            .impairment
            .loss
            .map(|loss| loss.rate.happens(&mut self.random));
        if !self.connected {
            return Err(DropCause::Disconnected);
        }
        if self.impairment.max_payload.is_some_and(|max| len > max) {
            return Err(DropCause::MaxPayloadExceeded);
        }
        if let (Some(loss), Some(true)) = (self.impairment.loss, draw)
            && self.consecutive_losses < loss.burst
        {
            self.consecutive_losses += 1;
            return Err(DropCause::RandomLoss);
        }
        self.consecutive_losses = 0;
        Ok(self.impairment.delay)
    }
}
