//! Address realms: groups of addresses that reach one another directly.

use core::net::IpAddr;

use snafu::{Snafu, ensure};

/// The IP version of a realm, and of every address in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpVersion {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl IpVersion {
    /// The version of `ip`.
    pub fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }

    /// Whether `ip` is of this version, the version of a realm.
    pub(crate) fn check(self, ip: IpAddr) -> Result<(), AddressVersionMismatchError> {
        ensure!(
            Self::of(ip) == self,
            AddressVersionMismatchSnafu {
                address: ip,
                realm_version: self
            }
        );
        Ok(())
    }
}

/// An IP address is of another IP version than the realm it is used in: the
/// addresses of a realm, and the ones its sockets send to, look at or take
/// as peers, are all of its version. The one rule is checked wherever an
/// address meets a realm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(display("{address} is not {realm_version:?}"))]
pub struct AddressVersionMismatchError {
    /// The address given.
    pub address: IpAddr,
    /// The version of the realm.
    pub realm_version: IpVersion,
}

/// A realm of a network: one IP version, and addresses that reach one
/// another directly. A realm that no gateway has as its inside is a root,
/// as the public network is.
///
/// It is the index of the realm in the network that made it, and nothing
/// binds it to that network: an id of one network given to another points at
/// whatever has that index there, and what a call does with it is not
/// defined. The network does not check which network made an id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RealmId(pub(crate) u32);

/// An IP address in a realm. Two realms may use the same address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RealmAddress {
    /// The realm the address is in.
    pub realm: RealmId,
    /// The address.
    pub ip: IpAddr,
}

/// A realm is not one of the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(display("no realm {realm:?} in the network"), visibility(pub(crate)))]
pub struct UnknownRealmError {
    /// The realm asked for.
    pub realm: RealmId,
}
