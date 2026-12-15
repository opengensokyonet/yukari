//! Hosts: machines with addresses in one or more realms.

use std::collections::HashMap;

use snafu::Snafu;

use crate::{
    impairment::ConnectionState,
    realm::{IpVersion, RealmAddress, UnknownRealmError},
};

/// A host of a network: the owner of addresses, in one realm or in several
/// (a host with an IPv4 address behind a NAT and an IPv6 address behind a
/// firewall is in two).
///
/// It is the index of the host in the network that made it, and nothing
/// binds it to that network: an id of one network given to another points at
/// whatever has that index there, and what a call does with it is not
/// defined. The network does not check which network made an id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HostId(pub(crate) u32);

/// A host is not one of the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(display("no host {host:?} in the network"), visibility(pub(crate)))]
pub struct UnknownHostError {
    /// The host asked for.
    pub host: HostId,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct HostState {
    pub(crate) addresses: Vec<RealmAddress>,
    /// The connection of the host to each realm it has an address in; it
    /// stays when the last address there goes.
    pub(crate) connections: HashMap<crate::realm::RealmId, ConnectionState>,
}

/// Failures of [`Network::add_host_address`](crate::Network::add_host_address).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(module(add_host_address_error), visibility(pub(crate)))]
pub enum AddHostAddressError {
    /// The host is not one of the network.
    #[snafu(display("cannot add an address to an unknown host"))]
    UnknownHost {
        /// Why.
        source: UnknownHostError,
    },
    /// The realm is not one of the network.
    #[snafu(display("cannot add an address in an unknown realm"))]
    UnknownRealm {
        /// Why.
        source: UnknownRealmError,
    },
    /// The address is of another IP version than its realm.
    #[snafu(display("address {address:?} is not {realm_version:?}"))]
    IpVersionMismatch {
        /// The address given.
        address: RealmAddress,
        /// The version of its realm.
        realm_version: IpVersion,
    },
    /// A host or a gateway has the address in the realm already.
    #[snafu(display("address {address:?} is in use"))]
    AddressInUse {
        /// The address given.
        address: RealmAddress,
    },
}

/// Failures of [`Network::remove_host_address`](crate::Network::remove_host_address).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(module(remove_host_address_error), visibility(pub(crate)))]
pub enum RemoveHostAddressError {
    /// The host is not one of the network.
    #[snafu(display("cannot remove an address of an unknown host"))]
    UnknownHost {
        /// Why.
        source: UnknownHostError,
    },
    /// The host does not have the address.
    #[snafu(display("the host does not have address {address:?}"))]
    AddressNotOfHost {
        /// The address given.
        address: RealmAddress,
    },
}
