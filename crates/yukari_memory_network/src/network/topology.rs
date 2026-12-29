//! Making and changing the realms, gateways, hosts and connections of a
//! network.

use core::net::IpAddr;

use nitori_clock::MonotonicClock;
use snafu::{ResultExt, Snafu, ensure};

use super::{Network, State};
use crate::{
    gateway::{
        GatewayBehavior, GatewayBehaviorError, GatewayId, GatewayState, UnknownGatewayError,
    },
    host::{
        AddHostAddressError, HostId, HostState, RemoveHostAddressError, add_host_address_error,
        remove_host_address_error,
    },
    impairment::{Attachment, AttachmentError, AttachmentState, Impairment, attachment_error},
    random::{Place, SplitMix64},
    realm::{AddressVersionMismatchError, IpVersion, RealmAddress, RealmId, UnknownRealmError},
};

/// Failures of [`Network::add_gateway`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(module(add_gateway_error), visibility(pub(crate)))]
pub enum AddGatewayError {
    /// The inside realm is not one of the network.
    #[snafu(display("cannot use the inside realm"))]
    UnknownInnerRealm {
        /// Why.
        source: UnknownRealmError,
    },
    /// The outside realm is not one of the network.
    #[snafu(display("cannot use the outside realm"))]
    UnknownOuterRealm {
        /// Why.
        source: UnknownRealmError,
    },
    /// A gateway joins two realms, not one to itself.
    #[snafu(display("inside and outside are both realm {realm:?}"))]
    SameRealm {
        /// The realm.
        realm: RealmId,
    },
    /// The realms are of different IP versions.
    #[snafu(display("the inside is {inner:?} and the outside {outer:?}"))]
    RealmVersionMismatch {
        /// The version of the inside realm.
        inner: IpVersion,
        /// The version of the outside realm.
        outer: IpVersion,
    },
    /// The external address is of another IP version than the outside realm.
    #[snafu(display("cannot use the external address"))]
    ExternalAddressVersionMismatch {
        /// Why.
        source: AddressVersionMismatchError,
    },
    /// A host or a gateway has the external address in the outside realm
    /// already.
    #[snafu(display("external address {address:?} is in use"))]
    ExternalAddressInUse {
        /// The address given, in the outside realm.
        address: RealmAddress,
    },
    /// The inside realm is behind a gateway already.
    #[snafu(display("realm {inner:?} is behind a gateway already"))]
    InnerAlreadyBehindGateway {
        /// The inside realm.
        inner: RealmId,
    },
    /// The outside realm is behind the inside one, so that the gateways
    /// would form a loop.
    #[snafu(display("realm {outer:?} is behind realm {inner:?}"))]
    WouldCreateLoop {
        /// The inside realm.
        inner: RealmId,
        /// The outside realm.
        outer: RealmId,
    },
    /// The gateway cannot behave so.
    #[snafu(display("the gateway's behavior is invalid"))]
    InvalidBehavior {
        /// Why.
        source: GatewayBehaviorError,
    },
}

/// Failures of [`Network::set_gateway_behavior`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(module(set_gateway_behavior_error), visibility(pub(crate)))]
pub enum SetGatewayBehaviorError {
    /// The gateway is not one of the network.
    #[snafu(display("cannot change the behavior"))]
    UnknownGateway {
        /// Why.
        source: UnknownGatewayError,
    },
    /// The gateway cannot behave so.
    #[snafu(display("the gateway's behavior is invalid"))]
    InvalidBehavior {
        /// Why.
        source: GatewayBehaviorError,
    },
}

impl State {
    /// Whether a host has `address`, or a gateway has it as its external
    /// address.
    fn address_taken(&self, address: RealmAddress) -> bool {
        self.hosts.iter().any(|h| h.addresses.contains(&address))
            || self
                .gateways
                .iter()
                .any(|g| g.outer == address.realm && g.external_ip == address.ip)
    }
}

impl<C: MonotonicClock> Network<C> {
    /// A new realm whose addresses are of `version`. It is a root until a
    /// gateway has it as its inside.
    pub fn add_realm(&self, version: IpVersion) -> RealmId {
        self.shared.with(|state| {
            let id = RealmId(u32::try_from(state.realms.len()).expect("fewer than 2^32 realms"));
            state.realms.push(version);
            id
        })
    }

    /// A new gateway from the realm `inner` to the realm `outer`, with the
    /// address `external_ip` in `outer`, behaving as `behavior`.
    pub fn add_gateway(
        &self,
        inner: RealmId,
        outer: RealmId,
        external_ip: IpAddr,
        behavior: GatewayBehavior,
    ) -> Result<GatewayId, AddGatewayError> {
        use add_gateway_error::*;
        self.shared.with(|state| {
            let inner_version = state.realm_version(inner).context(UnknownInnerRealmSnafu)?;
            let outer_version = state.realm_version(outer).context(UnknownOuterRealmSnafu)?;
            ensure!(inner != outer, SameRealmSnafu { realm: inner });
            ensure!(
                inner_version == outer_version,
                RealmVersionMismatchSnafu {
                    inner: inner_version,
                    outer: outer_version
                }
            );
            outer_version
                .check(external_ip)
                .context(ExternalAddressVersionMismatchSnafu)?;
            behavior
                .check(outer_version)
                .context(InvalidBehaviorSnafu)?;
            ensure!(
                !state.gateways.iter().any(|g| g.inner == inner),
                InnerAlreadyBehindGatewaySnafu { inner }
            );
            let mut at = outer;
            while let Some(gateway) = state.gateways.iter().find(|g| g.inner == at) {
                at = gateway.outer;
                ensure!(at != inner, WouldCreateLoopSnafu { inner, outer });
            }
            let address = RealmAddress {
                realm: outer,
                ip: external_ip,
            };
            ensure!(
                !state.address_taken(address),
                ExternalAddressInUseSnafu { address }
            );
            let index = u32::try_from(state.gateways.len()).expect("fewer than 2^32 gateways");
            let gateway = GatewayState::new(state.seed, index, inner, outer, external_ip, behavior);
            state.gateways.push(gateway);
            state.notify_watchers();
            Ok(GatewayId(index))
        })
    }

    /// The gateway behaves as `behavior` from now on. It forgets what it
    /// held, as it does when it restarts.
    pub fn set_gateway_behavior(
        &self,
        gateway: GatewayId,
        behavior: GatewayBehavior,
    ) -> Result<(), SetGatewayBehaviorError> {
        use set_gateway_behavior_error::*;
        self.shared.with(|state| {
            let inner = state
                .gateway_mut(gateway)
                .context(UnknownGatewaySnafu)?
                .inner;
            // a gateway's realms exist, as `add_gateway` checked
            let version = state.realms[inner.0 as usize];
            behavior.check(version).context(InvalidBehaviorSnafu)?;
            state
                .gateway_mut(gateway)
                .context(UnknownGatewaySnafu)?
                .set_behavior(behavior);
            state.notify_watchers();
            Ok(())
        })
    }

    /// The gateway forgets every mapping and every note of what its inside
    /// sent out, as when it restarts.
    pub fn restart_gateway(&self, gateway: GatewayId) -> Result<(), UnknownGatewayError> {
        self.shared.with(|state| {
            state.gateway_mut(gateway)?.clear();
            state.notify_watchers();
            Ok(())
        })
    }

    /// A new host without an address.
    pub fn add_host(&self) -> HostId {
        self.shared.with(|state| {
            let id = HostId(u32::try_from(state.hosts.len()).expect("fewer than 2^32 hosts"));
            state.hosts.push(HostState::default());
            id
        })
    }

    /// The host has `address` from now on.
    pub fn add_host_address(
        &self,
        host: HostId,
        address: RealmAddress,
    ) -> Result<(), AddHostAddressError> {
        use add_host_address_error::*;
        self.shared.with(|state| {
            state.host(host).context(UnknownHostSnafu)?;
            let realm_version = state
                .realm_version(address.realm)
                .context(UnknownRealmSnafu)?;
            realm_version
                .check(address.ip)
                .context(AddressVersionMismatchSnafu)?;
            ensure!(!state.address_taken(address), AddressInUseSnafu { address });
            let seed = state.seed;
            let host_state = state.host_mut(host).context(UnknownHostSnafu)?;
            host_state.addresses.push(address);
            host_state
                .attachments
                .entry(address.realm)
                .or_insert_with(|| {
                    AttachmentState::new(SplitMix64::for_place(
                        seed,
                        Place::HostAttachment,
                        u64::from(host.0),
                        u64::from(address.realm.0),
                    ))
                });
            state.notify_watchers();
            Ok(())
        })
    }

    /// The host does not have `address` any more, and nothing listens at
    /// it: its sockets and forwarders stop, and what was queued for them is
    /// gone.
    pub fn remove_host_address(
        &self,
        host: HostId,
        address: RealmAddress,
    ) -> Result<(), RemoveHostAddressError> {
        use remove_host_address_error::*;
        self.shared.with(|state| {
            let host_state = state.host_mut(host).context(UnknownHostSnafu)?;
            let position = host_state.addresses.iter().position(|a| *a == address);
            let position = position.ok_or(RemoveHostAddressError::AddressNotOfHost { address })?;
            host_state.addresses.remove(position);
            state
                .ports
                .retain(|(realm, local), _| !(*realm == address.realm && local.ip() == address.ip));
            state.notify_watchers();
            Ok(())
        })
    }

    /// The connection `attachment` impairs the datagrams that cross it as
    /// `impairment` says from now on.
    pub fn set_impairment(
        &self,
        attachment: Attachment,
        impairment: Impairment,
    ) -> Result<(), AttachmentError> {
        self.shared.with(|state| {
            state.attachment_mut(attachment)?.set_impairment(impairment);
            Ok(())
        })
    }

    /// The connection `attachment` is up or, when `connected` is false,
    /// down: it drops every datagram until it is up again.
    pub fn set_connected(
        &self,
        attachment: Attachment,
        connected: bool,
    ) -> Result<(), AttachmentError> {
        self.shared.with(|state| {
            state.attachment_mut(attachment)?.set_connected(connected);
            Ok(())
        })
    }
}

impl State {
    fn attachment_mut(
        &mut self,
        attachment: Attachment,
    ) -> Result<&mut AttachmentState, AttachmentError> {
        use attachment_error::*;
        match attachment {
            Attachment::Host { host, realm } => self
                .host_mut(host)
                .context(UnknownHostSnafu)?
                .attachments
                .get_mut(&realm)
                .ok_or(AttachmentError::HostNotInRealm { host, realm }),
            Attachment::GatewayUplink(gateway) => Ok(&mut self
                .gateway_mut(gateway)
                .context(UnknownGatewaySnafu)?
                .uplink),
        }
    }
}
