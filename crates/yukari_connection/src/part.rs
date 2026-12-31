//! Connection part definition, external authority token, and configuration
//! arguments for the Yukari extension.

use bytes::Buf;
use nitori_bytes::SplitTo;
use nitori_driver::{
    call::Composition,
    driver::{Driver, ExternalAuthority},
    id::Numbered,
};
use sakuya_connection::{
    connection_driver::{PartKeeps, RetainPart, Retained},
    protocol::{Protocol, ProtocolStep},
    start::PartStart,
    v1::{
        events::SharedEventsPart,
        parameters::{
            AcceptedZeroRttParametersPart, LocalTransportParametersArgs, PartSlots,
            RememberedParameterLimits, UseConfiguredParameters,
        },
    },
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{Lookup, list};
use sakuya_wire_v1::{
    frame::set::{FrameSetPart, FrameTypeValues},
    parameters::{ParameterLocalIndexOf, ParameterOffset, ParameterOffsetOf, ParametersPart},
    transport_parameters::TransportParameterSpace,
};
use yukari_wire::{
    Part as WirePart,
    frame::{Frame, FrameType, FrameTypeValue, codec::ReadFieldsError},
    transport_parameter::MaxCandidateAddresses,
};

use crate::{
    error::ConnectionError, pairing::DEFAULT_MAX_WITHDRAWN_BLOCKS, policy::AddressFilterPolicy,
    quota::ProbeQuotaConfig,
};

/// Authority proof token for mutating Yukari mechanism state from outside the
/// connection tree via [`Lend`](nitori_driver::driver::Lend).
///
/// External crates cannot construct a `YukariAuth` value:
///
/// ```compile_fail,E0423
/// use yukari_connection::YukariAuth;
///
/// let _forged = YukariAuth(());
/// ```
#[derive(Clone, Copy, Debug)]
pub struct YukariAuth(());

pub(crate) const YUKARI_AUTH: YukariAuth = YukariAuth(());

/// The connection part for the Yukari NAT traversal extension.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Numbered)]
pub struct Part;

impl ExternalAuthority for Part {
    type Authority = YukariAuth;
}

impl<Prev: Protocol> ProtocolStep<Prev> for Part {
    type Output = Prev;
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RoleArgs {
    Client {
        max_candidate_addresses: MaxCandidateAddresses,
        max_withdrawn_blocks: usize,
    },
    Entity,
}

/// Construction arguments for the Yukari connection part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YukariArgs {
    role: RoleArgs,
    quota: ProbeQuotaConfig,
    address_filter: AddressFilterPolicy,
}

impl YukariArgs {
    /// Creates Yukari connection arguments for a client endpoint advertising
    /// `max_candidate_addresses`.
    ///
    /// The number also bounds how many candidate addresses the entity can make
    /// this client keep and go through. A client that picks candidates goes
    /// through all of them each time the entity changes one, which the entity
    /// can do with every datagram it sends. A few dozen addresses cost next to
    /// nothing; with tens of thousands, a single change takes milliseconds.
    /// The entity cannot publish addresses beyond the number, so choose one
    /// that covers the addresses an entity is expected to have, and not much
    /// more.
    pub const fn client(
        max_candidate_addresses: MaxCandidateAddresses,
        quota: ProbeQuotaConfig,
        address_filter: AddressFilterPolicy,
    ) -> Self {
        Self {
            role: RoleArgs::Client {
                max_candidate_addresses,
                max_withdrawn_blocks: DEFAULT_MAX_WITHDRAWN_BLOCKS,
            },
            quota,
            address_filter,
        }
    }

    /// Creates Yukari connection arguments for an entity (server) endpoint.
    pub const fn entity(quota: ProbeQuotaConfig, address_filter: AddressFilterPolicy) -> Self {
        Self {
            role: RoleArgs::Entity,
            quota,
            address_filter,
        }
    }

    /// Overrides the maximum number of retained `CANDIDATE_ADDRESS_WITHDRAWN`
    /// block entries on the client. Has no effect on entity arguments.
    #[must_use = "use the returned arguments to apply the withdrawal limit"]
    pub const fn with_max_withdrawn_blocks(mut self, max_withdrawn_blocks: usize) -> Self {
        if let RoleArgs::Client {
            max_withdrawn_blocks: current,
            ..
        } = &mut self.role
        {
            *current = max_withdrawn_blocks;
        }
        self
    }

    /// Returns the `max_candidate_addresses` parameter to advertise, if
    /// configured for a client.
    pub const fn max_candidate_addresses(&self) -> Option<MaxCandidateAddresses> {
        match self.role {
            RoleArgs::Client {
                max_candidate_addresses,
                ..
            } => Some(max_candidate_addresses),
            RoleArgs::Entity => None,
        }
    }

    /// Returns the configured maximum number of retained withdrawn-address
    /// blocks (or `0` for entity arguments).
    pub const fn max_withdrawn_blocks(&self) -> usize {
        match self.role {
            RoleArgs::Client {
                max_withdrawn_blocks,
                ..
            } => max_withdrawn_blocks,
            RoleArgs::Entity => 0,
        }
    }

    /// Returns the per-connection probe quota configuration.
    pub const fn quota(&self) -> ProbeQuotaConfig {
        self.quota
    }

    /// Returns the policy for active probe destinations. The client may
    /// disclose a private return address even if private targets are disabled.
    pub const fn address_filter(&self) -> AddressFilterPolicy {
        self.address_filter
    }
}

impl<T, P> PartStart<T, P> for Part {
    type Input = YukariArgs;
    type Start = ();
    type RootStart = ();
    type DriverArgs = YukariArgs;
}

impl<T, P> PartKeeps<T, P> for Part {
    type Remains = ();
}

impl<T, P, Q: Composition> RetainPart<T, P, Q> for Part {
    fn retain(_: &mut Driver<Q>) -> Retained<()> {
        Retained::new()
    }
}

impl SharedEventsPart for Part {
    type SharedEvent = !;
}

impl ParametersPart<TransportParameterSpace> for Part {
    type Parameters = <WirePart as ParametersPart<TransportParameterSpace>>::Parameters;
}

impl ParameterOffset<TransportParameterSpace, MaxCandidateAddresses> for Part {
    type Offset = ParameterOffsetOf<WirePart, TransportParameterSpace, MaxCandidateAddresses>;
    type LocalIndex =
        ParameterLocalIndexOf<WirePart, TransportParameterSpace, MaxCandidateAddresses>;
}

impl LocalTransportParametersArgs<Part> for YukariArgs {
    type ResumedParametersPolicy = UseConfiguredParameters;

    fn configured(&self) -> PartSlots<Part> {
        list![self.max_candidate_addresses()]
    }

    fn resumed_parameters_policy(&self) -> UseConfiguredParameters {
        UseConfiguredParameters
    }
}

// `max_candidate_addresses` MUST NOT be remembered for 0-RTT.
impl RememberedParameterLimits for Part {
    fn limits_kept(_: &PartSlots<Self>, _: &PartSlots<Self>) -> bool {
        true
    }
}

impl<L, S: Lookup<Option<MaxCandidateAddresses>, J>, J> AcceptedZeroRttParametersPart<L, S, (J,)>
    for Part
{
    fn check_accepted(_: &S, _: &S) -> Result<(), ConnectionError> {
        Ok(())
    }
}

impl FrameSetPart for Part {
    type Run<D> = Frame;
    type Kind = FrameType;
    type TypeValue = FrameTypeValue;
    type FieldsError = ReadFieldsError;

    const FRAME_TYPE_VALUES: &'static FrameTypeValues = WirePart::FRAME_TYPE_VALUES;

    fn type_value_of(value: VarInt) -> Option<FrameTypeValue> {
        WirePart::type_value_of(value)
    }

    fn kind_of(value: FrameTypeValue) -> FrameType {
        WirePart::kind_of(value)
    }

    fn run_kind<D>(frame: &Frame) -> FrameType {
        WirePart::run_kind::<D>(frame)
    }

    fn read_run<S: Buf + SplitTo>(
        source: &mut S,
        value: FrameTypeValue,
    ) -> Result<Frame, ReadFieldsError> {
        WirePart::read_run(source, value)
    }
}
