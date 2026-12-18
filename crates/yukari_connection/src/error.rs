//! Connection-level protocol errors contributed by the Yukari part.

use bytes::Bytes;
use sakuya_connection::{
    dispatch::FrameFieldsErrorPart,
    error::{ConnectionErrorPart, TransportParameterValueErrorPart},
    v1::close::TransportClose,
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{PartsError, Sum};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel, frame::set::FrameFieldsError, parameters::KeyedParameter,
    role::Role, transport_error::TransportErrorCode,
};
use snafu::Snafu;
use yukari_wire::{
    error::PAIRING_REQUIRED,
    frame::{FrameTypeValue, codec::ReadFieldsError},
    transport_parameter::MaxCandidateAddresses,
};

use crate::{
    Part, candidate_table::SlotIndexOutOfRangeError, negotiation::NegotiationError,
    pairing::PairPathProtocolError,
};

type MaxCandidateAddressesError = <MaxCandidateAddresses as KeyedParameter>::ValueError;

/// A connection-level failure of the Yukari NAT traversal extension.
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum ConnectionError {
    /// The peer's `max_candidate_addresses` transport parameter could not be read.
    #[snafu(display("invalid max_candidate_addresses transport parameter"))]
    ParameterValue {
        /// The parameter value failure.
        source: MaxCandidateAddressesError,
    },
    /// Transport parameter negotiation for Yukari failed.
    #[snafu(display("Yukari transport parameter negotiation failed"))]
    Negotiation {
        /// The underlying role/parameter violation.
        source: NegotiationError,
    },
    /// A Yukari frame's fields could not be read.
    #[snafu(display("invalid Yukari frame fields"))]
    ReadFrameFields {
        /// The frame field decoding failure.
        source: ReadFieldsError,
    },
    /// A candidate or withdraw frame named a slot index at or above
    /// `max_candidate_addresses`.
    #[snafu(display("candidate slot index out of range"))]
    SlotIndexOutOfRange {
        /// The frame type carrying the out-of-range slot index.
        frame_type: FrameTypeValue,
        /// The underlying slot bounds failure.
        source: SlotIndexOutOfRangeError,
    },
    /// An incoming `PAIR_PATH` frame violated protocol rules.
    #[snafu(display("invalid PAIR_PATH frame"))]
    PairPathProtocol {
        /// The `PAIR_PATH` frame type value.
        frame_type: FrameTypeValue,
        /// The underlying `PAIR_PATH` protocol violation.
        source: PairPathProtocolError,
    },
    /// A Yukari frame arrived when the extension was not negotiated.
    #[snafu(display("Yukari frame received without bilateral negotiation"))]
    FrameNotNegotiated {
        /// The prohibited frame type value.
        frame_type: FrameTypeValue,
    },
    /// A Yukari frame arrived in a packet with an invalid encryption level.
    #[snafu(display("Yukari frame not permitted at {level:?} encryption level"))]
    FrameWrongEncryptionLevel {
        /// The prohibited frame type value.
        frame_type: FrameTypeValue,
        /// The packet's encryption level.
        level: EncryptionLevel,
    },
    /// An endpoint of this role must not receive this Yukari frame.
    #[snafu(display("Yukari frame not receivable by {role:?}"))]
    FrameWrongRole {
        /// The prohibited frame type value.
        frame_type: FrameTypeValue,
        /// This endpoint's role.
        role: Role,
    },
    /// Pairing was required by the entity and the client failed to pair in time.
    #[snafu(display("Yukari pairing required by entity"))]
    PairingRequired,
}

impl TransportClose for ConnectionError {
    fn code(&self) -> TransportErrorCode {
        match self {
            Self::ParameterValue { .. } => TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
            Self::Negotiation { source } => source
                .transport_error_code()
                .unwrap_or(TransportErrorCode::TRANSPORT_PARAMETER_ERROR),
            Self::ReadFrameFields { source } => source.transport_error_code(),
            Self::SlotIndexOutOfRange { source, .. } => source.transport_error_code(),
            Self::PairPathProtocol { source, .. } => source.transport_error_code(),
            Self::FrameNotNegotiated { .. }
            | Self::FrameWrongEncryptionLevel { .. }
            | Self::FrameWrongRole { .. } => TransportErrorCode::PROTOCOL_VIOLATION,
            Self::PairingRequired => PAIRING_REQUIRED,
        }
    }

    fn frame_type(&self) -> Option<VarInt> {
        match self {
            Self::ParameterValue { .. } | Self::Negotiation { .. } | Self::PairingRequired => None,
            Self::ReadFrameFields { source } => Some(source.frame_type()),
            Self::SlotIndexOutOfRange { frame_type, .. }
            | Self::PairPathProtocol { frame_type, .. }
            | Self::FrameNotNegotiated { frame_type }
            | Self::FrameWrongEncryptionLevel { frame_type, .. }
            | Self::FrameWrongRole { frame_type, .. } => Some(frame_type.get()),
        }
    }

    fn reason_phrase(&self) -> Bytes {
        Bytes::from(self.to_string())
    }
}

impl<L> ConnectionErrorPart<L> for Part {
    type ConnectionError = ConnectionError;
}

impl<L> FrameFieldsErrorPart<L> for Part {
    fn fields_error(source: ReadFieldsError) -> ConnectionError {
        ConnectionError::ReadFrameFields { source }
    }
}

impl<L> TransportParameterValueErrorPart<Sum![MaxCandidateAddressesError], L> for Part {
    fn value_error(
        id: VarInt,
        source: PartsError<Sum![MaxCandidateAddressesError]>,
    ) -> ConnectionError {
        debug_assert_eq!(id, MaxCandidateAddresses::ID);
        ConnectionError::ParameterValue {
            source: source.0.extract(),
        }
    }
}
