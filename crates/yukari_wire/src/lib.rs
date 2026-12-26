//! Yukari NAT traversal extension wire formats for QUIC (`v = 0`).
//!
//! All Yukari codepoints share the 8-byte variable-length integer base
//! `(WIRE_VERSION << 56) | 0x0079_756b_6172_6900 | xx` (wire prefix
//! `C0 79 75 6b 61 72 69 XX`):
//!
//! - [`error`][]: transport error codes `PAIRING_REQUIRED` (`0x20`) and
//!   `CANDIDATE_ADDRESS_WITHDRAWN` (`0x21`);
//! - [`reachability::Reachability`][]: candidate address reachability kinds;
//! - [`transport_parameter::MaxCandidateAddresses`][]: `max_candidate_addresses`
//!   (`0x10`);
//! - [`frame`][]: `CANDIDATE_ADDRESS` (`0x00..=0x05`),
//!   `WITHDRAW_CANDIDATE_ADDRESS` (`0x06`), `PAIR_PATH` (`0x08..=0x09`), and
//!   `REQUEST_PAIRING` (`0x0a..=0x0b`); slot `0x07` is left unclaimed;
//! - [`Part`][]: composes into `sakuya_wire_v1`'s frame sets and transport
//!   parameter lists.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use core::ops::RangeInclusive;

use bytes::Buf;
use nitori_bytes::SplitTo;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{In, List, List0};
use sakuya_wire_v1::frame::set::{FrameSetPart, FrameTypeValues};
use sakuya_wire_v1::parameters::{ParameterOffset, ParametersPart};
use sakuya_wire_v1::transport_parameters::TransportParameterSpace;

pub mod error;
pub mod frame;
pub mod reachability;
pub mod transport_parameter;

use frame::{
    Frame, FrameType, FrameTypeValue, codec::ReadFieldsError, codec::read_fields, type_value,
};
use transport_parameter::MaxCandidateAddresses;

/// Current Yukari wire format version (`0`).
pub const WIRE_VERSION: u8 = 0;

/// Base integer value before ORing the low-byte codepoint index `xx`:
/// `(WIRE_VERSION << 56) | 0x0079_756b_6172_6900` (`"yukari\0"`).
const CODEPOINT_BASE: u64 = ((WIRE_VERSION as u64) << 56) | 0x0079_756b_6172_6900;

/// Builds the Yukari [`VarInt`] codepoint for low-byte index `xx`.
pub const fn codepoint(xx: u8) -> VarInt {
    // invariant: `WIRE_VERSION` is 0 (at most 0x3f), so `CODEPOINT_BASE | xx`
    // is below 2^62 (`VarInt::MAX`).
    match VarInt::new(CODEPOINT_BASE | (xx as u64)) {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

/// The Yukari extension as a part of a frame set and of transport parameters.
///
/// Claims Frame Types `C(00)..=C(06)` and `C(08)..=C(0b)` (leaving `C(07)`
/// unclaimed), and transport parameter `C(10)` ([`MaxCandidateAddresses`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Part;

impl ParametersPart<TransportParameterSpace> for Part {
    type Parameters = List![MaxCandidateAddresses];
}

impl ParameterOffset<TransportParameterSpace, MaxCandidateAddresses> for Part {
    type Offset = List0;
    type LocalIndex = In<0>;
}

impl FrameSetPart for Part {
    type Run<D> = Frame;
    type Kind = FrameType;
    type TypeValue = FrameTypeValue;
    type FieldsError = ReadFieldsError;

    const FRAME_TYPE_VALUES: &'static FrameTypeValues = &FrameTypeValues::new(&[
        RangeInclusive::new(
            codepoint(type_value::CANDIDATE_ADDRESS_BASE),
            codepoint(type_value::WITHDRAW_CANDIDATE_ADDRESS),
        ),
        RangeInclusive::new(
            codepoint(type_value::PAIR_PATH_V4),
            codepoint(type_value::REQUEST_PAIRING_REQUIRED),
        ),
    ]);

    fn type_value_of(value: VarInt) -> Option<Self::TypeValue> {
        FrameTypeValue::of(value)
    }

    fn kind_of(type_value: Self::TypeValue) -> Self::Kind {
        type_value.kind()
    }

    fn run_kind<D>(run: &Self::Run<D>) -> Self::Kind {
        run.frame_type()
    }

    fn read_run<S: Buf + SplitTo>(
        source: &mut S,
        type_value: Self::TypeValue,
    ) -> Result<Self::Run<S>, Self::FieldsError> {
        read_fields(source, type_value)
    }
}
