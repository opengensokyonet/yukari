//! Yukari extension frames:
//! - `CANDIDATE_ADDRESS` (`C(00)..=C(05)`),
//! - `WITHDRAW_CANDIDATE_ADDRESS` (`C(06)`),
//! - `PAIR_PATH` (`C(08)..=C(09)`),
//! - `REQUEST_PAIRING` (`C(0a)..=C(0b)`).
//!
//! Slot `C(07)` is reserved and not claimed by this crate.
//!
//! All Yukari frames are permitted only in 1-RTT packets, are ack-eliciting,
//! count in flight, and are non-probing. `CANDIDATE_ADDRESS`,
//! `WITHDRAW_CANDIDATE_ADDRESS`, and `REQUEST_PAIRING` are receivable only by
//! a client; `PAIR_PATH` is receivable only by a server.
//!
//! Each frame preserves the variable-length integer field widths of its wire
//! encoding. A `PAIR_PATH` Path Identifier above `2^32 - 1` reports
//! [`TransportErrorCode::PROTOCOL_VIOLATION`](sakuya_wire_v1::transport_error::TransportErrorCode::PROTOCOL_VIOLATION);
//! truncated fields report
//! [`TransportErrorCode::FRAME_ENCODING_ERROR`](sakuya_wire_v1::transport_error::TransportErrorCode::FRAME_ENCODING_ERROR).

use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use bytes::Buf;
use nitori_io::error::IncompleteError;
use sakuya_var_int::VarInt;
use sakuya_wire::source::read_array;
use sakuya_wire_v1::encryption_level::EncryptionLevel;
use sakuya_wire_v1::frame::set::FrameKind;
use sakuya_wire_v1::frame::write::{ack_eliciting, counts_in_flight};
use sakuya_wire_v1::frame::{Head, HeadCapacityError};
use sakuya_wire_v1::role::Role;

use crate::codepoint;

pub mod candidate_address;
pub mod pair_path;
pub mod request_pairing;
pub mod withdraw_candidate_address;

#[cfg(test)]
mod tests;

use candidate_address::CandidateAddressFrame;
use pair_path::PairPathFrame;
use request_pairing::RequestPairingFrame;
use withdraw_candidate_address::WithdrawCandidateAddressFrame;

/// Low-byte codepoint offsets (`XX`) for Yukari Frame Types.
pub(crate) mod type_value {
    pub(crate) const CANDIDATE_ADDRESS_BASE: u8 = 0x00;
    pub(crate) const CANDIDATE_ADDRESS_MAX: u8 = 0x05;
    pub(crate) const WITHDRAW_CANDIDATE_ADDRESS: u8 = 0x06;
    // 0x07 is reserved and intentionally unclaimed.
    pub(crate) const PAIR_PATH_V4: u8 = 0x08;
    pub(crate) const PAIR_PATH_V6: u8 = 0x09;
    pub(crate) const REQUEST_PAIRING_OPTIONAL: u8 = 0x0a;
    pub(crate) const REQUEST_PAIRING_REQUIRED: u8 = 0x0b;
}

/// IP address family encoded in Yukari frame types (`bit 0`: `0` = IPv4, `1` = IPv6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddressFamily {
    /// IPv4 address and port (`6` bytes).
    V4,
    /// IPv6 address and port (`18` bytes).
    V6,
}

pub(crate) fn read_v4<E>(
    src: &mut impl Buf,
    map_addr: impl FnOnce(IncompleteError) -> E,
    map_port: impl FnOnce(IncompleteError) -> E,
) -> Result<SocketAddrV4, E> {
    let ip = read_array::<4>(src).map_err(map_addr)?;
    let port = read_array::<2>(src).map_err(map_port)?;
    Ok(SocketAddrV4::new(
        Ipv4Addr::from(ip),
        u16::from_be_bytes(port),
    ))
}

pub(crate) fn read_v6<E>(
    src: &mut impl Buf,
    map_addr: impl FnOnce(IncompleteError) -> E,
    map_port: impl FnOnce(IncompleteError) -> E,
) -> Result<SocketAddrV6, E> {
    let ip = read_array::<16>(src).map_err(map_addr)?;
    let port = read_array::<2>(src).map_err(map_port)?;
    Ok(SocketAddrV6::new(
        Ipv6Addr::from(ip),
        u16::from_be_bytes(port),
        0,
        0,
    ))
}

pub(crate) fn head_v4<const N: usize>(
    head: Head<N>,
    addr: SocketAddrV4,
) -> Result<Head<N>, HeadCapacityError> {
    head.bytes(&addr.ip().octets())?
        .bytes(&addr.port().to_be_bytes())
}

pub(crate) fn head_v6<const N: usize>(
    head: Head<N>,
    addr: SocketAddrV6,
) -> Result<Head<N>, HeadCapacityError> {
    head.bytes(&addr.ip().octets())?
        .bytes(&addr.port().to_be_bytes())
}

/// The kinds of frames defined by the Yukari extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameType {
    /// `CANDIDATE_ADDRESS` (`C(00)..=C(05)`).
    CandidateAddress,
    /// `WITHDRAW_CANDIDATE_ADDRESS` (`C(06)`).
    WithdrawCandidateAddress,
    /// `PAIR_PATH` (`C(08)..=C(09)`).
    PairPath,
    /// `REQUEST_PAIRING` (`C(0a)..=C(0b)`).
    RequestPairing,
}

impl FrameKind for FrameType {
    fn can_appear_in(self, level: EncryptionLevel) -> bool {
        matches!(level, EncryptionLevel::OneRtt)
    }

    fn is_ack_eliciting(self) -> bool {
        match self {
            Self::CandidateAddress => ack_eliciting::<CandidateAddressFrame>(),
            Self::WithdrawCandidateAddress => ack_eliciting::<WithdrawCandidateAddressFrame>(),
            Self::PairPath => ack_eliciting::<PairPathFrame>(),
            Self::RequestPairing => ack_eliciting::<RequestPairingFrame>(),
        }
    }

    fn counts_in_flight(self) -> bool {
        match self {
            Self::CandidateAddress => counts_in_flight::<CandidateAddressFrame>(),
            Self::WithdrawCandidateAddress => counts_in_flight::<WithdrawCandidateAddressFrame>(),
            Self::PairPath => counts_in_flight::<PairPathFrame>(),
            Self::RequestPairing => counts_in_flight::<RequestPairingFrame>(),
        }
    }

    fn is_probing(self) -> bool {
        false
    }

    fn receivable_by(self, role: Role) -> bool {
        match self {
            Self::CandidateAddress | Self::WithdrawCandidateAddress | Self::RequestPairing => {
                matches!(role, Role::Client)
            }
            Self::PairPath => matches!(role, Role::Server),
        }
    }
}

/// A Frame Type value claimed by the Yukari extension (`C(00)..=C(06)` or
/// `C(08)..=C(0b)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FrameTypeValue(VarInt);

impl FrameTypeValue {
    /// Returns `Some(Self)` when `value` is a Frame Type value claimed by this
    /// crate.
    ///
    /// Slot `C(07)` is reserved and returns `None`.
    pub const fn of(value: VarInt) -> Option<Self> {
        let Some(offset) = value.get().checked_sub(codepoint(0x00).get()) else {
            return None;
        };
        if offset > type_value::REQUEST_PAIRING_REQUIRED as u64 {
            return None;
        }
        match kind_from_offset(offset as u8) {
            Some(_) => Some(Self(value)),
            None => None,
        }
    }

    /// The underlying variable-length integer Frame Type value.
    pub const fn get(self) -> VarInt {
        self.0
    }

    /// The low-byte codepoint offset `XX`.
    const fn offset(self) -> u8 {
        // invariant: `Self` is constructed only for `codepoint(0x00..=0x0b)`.
        (self.0.get() - codepoint(0x00).get()) as u8
    }

    /// The [`FrameType`] announced by this Frame Type value.
    pub const fn kind(self) -> FrameType {
        // Only offsets recognized by kind_from_offset can construct Self.
        match kind_from_offset(self.offset()) {
            Some(kind) => kind,
            None => unreachable!(),
        }
    }
}

const fn kind_from_offset(offset: u8) -> Option<FrameType> {
    Some(match offset {
        type_value::CANDIDATE_ADDRESS_BASE..=type_value::CANDIDATE_ADDRESS_MAX => {
            FrameType::CandidateAddress
        }
        type_value::WITHDRAW_CANDIDATE_ADDRESS => FrameType::WithdrawCandidateAddress,
        type_value::PAIR_PATH_V4 | type_value::PAIR_PATH_V6 => FrameType::PairPath,
        type_value::REQUEST_PAIRING_OPTIONAL | type_value::REQUEST_PAIRING_REQUIRED => {
            FrameType::RequestPairing
        }
        _ => return None,
    })
}

impl From<FrameTypeValue> for VarInt {
    fn from(value: FrameTypeValue) -> Self {
        value.0
    }
}

/// Any frame defined by the Yukari extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Frame {
    /// `CANDIDATE_ADDRESS` (`C(00)..=C(05)`).
    CandidateAddress(CandidateAddressFrame),
    /// `WITHDRAW_CANDIDATE_ADDRESS` (`C(06)`).
    WithdrawCandidateAddress(WithdrawCandidateAddressFrame),
    /// `PAIR_PATH` (`C(08)..=C(09)`).
    PairPath(PairPathFrame),
    /// `REQUEST_PAIRING` (`C(0a)..=C(0b)`).
    RequestPairing(RequestPairingFrame),
}

impl Frame {
    /// The kind of this frame.
    pub const fn frame_type(&self) -> FrameType {
        match self {
            Self::CandidateAddress(frame) => frame.frame_type(),
            Self::WithdrawCandidateAddress(frame) => frame.frame_type(),
            Self::PairPath(frame) => frame.frame_type(),
            Self::RequestPairing(frame) => frame.frame_type(),
        }
    }

    /// The wire Frame Type value of this frame.
    pub const fn type_value(&self) -> VarInt {
        match self {
            Self::CandidateAddress(frame) => frame.type_value(),
            Self::WithdrawCandidateAddress(frame) => frame.type_value(),
            Self::PairPath(frame) => frame.type_value(),
            Self::RequestPairing(frame) => frame.type_value(),
        }
    }

    /// The encoded length in bytes.
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::CandidateAddress(frame) => frame.encoded_len(),
            Self::WithdrawCandidateAddress(frame) => frame.encoded_len(),
            Self::PairPath(frame) => frame.encoded_len(),
            Self::RequestPairing(frame) => frame.encoded_len(),
        }
    }
}

macro_rules! impl_from_frame {
    ($($variant:ident($ty:ty)),* $(,)?) => {$(
        impl From<$ty> for Frame {
            fn from(frame: $ty) -> Self {
                Self::$variant(frame)
            }
        }
    )*};
}

impl_from_frame! {
    CandidateAddress(CandidateAddressFrame),
    WithdrawCandidateAddress(WithdrawCandidateAddressFrame),
    PairPath(PairPathFrame),
    RequestPairing(RequestPairingFrame),
}

pub mod codec {
    //! Reading and writing Yukari frames.

    use super::{
        AddressFamily, Frame, FrameType, FrameTypeValue,
        candidate_address::{
            self,
            codec::{
                ReadCandidateAddressFrameError, read_candidate_address_frame,
                write_candidate_address_frame,
            },
        },
        pair_path::{
            self,
            codec::{ReadPairPathFrameError, read_pair_path_frame, write_pair_path_frame},
        },
        request_pairing::{RequestPairingFrame, codec::write_request_pairing_frame},
        type_value,
        withdraw_candidate_address::codec::{
            ReadWithdrawCandidateAddressFrameError, read_withdraw_candidate_address_frame,
            write_withdraw_candidate_address_frame,
        },
    };
    use crate::{codepoint, reachability::Reachability};
    use bytes::{Buf, BufMut};
    use sakuya_var_int::VarInt;
    use sakuya_wire_v1::frame::set::FrameFieldsError;
    use sakuya_wire_v1::transport_error::TransportErrorCode;
    use snafu::{ResultExt, Snafu};

    /// Reads the fields of a Yukari frame following its `frame_type`.
    ///
    /// # Errors
    ///
    /// Returns the variant of [`ReadFieldsError`] corresponding to the frame
    /// type being read.
    pub fn read_fields(
        src: &mut impl Buf,
        frame_type: FrameTypeValue,
    ) -> Result<Frame, ReadFieldsError> {
        use read_fields_error::*;
        let offset = frame_type.offset();
        Ok(match frame_type.kind() {
            FrameType::CandidateAddress => {
                // invariant: `offset` is in `0x00..=0x05`, so `offset >> 1` is `0..=2`.
                let reachability = Reachability::from_bits(offset >> 1)
                    .unwrap_or_else(|| unreachable!("CANDIDATE_ADDRESS offset {offset:#x}"));
                let family = if offset & 1 == 0 {
                    AddressFamily::V4
                } else {
                    AddressFamily::V6
                };
                Frame::CandidateAddress(
                    read_candidate_address_frame(src, reachability, family).context(
                        CandidateAddressSnafu {
                            reachability,
                            family,
                        },
                    )?,
                )
            }
            FrameType::WithdrawCandidateAddress => Frame::WithdrawCandidateAddress(
                read_withdraw_candidate_address_frame(src)
                    .context(WithdrawCandidateAddressSnafu)?,
            ),
            FrameType::PairPath => {
                let family = if offset == type_value::PAIR_PATH_V4 {
                    AddressFamily::V4
                } else {
                    AddressFamily::V6
                };
                Frame::PairPath(
                    read_pair_path_frame(src, family).context(PairPathSnafu { family })?,
                )
            }
            FrameType::RequestPairing => Frame::RequestPairing(RequestPairingFrame::new(
                offset == type_value::REQUEST_PAIRING_REQUIRED,
            )),
        })
    }

    /// Writes any Yukari `frame` to `dst`.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_frame(dst: &mut impl BufMut, frame: Frame) {
        match frame {
            Frame::CandidateAddress(frame) => write_candidate_address_frame(dst, frame),
            Frame::WithdrawCandidateAddress(frame) => {
                write_withdraw_candidate_address_frame(dst, frame);
            }
            Frame::PairPath(frame) => write_pair_path_frame(dst, frame),
            Frame::RequestPairing(frame) => write_request_pairing_frame(dst, frame),
        }
    }

    /// Failures of reading the fields of a Yukari frame after its Frame Type.
    ///
    /// `REQUEST_PAIRING` has no payload fields and cannot fail after its Frame
    /// Type, so it has no variant here.
    #[derive(Debug, Snafu)]
    #[snafu(module(read_fields_error), visibility(pub(crate)))]
    pub enum ReadFieldsError {
        /// A CANDIDATE_ADDRESS frame could not be read.
        #[snafu(display("CANDIDATE_ADDRESS frame read failed"))]
        CandidateAddress {
            /// The reachability advertised by the Frame Type.
            reachability: Reachability,
            /// The IP address family advertised by the Frame Type.
            family: AddressFamily,
            /// The failure.
            source: ReadCandidateAddressFrameError,
        },
        /// A WITHDRAW_CANDIDATE_ADDRESS frame could not be read.
        #[snafu(display("WITHDRAW_CANDIDATE_ADDRESS frame read failed"))]
        WithdrawCandidateAddress {
            /// The failure.
            source: ReadWithdrawCandidateAddressFrameError,
        },
        /// A PAIR_PATH frame could not be read.
        #[snafu(display("PAIR_PATH frame read failed"))]
        PairPath {
            /// The IP address family advertised by the Frame Type.
            family: AddressFamily,
            /// The failure.
            source: ReadPairPathFrameError,
        },
    }

    impl FrameFieldsError for ReadFieldsError {
        fn frame_type(&self) -> VarInt {
            match *self {
                Self::CandidateAddress {
                    reachability,
                    family,
                    ..
                } => candidate_address::type_value_of(reachability, family),
                Self::WithdrawCandidateAddress { .. } => {
                    codepoint(type_value::WITHDRAW_CANDIDATE_ADDRESS)
                }
                Self::PairPath { family, .. } => pair_path::type_value_of(family),
            }
        }

        fn is_incomplete(&self) -> bool {
            match self {
                Self::CandidateAddress { source, .. } => source.is_incomplete(),
                Self::WithdrawCandidateAddress { source } => source.is_incomplete(),
                Self::PairPath { source, .. } => source.is_incomplete(),
            }
        }

        fn transport_error_code(&self) -> TransportErrorCode {
            match self {
                Self::CandidateAddress { source, .. } => source.transport_error_code(),
                Self::WithdrawCandidateAddress { source } => source.transport_error_code(),
                Self::PairPath { source, .. } => source.transport_error_code(),
            }
        }
    }
}
