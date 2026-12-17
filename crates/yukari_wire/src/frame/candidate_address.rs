//! `CANDIDATE_ADDRESS` frames (`C(00)..=C(05)`).

use core::net::SocketAddr;

use bytes::BytesMut;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::frame::Head;
use sakuya_wire_v1::frame::write::{DelimitedFrame, FrameProperties, InFlightClass};

use super::{AddressFamily, FrameType, head_v4, head_v6, type_value};
use crate::codepoint;
use crate::reachability::Reachability;

/// Longest encoding: 8-byte Frame Type + 8-byte Index + 8-byte Generation +
/// 16-byte IPv6 address + 2-byte port.
const ENCODED_MAX: usize = 8 + 8 + 8 + 16 + 2;

/// Returns the Frame Type value for `(reachability, family)`.
pub(crate) const fn type_value_of(reachability: Reachability, family: AddressFamily) -> VarInt {
    let family_bit = match family {
        AddressFamily::V4 => 0,
        AddressFamily::V6 => 1,
    };
    codepoint(type_value::CANDIDATE_ADDRESS_BASE | (reachability.bits() << 1) | family_bit)
}

/// A `CANDIDATE_ADDRESS` frame (`C(00)..=C(05)`).
///
/// Advertises an entity's candidate address with its [`Reachability`], slot
/// `index`, and `generation`. For IPv6 only the address and port are encoded;
/// reading sets flow information and scope ID to zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CandidateAddressFrame {
    reachability: Reachability,
    index: VarIntField<VarInt>,
    generation: VarIntField<VarInt>,
    address: SocketAddr,
}

impl CandidateAddressFrame {
    /// Constructs a `CANDIDATE_ADDRESS` frame.
    pub const fn new(
        reachability: Reachability,
        index: VarIntField<VarInt>,
        generation: VarIntField<VarInt>,
        address: SocketAddr,
    ) -> Self {
        Self {
            reachability,
            index,
            generation,
            address,
        }
    }

    /// How the candidate address is expected to be reachable.
    pub const fn reachability(&self) -> Reachability {
        self.reachability
    }

    /// The candidate address slot index.
    pub const fn index(&self) -> VarIntField<VarInt> {
        self.index
    }

    /// The generation of the candidate address in this slot.
    pub const fn generation(&self) -> VarIntField<VarInt> {
        self.generation
    }

    /// The candidate socket address.
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// The kind of the frame, [`FrameType::CandidateAddress`].
    pub const fn frame_type(&self) -> FrameType {
        FrameType::CandidateAddress
    }

    /// The Frame Type value (`C(00)..=C(05)`).
    pub const fn type_value(&self) -> VarInt {
        let family = match self.address {
            SocketAddr::V4(_) => AddressFamily::V4,
            SocketAddr::V6(_) => AddressFamily::V6,
        };
        type_value_of(self.reachability, family)
    }

    /// The number of bytes [`codec::write_candidate_address_frame`] writes.
    pub fn encoded_len(&self) -> usize {
        self.head().len()
    }

    fn head(&self) -> Head<ENCODED_MAX> {
        // invariant: `ENCODED_MAX` covers the 8-byte type, two 8-byte VarInts,
        // and the longest address (16-byte IPv6 + 2-byte port).
        let head = Head::new(self.type_value())
            .and_then(|head| head.field(self.index))
            .and_then(|head| head.field(self.generation));
        let head = match self.address {
            SocketAddr::V4(v4) => head.and_then(|head| head_v4(head, v4)),
            SocketAddr::V6(v6) => head.and_then(|head| head_v6(head, v6)),
        };
        head.expect("the head holds the fields")
    }
}

impl FrameProperties for CandidateAddressFrame {
    type Class = InFlightClass;
    const ACK_ELICITING: bool = true;
}

impl DelimitedFrame for CandidateAddressFrame {
    fn encoded_len(&self) -> usize {
        CandidateAddressFrame::encoded_len(self)
    }

    fn write_to(self, buffer: &mut BytesMut) {
        codec::write_candidate_address_frame(buffer, self);
    }
}

pub mod codec {
    //! Reading and writing `CANDIDATE_ADDRESS` frames.

    use core::net::SocketAddr;

    use super::CandidateAddressFrame;
    use crate::frame::{AddressFamily, read_v4, read_v6};
    use crate::reachability::Reachability;
    use bytes::{Buf, BufMut};
    use nitori_io::error::IncompleteError;
    use sakuya_wire_v1::frame::read_field;
    use sakuya_wire_v1::transport_error::TransportErrorCode;
    use snafu::{IntoError, ResultExt, Snafu};

    /// Reads the fields that follow the Frame Type of a `CANDIDATE_ADDRESS`
    /// frame.
    pub(crate) fn read_candidate_address_frame(
        src: &mut impl Buf,
        reachability: Reachability,
        family: AddressFamily,
    ) -> Result<CandidateAddressFrame, ReadCandidateAddressFrameError> {
        use read_candidate_address_error::*;
        let index = read_field(src).context(IndexSnafu)?;
        let generation = read_field(src).context(GenerationSnafu)?;
        let address = match family {
            AddressFamily::V4 => SocketAddr::V4(read_v4(
                src,
                |source| AddressSnafu.into_error(source),
                |source| PortSnafu.into_error(source),
            )?),
            AddressFamily::V6 => SocketAddr::V6(read_v6(
                src,
                |source| AddressSnafu.into_error(source),
                |source| PortSnafu.into_error(source),
            )?),
        };
        Ok(CandidateAddressFrame::new(
            reachability,
            index,
            generation,
            address,
        ))
    }

    /// Failures of reading a `CANDIDATE_ADDRESS` frame.
    #[derive(Debug, Snafu)]
    #[snafu(module(read_candidate_address_error), visibility(pub(crate)))]
    pub enum ReadCandidateAddressFrameError {
        /// The Index field could not be read.
        #[snafu(display("CANDIDATE_ADDRESS Index read failed"))]
        Index {
            /// The failure of reading the field.
            source: IncompleteError,
        },
        /// The Generation field could not be read.
        #[snafu(display("CANDIDATE_ADDRESS Generation read failed"))]
        Generation {
            /// The failure of reading the field.
            source: IncompleteError,
        },
        /// The Address field could not be read.
        #[snafu(display("CANDIDATE_ADDRESS Address read failed"))]
        Address {
            /// The failure of reading the field.
            source: IncompleteError,
        },
        /// The Port field could not be read.
        #[snafu(display("CANDIDATE_ADDRESS Port read failed"))]
        Port {
            /// The failure of reading the field.
            source: IncompleteError,
        },
    }

    impl ReadCandidateAddressFrameError {
        /// Whether reading failed because the source ended before the frame was
        /// complete (always `true`).
        pub const fn is_incomplete(&self) -> bool {
            true
        }

        /// The transport error code for this failure
        /// ([`TransportErrorCode::FRAME_ENCODING_ERROR`]).
        pub const fn transport_error_code(&self) -> TransportErrorCode {
            TransportErrorCode::FRAME_ENCODING_ERROR
        }
    }

    /// Writes `frame`.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_candidate_address_frame(dst: &mut impl BufMut, frame: CandidateAddressFrame) {
        dst.put_slice(frame.head().as_slice());
    }
}
