//! `WITHDRAW_CANDIDATE_ADDRESS` frames (`C(06)`).

use bytes::BytesMut;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::frame::Head;
use sakuya_wire_v1::frame::write::{DelimitedFrame, FrameProperties, InFlightClass};

use super::{FrameType, type_value};
use crate::codepoint;

/// Longest encoding: 8-byte Frame Type + 8-byte Index + 8-byte Generation.
const ENCODED_MAX: usize = 8 + 8 + 8;

/// A `WITHDRAW_CANDIDATE_ADDRESS` frame (`C(06)`).
///
/// Withdraws a previously advertised candidate address identified by `index`
/// and `generation`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WithdrawCandidateAddressFrame {
    index: VarIntField<VarInt>,
    generation: VarIntField<VarInt>,
}

impl WithdrawCandidateAddressFrame {
    /// Constructs a `WITHDRAW_CANDIDATE_ADDRESS` frame.
    pub const fn new(index: VarIntField<VarInt>, generation: VarIntField<VarInt>) -> Self {
        Self { index, generation }
    }

    /// The candidate address slot index being withdrawn.
    pub const fn index(&self) -> VarIntField<VarInt> {
        self.index
    }

    /// The generation of the candidate address being withdrawn.
    pub const fn generation(&self) -> VarIntField<VarInt> {
        self.generation
    }

    /// The kind of the frame, [`FrameType::WithdrawCandidateAddress`].
    pub const fn frame_type(&self) -> FrameType {
        FrameType::WithdrawCandidateAddress
    }

    /// The Frame Type value, `C(06)`.
    pub const fn type_value(&self) -> VarInt {
        codepoint(type_value::WITHDRAW_CANDIDATE_ADDRESS)
    }

    /// The number of bytes [`codec::write_withdraw_candidate_address_frame`]
    /// writes.
    pub fn encoded_len(&self) -> usize {
        self.head().len()
    }

    fn head(&self) -> Head<ENCODED_MAX> {
        // invariant: `ENCODED_MAX` covers the 8-byte type and two 8-byte VarInts.
        Head::new(self.type_value())
            .and_then(|head| head.field(self.index))
            .and_then(|head| head.field(self.generation))
            .expect("the head holds the fields")
    }
}

impl FrameProperties for WithdrawCandidateAddressFrame {
    type Class = InFlightClass;
    const ACK_ELICITING: bool = true;
}

impl DelimitedFrame for WithdrawCandidateAddressFrame {
    fn encoded_len(&self) -> usize {
        WithdrawCandidateAddressFrame::encoded_len(self)
    }

    fn write_to(self, buffer: &mut BytesMut) {
        codec::write_withdraw_candidate_address_frame(buffer, self);
    }
}

pub mod codec {
    //! Reading and writing `WITHDRAW_CANDIDATE_ADDRESS` frames.

    use super::WithdrawCandidateAddressFrame;
    use crate::codepoint;
    use crate::frame::type_value;
    use bytes::{Buf, BufMut};
    use nitori_io::error::IncompleteError;
    use sakuya_var_int::VarInt;
    use sakuya_wire_v1::frame::read_field;
    use sakuya_wire_v1::frame::set::FrameFieldsError;
    use sakuya_wire_v1::transport_error::TransportErrorCode;
    use snafu::{ResultExt, Snafu};

    /// Reads the fields that follow the Frame Type of a
    /// `WITHDRAW_CANDIDATE_ADDRESS` frame.
    pub(crate) fn read_withdraw_candidate_address_frame(
        src: &mut impl Buf,
    ) -> Result<WithdrawCandidateAddressFrame, ReadWithdrawCandidateAddressFrameError> {
        use read_withdraw_candidate_address_error::*;
        let index = read_field(src).context(IndexSnafu)?;
        let generation = read_field(src).context(GenerationSnafu)?;
        Ok(WithdrawCandidateAddressFrame::new(index, generation))
    }

    /// Failures of reading a `WITHDRAW_CANDIDATE_ADDRESS` frame.
    #[derive(Debug, Snafu)]
    #[snafu(module(read_withdraw_candidate_address_error), visibility(pub(crate)))]
    pub enum ReadWithdrawCandidateAddressFrameError {
        /// The Index field could not be read.
        #[snafu(display("WITHDRAW_CANDIDATE_ADDRESS Index read failed"))]
        Index {
            /// The failure of reading the field.
            source: IncompleteError,
        },
        /// The Generation field could not be read.
        #[snafu(display("WITHDRAW_CANDIDATE_ADDRESS Generation read failed"))]
        Generation {
            /// The failure of reading the field.
            source: IncompleteError,
        },
    }

    impl ReadWithdrawCandidateAddressFrameError {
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

    impl FrameFieldsError for ReadWithdrawCandidateAddressFrameError {
        fn frame_type(&self) -> VarInt {
            codepoint(type_value::WITHDRAW_CANDIDATE_ADDRESS)
        }

        fn is_incomplete(&self) -> bool {
            Self::is_incomplete(self)
        }

        fn transport_error_code(&self) -> TransportErrorCode {
            Self::transport_error_code(self)
        }
    }

    /// Writes `frame`.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_withdraw_candidate_address_frame(
        dst: &mut impl BufMut,
        frame: WithdrawCandidateAddressFrame,
    ) {
        dst.put_slice(frame.head().as_slice());
    }
}
