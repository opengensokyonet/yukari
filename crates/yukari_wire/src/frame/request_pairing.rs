//! `REQUEST_PAIRING` frames (`C(0a)..=C(0b)`).

use bytes::BytesMut;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::frame::write::{DelimitedFrame, FrameProperties, InFlightClass};

use super::{FrameType, type_value};
use crate::codepoint;

/// A `REQUEST_PAIRING` frame (`C(0a)` optional, `C(0b)` required): the Frame
/// Type alone, with no payload fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RequestPairingFrame {
    required: bool,
}

impl RequestPairingFrame {
    /// A `REQUEST_PAIRING` frame indicating pairing is optional (`C(0a)`).
    pub const OPTIONAL: Self = Self { required: false };

    /// A `REQUEST_PAIRING` frame indicating pairing is required (`C(0b)`).
    pub const REQUIRED: Self = Self { required: true };

    /// Constructs a `REQUEST_PAIRING` frame.
    pub const fn new(required: bool) -> Self {
        Self { required }
    }

    /// Whether the sender requires pairing (`C(0b)`).
    pub const fn is_required(self) -> bool {
        self.required
    }

    /// The kind of the frame, [`FrameType::RequestPairing`].
    pub const fn frame_type(&self) -> FrameType {
        FrameType::RequestPairing
    }

    /// The Frame Type value: `C(0b)` when required, `C(0a)` otherwise.
    pub const fn type_value(&self) -> VarInt {
        codepoint(if self.required {
            type_value::REQUEST_PAIRING_REQUIRED
        } else {
            type_value::REQUEST_PAIRING_OPTIONAL
        })
    }

    /// The number of bytes [`codec::write_request_pairing_frame`] writes: `8`.
    pub const fn encoded_len(&self) -> usize {
        self.type_value().encoded_len()
    }
}

impl FrameProperties for RequestPairingFrame {
    type Class = InFlightClass;
    const ACK_ELICITING: bool = true;
}

impl DelimitedFrame for RequestPairingFrame {
    fn encoded_len(&self) -> usize {
        RequestPairingFrame::encoded_len(self)
    }

    fn write_to(self, buffer: &mut BytesMut) {
        codec::write_request_pairing_frame(buffer, self);
    }
}

pub mod codec {
    //! Writing `REQUEST_PAIRING` frames.

    use super::RequestPairingFrame;
    use bytes::BufMut;
    use sakuya_var_int::codec::write_var_int;

    /// Writes `frame`.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_request_pairing_frame(dst: &mut impl BufMut, frame: RequestPairingFrame) {
        write_var_int(dst, frame.type_value());
    }
}
