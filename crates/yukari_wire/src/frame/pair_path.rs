//! `PAIR_PATH` frames (`C(08)..=C(09)`).

use core::net::{SocketAddr, SocketAddrV4, SocketAddrV6};

use bytes::BytesMut;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::frame::Head;
use sakuya_wire_v1::frame::write::{DelimitedFrame, FrameProperties, InFlightClass};

use super::{AddressFamily, FrameType, head_v4, head_v6, type_value};
use crate::codepoint;

/// Longest encoding: 8-byte Frame Type + 8-byte Path ID + 2 × (16-byte IPv6 + 2-byte port).
const ENCODED_MAX: usize = 8 + 8 + 16 + 2 + 16 + 2;

/// Returns the Frame Type value for `family` (`C(08)` for IPv4, `C(09)` for IPv6).
pub(crate) const fn type_value_of(family: AddressFamily) -> VarInt {
    codepoint(match family {
        AddressFamily::V4 => type_value::PAIR_PATH_V4,
        AddressFamily::V6 => type_value::PAIR_PATH_V6,
    })
}

/// The pair of socket addresses in a `PAIR_PATH` frame, constrained to share
/// one IP address family.
///
/// For IPv6 only the address and port are encoded; reading sets flow information
/// and scope ID to zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PairAddresses {
    /// Both addresses are IPv4 (`C(08)`).
    V4 {
        /// The entity's candidate address.
        entity: SocketAddrV4,
        /// The client address the entity should probe toward.
        client: SocketAddrV4,
    },
    /// Both addresses are IPv6 (`C(09)`).
    V6 {
        /// The entity's candidate address.
        entity: SocketAddrV6,
        /// The client address the entity should probe toward.
        client: SocketAddrV6,
    },
}

impl PairAddresses {
    /// The entity's candidate address.
    pub const fn entity(&self) -> SocketAddr {
        match *self {
            Self::V4 { entity, .. } => SocketAddr::V4(entity),
            Self::V6 { entity, .. } => SocketAddr::V6(entity),
        }
    }

    /// The client address the entity should probe toward.
    pub const fn client(&self) -> SocketAddr {
        match *self {
            Self::V4 { client, .. } => SocketAddr::V4(client),
            Self::V6 { client, .. } => SocketAddr::V6(client),
        }
    }

    /// The shared IP address family of both addresses.
    pub const fn family(&self) -> AddressFamily {
        match self {
            Self::V4 { .. } => AddressFamily::V4,
            Self::V6 { .. } => AddressFamily::V6,
        }
    }
}

/// A `PAIR_PATH` frame (`C(08)..=C(09)`).
///
/// Instructs the entity to open and probe path `path_id` between `entity` and
/// `client` addresses in `addresses`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PairPathFrame {
    path_id: VarIntField<PathId>,
    addresses: PairAddresses,
}

impl PairPathFrame {
    /// Constructs a `PAIR_PATH` frame.
    pub const fn new(path_id: VarIntField<PathId>, addresses: PairAddresses) -> Self {
        Self { path_id, addresses }
    }

    /// The path identifier to pair.
    pub const fn path_id(&self) -> VarIntField<PathId> {
        self.path_id
    }

    /// The same-family entity and client socket addresses.
    pub const fn addresses(&self) -> PairAddresses {
        self.addresses
    }

    /// The kind of the frame, [`FrameType::PairPath`].
    pub const fn frame_type(&self) -> FrameType {
        FrameType::PairPath
    }

    /// The Frame Type value (`C(08)` for IPv4, `C(09)` for IPv6).
    pub const fn type_value(&self) -> VarInt {
        type_value_of(self.addresses.family())
    }

    /// The number of bytes [`codec::write_pair_path_frame`] writes.
    pub fn encoded_len(&self) -> usize {
        self.head().len()
    }

    fn head(&self) -> Head<ENCODED_MAX> {
        // invariant: `ENCODED_MAX` covers the 8-byte type, 8-byte Path ID, and
        // two IPv6 addresses + ports.
        let head = Head::new(self.type_value()).and_then(|head| head.field(self.path_id));
        let head = match self.addresses {
            PairAddresses::V4 { entity, client } => head
                .and_then(|head| head_v4(head, entity))
                .and_then(|head| head_v4(head, client)),
            PairAddresses::V6 { entity, client } => head
                .and_then(|head| head_v6(head, entity))
                .and_then(|head| head_v6(head, client)),
        };
        head.expect("the head holds the fields")
    }
}

impl FrameProperties for PairPathFrame {
    type Class = InFlightClass;
    const ACK_ELICITING: bool = true;
}

impl DelimitedFrame for PairPathFrame {
    fn encoded_len(&self) -> usize {
        PairPathFrame::encoded_len(self)
    }

    fn write_to(self, buffer: &mut BytesMut) {
        codec::write_pair_path_frame(buffer, self);
    }
}

pub mod codec {
    //! Reading and writing `PAIR_PATH` frames.

    use super::{PairAddresses, PairPathFrame};
    use crate::frame::{AddressFamily, read_v4, read_v6};
    use bytes::{Buf, BufMut};
    use nitori_io::error::IncompleteError;
    use sakuya_var_int::codec::{ReadVarIntFieldError, read_var_int_field};
    use sakuya_wire_multipath::path_id::{PathId, PathIdError};
    use sakuya_wire_v1::transport_error::TransportErrorCode;
    use snafu::{IntoError, ResultExt, Snafu};

    /// Reads the fields that follow the Frame Type of a `PAIR_PATH` frame.
    pub(crate) fn read_pair_path_frame(
        src: &mut impl Buf,
        family: AddressFamily,
    ) -> Result<PairPathFrame, ReadPairPathFrameError> {
        use read_pair_path_error::*;
        let path_id = read_var_int_field::<PathId>(src).context(PathIdSnafu)?;
        let addresses = match family {
            AddressFamily::V4 => {
                let entity = read_v4(
                    src,
                    |source| EntityAddressSnafu.into_error(source),
                    |source| EntityPortSnafu.into_error(source),
                )?;
                let client = read_v4(
                    src,
                    |source| ClientAddressSnafu.into_error(source),
                    |source| ClientPortSnafu.into_error(source),
                )?;
                PairAddresses::V4 { entity, client }
            }
            AddressFamily::V6 => {
                let entity = read_v6(
                    src,
                    |source| EntityAddressSnafu.into_error(source),
                    |source| EntityPortSnafu.into_error(source),
                )?;
                let client = read_v6(
                    src,
                    |source| ClientAddressSnafu.into_error(source),
                    |source| ClientPortSnafu.into_error(source),
                )?;
                PairAddresses::V6 { entity, client }
            }
        };
        Ok(PairPathFrame::new(path_id, addresses))
    }

    /// Failures of reading a `PAIR_PATH` frame.
    #[derive(Debug, Snafu)]
    #[snafu(module(read_pair_path_error), visibility(pub(crate)))]
    pub enum ReadPairPathFrameError {
        /// The Path Identifier field could not be read or exceeded `2^32 - 1`.
        #[snafu(display("PAIR_PATH Path Identifier read failed"))]
        PathId {
            /// The failure of reading or validating the Path Identifier.
            source: ReadVarIntFieldError<PathIdError>,
        },
        /// The Entity Address field could not be read.
        #[snafu(display("PAIR_PATH Entity Address read failed"))]
        EntityAddress {
            /// The failure of reading the field.
            source: IncompleteError,
        },
        /// The Entity Port field could not be read.
        #[snafu(display("PAIR_PATH Entity Port read failed"))]
        EntityPort {
            /// The failure of reading the field.
            source: IncompleteError,
        },
        /// The Client Address field could not be read.
        #[snafu(display("PAIR_PATH Client Address read failed"))]
        ClientAddress {
            /// The failure of reading the field.
            source: IncompleteError,
        },
        /// The Client Port field could not be read.
        #[snafu(display("PAIR_PATH Client Port read failed"))]
        ClientPort {
            /// The failure of reading the field.
            source: IncompleteError,
        },
    }

    impl ReadPairPathFrameError {
        /// Whether reading failed because the source ended before the frame was
        /// complete.
        pub const fn is_incomplete(&self) -> bool {
            match self {
                Self::PathId { source } => matches!(source, ReadVarIntFieldError::VarInt { .. }),
                Self::EntityAddress { .. }
                | Self::EntityPort { .. }
                | Self::ClientAddress { .. }
                | Self::ClientPort { .. } => true,
            }
        }

        /// The transport error code for this failure:
        /// [`TransportErrorCode::PROTOCOL_VIOLATION`] when `path_id` exceeds
        /// `2^32 - 1`, or [`TransportErrorCode::FRAME_ENCODING_ERROR`] when
        /// truncated.
        pub const fn transport_error_code(&self) -> TransportErrorCode {
            match self {
                Self::PathId {
                    source: ReadVarIntFieldError::Value { .. },
                } => TransportErrorCode::PROTOCOL_VIOLATION,
                Self::PathId {
                    source: ReadVarIntFieldError::VarInt { .. },
                }
                | Self::EntityAddress { .. }
                | Self::EntityPort { .. }
                | Self::ClientAddress { .. }
                | Self::ClientPort { .. } => TransportErrorCode::FRAME_ENCODING_ERROR,
            }
        }
    }

    /// Writes `frame`.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_pair_path_frame(dst: &mut impl BufMut, frame: PairPathFrame) {
        dst.put_slice(frame.head().as_slice());
    }
}
