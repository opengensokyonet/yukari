//! A decoding of the frames written from the wire format (§3 and §9 of
//! `specifications/yukari/wire-format.md`) and RFC 9000, not from
//! `yukari_wire`.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::reference::{CODE_POINTS, shortest_width, take, var_int};

/// A variable-length integer field: its value and encoded width.
pub type Field = (u64, usize);

/// The fields of a frame of the extension.
#[derive(Debug, PartialEq, Eq)]
pub enum Frame {
    CandidateAddress {
        /// Bits 1..2 of `XX`: relay, open, punch.
        reachability: u8,
        index: Field,
        generation: Field,
        address: SocketAddr,
    },
    Withdraw {
        index: Field,
        generation: Field,
    },
    PairPath {
        path_id: Field,
        entity: SocketAddr,
        client: SocketAddr,
    },
    RequestPairing {
        required: bool,
    },
}

/// One item of a payload.
#[derive(Debug)]
pub enum Item {
    /// A run of PADDING frames (RFC 9000 §19.1), with version 1 in the set.
    Padding(usize),
    /// A PING frame, with version 1 in the set.
    Ping,
    /// A frame of the extension, with its `XX`.
    Extension(u8, Frame),
    /// Any other frame of version 1, which is not compared.
    Other,
}

/// Why an item cannot be read.
#[derive(Debug)]
pub enum Failure {
    /// The payload ends in the Frame Type.
    Type,
    /// The Frame Type is not in its shortest encoding (RFC 9000 §12.4).
    LongerType(u64),
    /// No frame of the set has this type (RFC 9000 §12.4).
    Unknown(u64),
    /// The payload ends in a field.
    Truncated(u64),
    /// A Path Identifier above `2^32 - 1` (RFC 10069 §4).
    PathId(u64),
}

/// Reads the next item of a payload that is not empty, with the frame set of
/// the extension, and of version 1 if `version_1`.
pub fn item(input: &mut &[u8], version_1: bool) -> Result<Item, Failure> {
    let (value, width) = var_int(input).ok_or(Failure::Type)?;
    if width != shortest_width(value) {
        return Err(Failure::LongerType(value));
    }
    // RFC 9000 table 3: 0x00..=0x1e are the frames of version 1.
    if version_1 && value <= 0x1e {
        return Ok(match value {
            0x00 => {
                let more = input.iter().take_while(|&&octet| octet == 0).count();
                *input = &input[more..];
                Item::Padding(1 + more)
            }
            0x01 => Item::Ping,
            _ => Item::Other,
        });
    }
    let Some(xx @ (0x00..=0x06 | 0x08..=0x0b)) = value.checked_sub(CODE_POINTS) else {
        return Err(Failure::Unknown(value));
    };
    let xx = xx as u8;
    let truncated = || Failure::Truncated(value);
    let field = |input: &mut &[u8]| var_int(input).ok_or_else(truncated);
    let address = |input: &mut &[u8], v6: bool| {
        let ip = if v6 {
            let octets = take(input, 16).ok_or_else(truncated)?;
            IpAddr::from(Ipv6Addr::from(<[u8; 16]>::try_from(octets).unwrap()))
        } else {
            let octets = take(input, 4).ok_or_else(truncated)?;
            IpAddr::from(Ipv4Addr::from(<[u8; 4]>::try_from(octets).unwrap()))
        };
        let port = take(input, 2).ok_or_else(truncated)?;
        Ok(SocketAddr::new(ip, u16::from_be_bytes([port[0], port[1]])))
    };
    let v6 = xx & 1 == 1;
    let frame = match xx {
        0x00..=0x05 => Frame::CandidateAddress {
            reachability: xx >> 1,
            index: field(input)?,
            generation: field(input)?,
            address: address(input, v6)?,
        },
        0x06 => Frame::Withdraw {
            index: field(input)?,
            generation: field(input)?,
        },
        0x08 | 0x09 => {
            let path_id = field(input)?;
            if path_id.0 > u64::from(u32::MAX) {
                return Err(Failure::PathId(value));
            }
            Frame::PairPath {
                path_id,
                entity: address(input, v6)?,
                client: address(input, v6)?,
            }
        }
        _ => Frame::RequestPairing { required: v6 },
    };
    Ok(Item::Extension(xx, frame))
}
