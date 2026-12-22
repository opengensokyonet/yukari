//! The frames of the yukari extension, read through the frame set of
//! `sakuya_wire_v1`, against the decoding in `frames/decode.rs`.
//!
//! Input: one octet of mode, then the rest.
//!
//! - Bit 0 of the mode picks the frame set: the extension alone, or version 1
//!   and the extension, as in a packet that mixes these frames with PADDING.
//! - Bit 1 clear: the rest is the payload. Bit 1 set: the rest is a list of
//!   items `XX, len, octets`, each standing for the Frame Type `C(XX)`
//!   followed by up to `len` octets; an `XX` of `0xf0` or above stands for
//!   the octets alone.
//!
//! Properties, for every item of the payload:
//!
//! - the reader and the reference agree on the frame and on the octets taken;
//! - a frame writes back to exactly the octets it was read from, its
//!   `encoded_len` is their number, and reading its fields again gives it;
//! - on a failure both agree on the transport error, on whether the payload
//!   was cut short and on the Frame Type, and nothing is read after it;
//! - the packet types, directions and acknowledgement of each frame are those
//!   of wire format §3.
//!
//! A frame of version 1 other than PADDING and PING ends the comparison.

#![no_main]

#[path = "frames/decode.rs"]
mod decode;
mod reference;

use core::{fmt::Debug, marker::PhantomData};

use decode::{Failure, Frame as Expected, Item};
use libfuzzer_sys::fuzz_target;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List, get, uninject};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{
        FrameRun,
        set::{FrameFieldsError, FrameKind, FrameSet, Frames},
    },
    role::Role,
    transport_error::TransportErrorCode,
};
use yukari_wire::{
    Part,
    frame::{Frame, FrameTypeValue, codec},
    reachability::Reachability,
};

/// An item as the reader gave it.
enum Seen {
    Extension(Frame),
    Padding(usize),
    Ping,
    Other,
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let payload = if mode & 2 == 0 {
        rest.to_vec()
    } else {
        expand(rest)
    };
    if mode & 1 == 0 {
        walk(&payload, false, PhantomData::<List![Part]>, |run| {
            Seen::Extension(uninject(run).expect("the set has one part"))
        });
    } else {
        type Set = List![sakuya_wire_v1::Part, Part];
        walk(&payload, true, PhantomData::<Set>, |run| {
            if let Some(frame) = get::<Frame, _, _>(&run) {
                return Seen::Extension(*frame);
            }
            match get::<FrameRun<&[u8]>, _, _>(&run).expect("the set has two parts") {
                FrameRun::Padding(padding) => Seen::Padding(padding.len().get()),
                FrameRun::Ping(_) => Seen::Ping,
                _ => Seen::Other,
            }
        });
    }
});

/// The payload that a list of items stands for.
fn expand(mut items: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    while let [xx, len, rest @ ..] = items {
        let (octets, rest) = rest.split_at(rest.len().min(usize::from(*len)));
        if *xx < 0xf0 {
            reference::put_var_int(&mut payload, reference::CODE_POINTS | u64::from(*xx));
        }
        payload.extend_from_slice(octets);
        items = rest;
    }
    payload
}

/// Compares the items of `payload` one by one.
fn walk<'a, S: FrameSet>(
    payload: &'a [u8],
    version_1: bool,
    set: PhantomData<S>,
    seen: impl Fn(S::Run<&'a [u8]>) -> Seen,
) where
    S::FieldsError: FrameFieldsError + Debug,
{
    let mut frames = Frames::new(payload, set);
    let mut rest = payload;
    while !rest.is_empty() {
        let start = payload.len() - rest.len();
        let octets = rest;
        let expected = decode::item(&mut rest, version_1);
        if matches!(expected, Ok(Item::Other)) {
            return;
        }
        let read = frames.next().expect("octets are left");
        match (read, expected) {
            (Ok(run), Ok(item)) => {
                let taken = &octets[..octets.len() - rest.len()];
                match (seen(run), item) {
                    (Seen::Extension(frame), Item::Extension(xx, expected)) => {
                        check_frame(frame, xx, &expected, taken);
                    }
                    (Seen::Padding(len), Item::Padding(expected)) => assert_eq!(len, expected),
                    (Seen::Ping, Item::Ping) => {}
                    (_, item) => panic!("the reader gives another kind of item than {item:?}"),
                }
                assert_eq!(frames.offset(), payload.len() - rest.len());
                assert_eq!(frames.remainder().len(), rest.len());
            }
            (Err(error), Err(failure)) => {
                use TransportErrorCode as Code;
                let (code, incomplete, frame_type) = match failure {
                    Failure::Type => (Code::FRAME_ENCODING_ERROR, true, None),
                    Failure::LongerType(value) => (Code::PROTOCOL_VIOLATION, false, Some(value)),
                    Failure::Unknown(value) => (Code::FRAME_ENCODING_ERROR, false, Some(value)),
                    Failure::Truncated(value) => (Code::FRAME_ENCODING_ERROR, true, Some(value)),
                    Failure::PathId(value) => (Code::PROTOCOL_VIOLATION, false, Some(value)),
                };
                assert_eq!(error.transport_error_code(), code, "{error:?}");
                assert_eq!(error.is_incomplete(), incomplete, "{error:?}");
                assert_eq!(error.frame_type().map(VarInt::get), frame_type, "{error:?}");
                assert_eq!(frames.offset(), start);
                assert!(frames.next().is_none(), "an item after a failure");
                return;
            }
            (Ok(_), Err(failure)) => panic!("read at {start} what fails with {failure:?}"),
            (Err(error), Ok(item)) => panic!("{error:?} at {start}, the reference reads {item:?}"),
        }
    }
    assert!(frames.next().is_none(), "an item past the end");
}

/// Checks a frame against the reference and writes it back.
fn check_frame(frame: Frame, xx: u8, expected: &Expected, octets: &[u8]) {
    assert_eq!(&describe(frame), expected);
    let type_value = reference::CODE_POINTS | u64::from(xx);
    assert_eq!(frame.type_value().get(), type_value);

    let mut written = Vec::new();
    codec::write_frame(&mut written, frame);
    assert_eq!(written, octets, "written back");
    assert_eq!(frame.encoded_len(), octets.len());

    let type_value = VarInt::new(type_value).expect("below 2^62");
    let type_value = FrameTypeValue::of(type_value).expect("a frame type of the extension");
    let mut fields = &written[8..];
    let again = codec::read_fields(&mut fields, type_value).expect("written fields read");
    assert_eq!(again, frame);
    assert!(fields.is_empty());

    // §3: 1-RTT only, ack-eliciting; PAIR_PATH goes to the server, the
    // others to the client.
    let kind = frame.frame_type();
    let to_server = matches!(expected, Expected::PairPath { .. });
    assert_eq!(kind.receivable_by(Role::Server), to_server);
    assert_eq!(kind.receivable_by(Role::Client), !to_server);
    assert!(kind.is_ack_eliciting());
    for level in [
        EncryptionLevel::Initial,
        EncryptionLevel::ZeroRtt,
        EncryptionLevel::Handshake,
        EncryptionLevel::OneRtt,
    ] {
        assert_eq!(kind.can_appear_in(level), level == EncryptionLevel::OneRtt);
    }
}

/// The fields of a frame in the terms of the reference.
fn describe(frame: Frame) -> Expected {
    match frame {
        Frame::CandidateAddress(frame) => Expected::CandidateAddress {
            reachability: match frame.reachability() {
                Reachability::Relay => 0,
                Reachability::Open => 1,
                Reachability::Punch => 2,
            },
            index: (
                frame.index().get().get(),
                frame.index().width().encoded_len(),
            ),
            generation: (
                frame.generation().get().get(),
                frame.generation().width().encoded_len(),
            ),
            address: frame.address(),
        },
        Frame::WithdrawCandidateAddress(frame) => Expected::Withdraw {
            index: (
                frame.index().get().get(),
                frame.index().width().encoded_len(),
            ),
            generation: (
                frame.generation().get().get(),
                frame.generation().width().encoded_len(),
            ),
        },
        Frame::PairPath(frame) => Expected::PairPath {
            path_id: (
                u64::from(frame.path_id().get().get()),
                frame.path_id().width().encoded_len(),
            ),
            entity: frame.addresses().entity(),
            client: frame.addresses().client(),
        },
        Frame::RequestPairing(frame) => Expected::RequestPairing {
            required: frame.is_required(),
        },
    }
}
