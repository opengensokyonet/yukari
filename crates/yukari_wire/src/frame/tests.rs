use core::marker::PhantomData;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use bytes::BytesMut;
use sakuya_var_int::codec::{ReadVarIntFieldError, write_var_int, write_var_int_field};
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire::parts::{List, PartsError, Sum1};
use sakuya_wire_multipath as multipath;
use sakuya_wire_multipath::frame::{
    Frame as MultipathFrame, path_status::PathStatusAvailableFrame,
};
use sakuya_wire_multipath::path_id::{PathId, PathIdError};
use sakuya_wire_v1 as v1;
use sakuya_wire_v1::assert_frame_types_disjoint;
use sakuya_wire_v1::encryption_level::EncryptionLevel;
use sakuya_wire_v1::frame::set::{
    FrameFieldsError, FrameKind, FrameSetPart, Frames, OnlyPart as _, codec::ReadFrameError,
};
use sakuya_wire_v1::frame::write::{DelimitedFrame, FlightClass, FlightClassType, FrameProperties};
use sakuya_wire_v1::role::Role;
use sakuya_wire_v1::transport_error::TransportErrorCode;

use super::candidate_address::CandidateAddressFrame;
use super::candidate_address::codec::ReadCandidateAddressFrameError;
use super::pair_path::codec::ReadPairPathFrameError;
use super::pair_path::{PairAddresses, PairPathFrame};
use super::request_pairing::RequestPairingFrame;
use super::withdraw_candidate_address::WithdrawCandidateAddressFrame;
use super::withdraw_candidate_address::codec::ReadWithdrawCandidateAddressFrameError;
use super::{
    AddressFamily, Frame, FrameType, FrameTypeValue, codec::ReadFieldsError, codec::write_frame,
};
use crate::{Part, WIRE_VERSION, codepoint};

type AllSet = List![v1::Part, multipath::Part, Part];
type YukariFirst = List![Part, v1::Part, multipath::Part];
assert_frame_types_disjoint!(AllSet);
assert_frame_types_disjoint!(YukariFirst);

type ReadError = ReadFrameError<Sum1<ReadFieldsError>>;

fn read_one(encoding: &[u8]) -> Result<Frame, ReadError> {
    let mut frames = Frames::new(encoding, PhantomData::<List![Part]>);
    let frame = frames.next().only_part().expect("non-empty encoding")?;
    assert!(frames.next().is_none(), "expected single frame");
    Ok(frame)
}

fn wire_codepoint(xx: u8) -> [u8; 8] {
    [0xc0, b'y', b'u', b'k', b'a', b'r', b'i', xx]
}

fn assert_round_trip(frame: Frame, expected_xx: u8) -> Vec<u8> {
    let mut encoded = Vec::new();
    write_frame(&mut encoded, frame);
    assert_eq!(encoded.len(), frame.encoded_len());
    assert_eq!(frame.type_value(), codepoint(expected_xx));
    assert!(encoded.starts_with(&wire_codepoint(expected_xx)));
    assert_eq!(read_one(&encoded).unwrap(), frame);
    encoded
}

#[test]
fn codepoints_match_yukari_v0_layout() {
    assert_eq!(WIRE_VERSION, 0);
    for xx in [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x10, 0x20, 0x21,
    ] {
        let mut buf = Vec::new();
        write_var_int(&mut buf, codepoint(xx));
        assert_eq!(buf, wire_codepoint(xx), "xx={xx:#04x}");
    }
}

#[test]
fn all_frames_and_variants_exact_bytes_and_non_shortest_widths() {
    let idx_wide = VarIntField::new(VarInt::from(3u8), VarIntWidth::Four).unwrap();
    let gen_wide = VarIntField::new(VarInt::from(7u8), VarIntWidth::Eight).unwrap();
    let path_wide = VarIntField::new(PathId::new(9), VarIntWidth::Four).unwrap();

    let v4 = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 4433);
    let v6 = SocketAddrV6::new(
        Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0001),
        8443,
        0,
        0,
    );

    // 1. CANDIDATE_ADDRESS: all 6 variants (Relay/Open/Punch x V4/V6)
    for (reachability, base_xx) in [
        (crate::reachability::Reachability::Relay, 0x00u8),
        (crate::reachability::Reachability::Open, 0x02u8),
        (crate::reachability::Reachability::Punch, 0x04u8),
    ] {
        let frame_v4 =
            CandidateAddressFrame::new(reachability, idx_wide, gen_wide, SocketAddr::V4(v4));
        let bytes_v4 = assert_round_trip(frame_v4.into(), base_xx);
        let mut expected_v4 = Vec::new();
        expected_v4.extend_from_slice(&wire_codepoint(base_xx));
        expected_v4.extend_from_slice(&[0x80, 0x00, 0x00, 0x03]); // 4-byte idx = 3
        expected_v4.extend_from_slice(&[0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07]); // 8-byte gen = 7
        expected_v4.extend_from_slice(&[198, 51, 100, 10]);
        expected_v4.extend_from_slice(&4433u16.to_be_bytes());
        assert_eq!(bytes_v4, expected_v4);

        let frame_v6 =
            CandidateAddressFrame::new(reachability, idx_wide, gen_wide, SocketAddr::V6(v6));
        let bytes_v6 = assert_round_trip(frame_v6.into(), base_xx | 1);
        let mut expected_v6 = Vec::new();
        expected_v6.extend_from_slice(&wire_codepoint(base_xx | 1));
        expected_v6.extend_from_slice(&[0x80, 0x00, 0x00, 0x03]);
        expected_v6.extend_from_slice(&[0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07]);
        expected_v6.extend_from_slice(&v6.ip().octets());
        expected_v6.extend_from_slice(&8443u16.to_be_bytes());
        assert_eq!(bytes_v6, expected_v6);
    }

    // 2. WITHDRAW_CANDIDATE_ADDRESS (`C(06)`)
    let withdraw = WithdrawCandidateAddressFrame::new(idx_wide, gen_wide);
    let bytes_withdraw = assert_round_trip(withdraw.into(), 0x06);
    let mut expected_withdraw = Vec::new();
    expected_withdraw.extend_from_slice(&wire_codepoint(0x06));
    expected_withdraw.extend_from_slice(&[0x80, 0x00, 0x00, 0x03]);
    expected_withdraw.extend_from_slice(&[0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07]);
    assert_eq!(bytes_withdraw, expected_withdraw);

    // 3a. PAIR_PATH IPv4 (`C(08)`)
    let v4_client = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 20), 50000);
    let addrs_v4 = PairAddresses::V4 {
        entity: v4,
        client: v4_client,
    };
    assert_eq!(addrs_v4.entity(), SocketAddr::V4(v4));
    assert_eq!(addrs_v4.client(), SocketAddr::V4(v4_client));
    assert_eq!(addrs_v4.family(), AddressFamily::V4);
    let pair_v4 = PairPathFrame::new(path_wide, addrs_v4);
    let bytes_pair_v4 = assert_round_trip(pair_v4.into(), 0x08);
    let mut expected_pair_v4 = Vec::new();
    expected_pair_v4.extend_from_slice(&wire_codepoint(0x08));
    expected_pair_v4.extend_from_slice(&[0x80, 0x00, 0x00, 0x09]); // 4-byte path_id = 9
    expected_pair_v4.extend_from_slice(&[198, 51, 100, 10]);
    expected_pair_v4.extend_from_slice(&4433u16.to_be_bytes());
    expected_pair_v4.extend_from_slice(&[203, 0, 113, 20]);
    expected_pair_v4.extend_from_slice(&50000u16.to_be_bytes());
    assert_eq!(bytes_pair_v4, expected_pair_v4);

    // 3b. PAIR_PATH IPv6 (`C(09)`)
    let v6_client = SocketAddrV6::new(
        Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0002),
        51000,
        0,
        0,
    );
    let addrs_v6 = PairAddresses::V6 {
        entity: v6,
        client: v6_client,
    };
    assert_eq!(addrs_v6.entity(), SocketAddr::V6(v6));
    assert_eq!(addrs_v6.client(), SocketAddr::V6(v6_client));
    assert_eq!(addrs_v6.family(), AddressFamily::V6);
    let pair_v6 = PairPathFrame::new(path_wide, addrs_v6);
    let bytes_pair_v6 = assert_round_trip(pair_v6.into(), 0x09);
    let mut expected_pair_v6 = Vec::new();
    expected_pair_v6.extend_from_slice(&wire_codepoint(0x09));
    expected_pair_v6.extend_from_slice(&[0x80, 0x00, 0x00, 0x09]);
    expected_pair_v6.extend_from_slice(&v6.ip().octets());
    expected_pair_v6.extend_from_slice(&8443u16.to_be_bytes());
    expected_pair_v6.extend_from_slice(&v6_client.ip().octets());
    expected_pair_v6.extend_from_slice(&51000u16.to_be_bytes());
    assert_eq!(bytes_pair_v6, expected_pair_v6);

    // 4. REQUEST_PAIRING (`C(0a)` optional, `C(0b)` required)
    assert!(!RequestPairingFrame::OPTIONAL.is_required());
    assert!(RequestPairingFrame::REQUIRED.is_required());
    let bytes_opt = assert_round_trip(RequestPairingFrame::OPTIONAL.into(), 0x0a);
    assert_eq!(bytes_opt, wire_codepoint(0x0a));
    let bytes_req = assert_round_trip(RequestPairingFrame::REQUIRED.into(), 0x0b);
    assert_eq!(bytes_req, wire_codepoint(0x0b));
}

#[test]
fn truncation_at_every_byte_boundary_is_incomplete_frame_encoding_error() {
    let v4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 1000);
    let v4_client = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), 2000);
    let v6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 3000, 0, 0);
    let v6_client = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 4000, 0, 0);

    let frames: [Frame; 6] = [
        CandidateAddressFrame::new(
            crate::reachability::Reachability::Open,
            VarIntField::shortest(VarInt::from(1u8)),
            VarIntField::shortest(VarInt::from(2u8)),
            SocketAddr::V4(v4),
        )
        .into(),
        CandidateAddressFrame::new(
            crate::reachability::Reachability::Punch,
            VarIntField::shortest(VarInt::from(1u8)),
            VarIntField::shortest(VarInt::from(2u8)),
            SocketAddr::V6(v6),
        )
        .into(),
        WithdrawCandidateAddressFrame::new(
            VarIntField::shortest(VarInt::from(1u8)),
            VarIntField::shortest(VarInt::from(2u8)),
        )
        .into(),
        PairPathFrame::new(
            VarIntField::shortest(PathId::new(1)),
            PairAddresses::V4 {
                entity: v4,
                client: v4_client,
            },
        )
        .into(),
        PairPathFrame::new(
            VarIntField::shortest(PathId::new(1)),
            PairAddresses::V6 {
                entity: v6,
                client: v6_client,
            },
        )
        .into(),
        RequestPairingFrame::REQUIRED.into(),
    ];

    for frame in frames {
        let mut encoded = Vec::new();
        write_frame(&mut encoded, frame);
        for len in 1..encoded.len() {
            let err = read_one(&encoded[..len]).unwrap_err();
            assert!(err.is_incomplete(), "frame={frame:?}, len={len}");
            assert_eq!(
                err.transport_error_code(),
                TransportErrorCode::FRAME_ENCODING_ERROR,
                "frame={frame:?}, len={len}"
            );
            if len >= 8 {
                assert_eq!(err.frame_type(), Some(frame.type_value()));
            } else {
                assert_eq!(err.frame_type(), None);
            }
        }
    }

    // Field-specific error variants for CANDIDATE_ADDRESS (1-byte index=0, 1-byte gen=0, V4)
    let mut ca = Vec::new();
    write_frame(
        &mut ca,
        CandidateAddressFrame::new(
            crate::reachability::Reachability::Relay,
            VarIntField::shortest(VarInt::ZERO),
            VarIntField::shortest(VarInt::ZERO),
            SocketAddr::V4(v4),
        )
        .into(),
    );
    // 8B type | 1B index (8..9) | 1B gen (9..10) | 4B ip (10..14) | 2B port (14..16)
    assert!(matches!(
        read_one(&ca[..8]).unwrap_err(),
        ReadFrameError::Fields {
            source: PartsError(Sum1::V0(ReadFieldsError::CandidateAddress {
                source: ReadCandidateAddressFrameError::Index { .. },
                ..
            }))
        }
    ));
    assert!(matches!(
        read_one(&ca[..9]).unwrap_err(),
        ReadFrameError::Fields {
            source: PartsError(Sum1::V0(ReadFieldsError::CandidateAddress {
                source: ReadCandidateAddressFrameError::Generation { .. },
                ..
            }))
        }
    ));
    assert!(matches!(
        read_one(&ca[..13]).unwrap_err(),
        ReadFrameError::Fields {
            source: PartsError(Sum1::V0(ReadFieldsError::CandidateAddress {
                source: ReadCandidateAddressFrameError::Address { .. },
                ..
            }))
        }
    ));
    assert!(matches!(
        read_one(&ca[..15]).unwrap_err(),
        ReadFrameError::Fields {
            source: PartsError(Sum1::V0(ReadFieldsError::CandidateAddress {
                source: ReadCandidateAddressFrameError::Port { .. },
                ..
            }))
        }
    ));

    // Field-specific error variants for WITHDRAW_CANDIDATE_ADDRESS
    let mut wc = Vec::new();
    write_frame(
        &mut wc,
        WithdrawCandidateAddressFrame::new(
            VarIntField::shortest(VarInt::ZERO),
            VarIntField::shortest(VarInt::ZERO),
        )
        .into(),
    );
    assert!(matches!(
        read_one(&wc[..8]).unwrap_err(),
        ReadFrameError::Fields {
            source: PartsError(Sum1::V0(ReadFieldsError::WithdrawCandidateAddress {
                source: ReadWithdrawCandidateAddressFrameError::Index { .. }
            }))
        }
    ));
    assert!(matches!(
        read_one(&wc[..9]).unwrap_err(),
        ReadFrameError::Fields {
            source: PartsError(Sum1::V0(ReadFieldsError::WithdrawCandidateAddress {
                source: ReadWithdrawCandidateAddressFrameError::Generation { .. }
            }))
        }
    ));

    // Field-specific error variants for PAIR_PATH V4 (8B type | 1B path_id | 4B ip | 2B port | 4B ip | 2B port)
    let mut pp = Vec::new();
    write_frame(
        &mut pp,
        PairPathFrame::new(
            VarIntField::shortest(PathId::ZERO),
            PairAddresses::V4 {
                entity: v4,
                client: v4_client,
            },
        )
        .into(),
    );
    assert!(matches!(
        read_one(&pp[..8]).unwrap_err(),
        ReadFrameError::Fields {
            source: PartsError(Sum1::V0(ReadFieldsError::PairPath {
                source: ReadPairPathFrameError::PathId {
                    source: ReadVarIntFieldError::VarInt { .. }
                },
                ..
            }))
        }
    ));
    assert!(matches!(
        read_one(&pp[..12]).unwrap_err(),
        ReadFrameError::Fields {
            source: PartsError(Sum1::V0(ReadFieldsError::PairPath {
                source: ReadPairPathFrameError::EntityAddress { .. },
                ..
            }))
        }
    ));
    assert!(matches!(
        read_one(&pp[..14]).unwrap_err(),
        ReadFrameError::Fields {
            source: PartsError(Sum1::V0(ReadFieldsError::PairPath {
                source: ReadPairPathFrameError::EntityPort { .. },
                ..
            }))
        }
    ));
    assert!(matches!(
        read_one(&pp[..18]).unwrap_err(),
        ReadFrameError::Fields {
            source: PartsError(Sum1::V0(ReadFieldsError::PairPath {
                source: ReadPairPathFrameError::ClientAddress { .. },
                ..
            }))
        }
    ));
    assert!(matches!(
        read_one(&pp[..20]).unwrap_err(),
        ReadFrameError::Fields {
            source: PartsError(Sum1::V0(ReadFieldsError::PairPath {
                source: ReadPairPathFrameError::ClientPort { .. },
                ..
            }))
        }
    ));
}

#[test]
fn pair_path_id_above_u32_max_maps_to_protocol_violation() {
    let bad_path = VarInt::new(u64::from(u32::MAX) + 1).unwrap();
    for (xx, expected_family) in [(0x08u8, AddressFamily::V4), (0x09u8, AddressFamily::V6)] {
        let mut buf = Vec::new();
        write_var_int(&mut buf, codepoint(xx));
        write_var_int(&mut buf, bad_path);
        let err = read_one(&buf).unwrap_err();
        assert!(!err.is_incomplete());
        assert_eq!(
            err.transport_error_code(),
            TransportErrorCode::PROTOCOL_VIOLATION
        );
        assert_eq!(err.frame_type(), Some(codepoint(xx)));
        let ReadFrameError::Fields {
            source: PartsError(Sum1::V0(fields_err)),
        } = err
        else {
            panic!("expected Fields error for xx={xx:#x}");
        };
        assert_eq!(
            fields_err.transport_error_code(),
            TransportErrorCode::PROTOCOL_VIOLATION
        );
        assert!(!fields_err.is_incomplete());
        assert!(matches!(
            fields_err,
            ReadFieldsError::PairPath {
                family,
                source: ReadPairPathFrameError::PathId {
                    source: ReadVarIntFieldError::Value {
                        source: PathIdError { .. },
                        ..
                    }
                }
            } if family == expected_family
        ));
    }
}

#[test]
fn frame_properties_unclaimed_slot_07_and_mixed_packet_stream() {
    let kinds = [
        (FrameType::CandidateAddress, true, false),
        (FrameType::WithdrawCandidateAddress, true, false),
        (FrameType::PairPath, false, true),
        (FrameType::RequestPairing, true, false),
    ];

    for (kind, client_recv, server_recv) in kinds {
        assert!(kind.is_ack_eliciting(), "{kind:?}");
        assert!(kind.counts_in_flight(), "{kind:?}");
        assert!(!kind.is_probing(), "{kind:?}");
        assert_eq!(kind.receivable_by(Role::Client), client_recv, "{kind:?}");
        assert_eq!(kind.receivable_by(Role::Server), server_recv, "{kind:?}");
        for (level, expected) in [
            (EncryptionLevel::Initial, false),
            (EncryptionLevel::ZeroRtt, false),
            (EncryptionLevel::Handshake, false),
            (EncryptionLevel::OneRtt, true),
        ] {
            assert_eq!(kind.can_appear_in(level), expected, "{kind:?} @ {level:?}");
        }
    }

    const {
        assert!(<CandidateAddressFrame as FrameProperties>::ACK_ELICITING);
        assert!(<WithdrawCandidateAddressFrame as FrameProperties>::ACK_ELICITING);
        assert!(<PairPathFrame as FrameProperties>::ACK_ELICITING);
        assert!(<RequestPairingFrame as FrameProperties>::ACK_ELICITING);
        assert!(!CandidateAddressFrame::EXPANDS_DATAGRAM);
        assert!(!WithdrawCandidateAddressFrame::EXPANDS_DATAGRAM);
        assert!(!PairPathFrame::EXPANDS_DATAGRAM);
        assert!(!RequestPairingFrame::EXPANDS_DATAGRAM);
    }
    assert_eq!(
        <CandidateAddressFrame as FrameProperties>::Class::FLIGHT_CLASS,
        FlightClass::InFlight
    );
    assert_eq!(
        <WithdrawCandidateAddressFrame as FrameProperties>::Class::FLIGHT_CLASS,
        FlightClass::InFlight
    );
    assert_eq!(
        <PairPathFrame as FrameProperties>::Class::FLIGHT_CLASS,
        FlightClass::InFlight
    );
    assert_eq!(
        <RequestPairingFrame as FrameProperties>::Class::FLIGHT_CLASS,
        FlightClass::InFlight
    );

    // Claimed Frame Type values: 0x00..=0x06 and 0x08..=0x0b
    for xx in (0x00u8..=0x06).chain(0x08u8..=0x0b) {
        let vi = codepoint(xx);
        assert!(Part::FRAME_TYPE_VALUES.contains(vi));
        assert!(Part::type_value_of(vi).is_some());
        assert_eq!(FrameTypeValue::of(vi).unwrap().get(), vi);
    }

    // Slot 0x07 and neighbors must NOT be claimed
    for xx in [0x07u8, 0x0c, 0x10, 0x20] {
        let vi = codepoint(xx);
        assert!(!Part::FRAME_TYPE_VALUES.contains(vi));
        assert!(Part::type_value_of(vi).is_none());
        assert!(FrameTypeValue::of(vi).is_none());
    }
    let reserved_07 = wire_codepoint(0x07);
    let err = read_one(&reserved_07).unwrap_err();
    assert!(matches!(err, ReadFrameError::UnknownType { .. }));
    assert!(!err.is_incomplete());
    assert_eq!(
        err.transport_error_code(),
        TransportErrorCode::FRAME_ENCODING_ERROR
    );

    // Non-shortest encoding of a Yukari frame type is rejected as LongerTypeEncoding
    // (0x0079_756b_6172_6900 already needs 8 bytes, so shortest is 8 bytes; verify normal mixed stream).
    let mut pkt = BytesMut::new();
    let cand = CandidateAddressFrame::new(
        crate::reachability::Reachability::Open,
        VarIntField::shortest(VarInt::from(0u8)),
        VarIntField::shortest(VarInt::from(1u8)),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 443)),
    );
    cand.write_to(&mut pkt);
    let mp_status = PathStatusAvailableFrame::new(
        VarIntField::shortest(PathId::new(1)),
        VarIntField::shortest(VarInt::from(2u8)),
    );
    mp_status.write_to(&mut pkt);
    RequestPairingFrame::REQUIRED.write_to(&mut pkt);
    write_var_int_field(&mut pkt, VarIntField::shortest(VarInt::from(1u8))); // v1 PING

    let mut frames = Frames::new(pkt.as_ref(), PhantomData::<AllSet>);
    let f1 = frames.next().unwrap().unwrap();
    let decoded1: Frame = sakuya_wire::parts::uninject(f1).ok().unwrap();
    assert_eq!(decoded1, Frame::CandidateAddress(cand));

    let f2 = frames.next().unwrap().unwrap();
    let decoded2: MultipathFrame = sakuya_wire::parts::uninject(f2).ok().unwrap();
    assert_eq!(decoded2, MultipathFrame::PathStatusAvailable(mp_status));

    let f3 = frames.next().unwrap().unwrap();
    let decoded3: Frame = sakuya_wire::parts::uninject(f3).ok().unwrap();
    assert_eq!(
        decoded3,
        Frame::RequestPairing(RequestPairingFrame::REQUIRED)
    );

    let f4 = frames.next().unwrap().unwrap();
    assert!(matches!(
        sakuya_wire::parts::get::<v1::frame::FrameRun<&[u8]>, _, _>(&f4),
        Some(v1::frame::FrameRun::Ping(_))
    ));
    assert!(frames.next().is_none());
}

#[test]
fn frame_type_checks_the_full_value_before_narrowing() {
    for offset in 0..=u8::MAX {
        let value = codepoint(offset);
        assert_eq!(
            FrameTypeValue::of(value).is_some(),
            Part::FRAME_TYPE_VALUES.contains(value)
        );
        for raw in [value.get() - 256, value.get() + 256] {
            let other = VarInt::new(raw).unwrap();
            assert_eq!(FrameTypeValue::of(other), None);
            assert!(!Part::FRAME_TYPE_VALUES.contains(other));
        }
    }
}
