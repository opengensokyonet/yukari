//! The transport parameters of the yukari extension, read with
//! `sakuya_wire_v1`, against a decoding written from RFC 9000 §18 and §2 of
//! the wire format (`specifications/yukari/wire-format.md`).
//!
//! Input: one octet of mode, then the rest.
//!
//! - Bit 0 of the mode: the sender, client or server.
//! - Bit 1: the list of parts, the extension alone or version 1 and the
//!   extension.
//! - Bit 2 clear: the rest is the encoded parameters. Bit 2 set: the rest is
//!   a list of items `kind, len, octets`. The two low bits of `kind` pick the
//!   ID: that of `max_candidate_addresses`, the other six bits of `kind` in
//!   one octet or in two, or none, so that the octets stand alone. The four
//!   low bits of `len` count the octets of the value; bit 7 declares one
//!   octet more than follow, bit 6 one fewer, bit 5 encodes the length in
//!   two octets.
//!
//! Properties:
//!
//! - the reader and the reference agree on the value of
//!   `max_candidate_addresses` and on the unknown parameters, or on the
//!   failure and the ID it is about;
//! - what was read writes back to the shortest encoding of the reference, its
//!   `encoded_len` is that length, and it reads back the same;
//! - read as remembered for 0-RTT, the same parameters leave no
//!   `max_candidate_addresses`, and fail as they do when a server sends them.
//!
//! With version 1 in the list, the value rules of its parameters are not this
//! target's: a rejection of such a value, or of its sender, is not compared.
//! Accepted input with a parameter of version 1 is compared but for that
//! parameter and the written octets.

#![no_main]

mod reference;

use core::marker::PhantomData;

use libfuzzer_sys::fuzz_target;
use reference::{CODE_POINTS, put_var_int, take, var_int};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::List;
use sakuya_wire_v1::{
    parameters::{UnknownParameter, codec::ReadParametersError},
    role::Role,
    transport_parameters::{
        TransportParameters,
        codec::{
            ReadTransportParametersError, read_remembered_transport_parameters,
            read_transport_parameters, write_transport_parameters,
        },
    },
};
use yukari_wire::{Part, transport_parameter::MaxCandidateAddresses};

/// The ID of `max_candidate_addresses` (wire format §9).
const MAXIMUM: u64 = CODE_POINTS | 0x10;
/// RFC 9000 §18.2: the IDs of version 1 are 0x00 to 0x10.
const VERSION_1: u64 = 0x10;

#[derive(Debug, Default, PartialEq, Eq)]
struct Parameters {
    maximum: Option<u64>,
    unknown: Vec<(u64, Vec<u8>)>,
}

#[derive(Debug)]
enum Failure {
    /// The input ends in an ID.
    Id,
    /// The input ends in the length of this parameter.
    Length(u64),
    /// The input ends in the value of this parameter.
    Value(u64),
    /// RFC 9000 §7.4: the parameter appears twice.
    Duplicate(u64),
    /// `max_candidate_addresses` whose value is not one integer above zero
    /// (§2; RFC 9000 §7.4 for a value longer or shorter than its integer).
    Invalid,
    /// A second `max_candidate_addresses` whose value is also invalid; either
    /// rule may be reported.
    DuplicateInvalid,
}

/// Reads the parameters; `version_1` receives whether one of the IDs of
/// version 1 is among them.
fn decode(mut input: &[u8], version_1: &mut bool) -> Result<Parameters, Failure> {
    let mut parameters = Parameters::default();
    while !input.is_empty() {
        let (id, _) = var_int(&mut input).ok_or(Failure::Id)?;
        *version_1 |= id <= VERSION_1;
        let (len, _) = var_int(&mut input).ok_or(Failure::Length(id))?;
        let len = usize::try_from(len).map_err(|_| Failure::Value(id))?;
        let mut value = take(&mut input, len).ok_or(Failure::Value(id))?;
        if id == MAXIMUM {
            let integer = match var_int(&mut value) {
                Some((integer, _)) if value.is_empty() && integer > 0 => Some(integer),
                _ => None,
            };
            match (parameters.maximum, integer) {
                (None, Some(integer)) => parameters.maximum = Some(integer),
                (None, None) => return Err(Failure::Invalid),
                (Some(_), Some(_)) => return Err(Failure::Duplicate(id)),
                (Some(_), None) => return Err(Failure::DuplicateInvalid),
            }
        } else if parameters.unknown.iter().any(|&(seen, _)| seen == id) {
            return Err(Failure::Duplicate(id));
        } else {
            parameters.unknown.push((id, value.to_vec()));
        }
    }
    Ok(parameters)
}

/// The encoding with every integer at its shortest.
fn encode(parameters: &Parameters) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(maximum) = parameters.maximum {
        let mut value = Vec::new();
        put_var_int(&mut value, maximum);
        put_var_int(&mut out, MAXIMUM);
        put_var_int(&mut out, value.len() as u64);
        out.extend_from_slice(&value);
    }
    for (id, value) in &parameters.unknown {
        put_var_int(&mut out, *id);
        put_var_int(&mut out, value.len() as u64);
        out.extend_from_slice(value);
    }
    out
}

/// Runs the reader with one list of parts and compares.
macro_rules! check {
    ($list:ty, $input:expr, $sender:expr, $with_version_1:expr) => {{
        let input: &[u8] = $input;
        let mut present = false;
        let expected = decode(input, &mut present);
        // Whether parameters of version 1 have rules the reference leaves out.
        let foreign = $with_version_1 && present;

        #[allow(clippy::type_complexity)]
        fn read(
            mut source: &[u8],
            sender: Role,
        ) -> Result<(TransportParameters<&[u8], $list>, usize), ReadTransportParametersError<$list>>
        {
            read_transport_parameters(&mut source, sender, PhantomData::<$list>)
                .map(|parameters| (parameters, source.len()))
        }
        match read(input, $sender) {
            Ok((parameters, left)) => {
                assert_eq!(left, 0, "the whole input");
                let got = describe(
                    parameters.get::<MaxCandidateAddresses, _>(),
                    &parameters.unknown,
                );
                let mut expected = expected.unwrap_or_else(|failure| {
                    panic!("read {got:?}, the reference fails with {failure:?}")
                });
                if foreign {
                    expected.unknown.retain(|&(id, _)| id > VERSION_1);
                }
                assert_eq!(got, expected);

                let length = parameters.encoded_len();
                let mut written = Vec::new();
                write_transport_parameters(&mut written, parameters, $sender)
                    .expect("read parameters can be written");
                assert_eq!(written.len(), length);
                if !foreign {
                    assert_eq!(written, encode(&expected));
                }
                let (again, _) = read(&written, $sender).expect("written parameters read");
                assert_eq!(
                    describe(again.get::<MaxCandidateAddresses, _>(), &again.unknown),
                    expected
                );
            }
            Err(error) => {
                let id = error.id().map(VarInt::get);
                if let ReadParametersError::InvalidValue { .. } = error {
                    assert_eq!(
                        error.value_error::<MaxCandidateAddresses>().is_some(),
                        id == Some(MAXIMUM)
                    );
                }
                // The value rules of version 1, which the reference leaves
                // out; a source cut short and a repeated parameter are not
                // among them.
                let of_version_1 = $with_version_1
                    && matches!(
                        error,
                        ReadParametersError::InvalidValue { .. }
                            | ReadParametersError::NotAdmitted { .. }
                    )
                    && id.is_some_and(|id| id <= VERSION_1);
                if !of_version_1 {
                    let failure = match expected {
                        Ok(expected) => panic!("{error:?}, the reference reads {expected:?}"),
                        Err(failure) => failure,
                    };
                    let agrees = match (&error, &failure) {
                        (ReadParametersError::Id { .. }, Failure::Id) => true,
                        (ReadParametersError::Length { .. }, &Failure::Length(expected))
                        | (ReadParametersError::Value { .. }, &Failure::Value(expected))
                        | (ReadParametersError::Duplicate { .. }, &Failure::Duplicate(expected)) => {
                            id == Some(expected)
                        }
                        (ReadParametersError::InvalidValue { .. }, Failure::Invalid)
                        | (
                            ReadParametersError::InvalidValue { .. }
                            | ReadParametersError::Duplicate { .. },
                            Failure::DuplicateInvalid,
                        ) => id == Some(MAXIMUM),
                        _ => false,
                    };
                    assert!(agrees, "{error:?}, the reference {failure:?}");
                    assert_eq!(
                        error.is_incomplete(),
                        matches!(
                            failure,
                            Failure::Id | Failure::Length(_) | Failure::Value(_)
                        )
                    );
                }
            }
        }

        let as_server = read(input, Role::Server).is_ok();
        let mut source = input;
        let remembered =
            read_remembered_transport_parameters(&mut source, PhantomData::<$list>);
        assert_eq!(remembered.is_ok(), as_server);
        remembered.ok()
    }};
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let input = if mode & 4 == 0 {
        rest.to_vec()
    } else {
        expand(rest)
    };
    let sender = if mode & 1 == 0 {
        Role::Client
    } else {
        Role::Server
    };
    if mode & 2 == 0 {
        if let Some(slots) = check!(List![Part], &input, sender, false) {
            // §2 and the crate: `max_candidate_addresses` is not remembered.
            assert_eq!(
                slots,
                TransportParameters::<&[u8], List![Part]>::new().known
            );
        }
    } else {
        check!(List![sakuya_wire_v1::Part, Part], &input, sender, true);
    }
});

fn describe(
    maximum: Option<&MaxCandidateAddresses>,
    unknown: &[UnknownParameter<&[u8]>],
) -> Parameters {
    Parameters {
        maximum: maximum.map(|maximum| maximum.get().get()),
        unknown: unknown
            .iter()
            .map(|parameter| (parameter.id.get(), parameter.value.to_vec()))
            .collect(),
    }
}

/// The encoded parameters that a list of items stands for.
fn expand(mut items: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let [kind, len, rest @ ..] = items {
        let (value, rest) = rest.split_at(rest.len().min(usize::from(len & 0x0f)));
        items = rest;
        let short = kind >> 2;
        match kind & 3 {
            0 => put_var_int(&mut out, MAXIMUM),
            1 => out.push(short),
            2 => out.extend_from_slice(&[0x40, short]),
            _ => {
                out.extend_from_slice(value);
                continue;
            }
        }
        let declared =
            (value.len() + usize::from(len >> 7)).saturating_sub(usize::from(len >> 6 & 1));
        if len & 0x20 == 0 {
            out.push(declared as u8);
        } else {
            out.extend_from_slice(&[0x40, declared as u8]);
        }
        out.extend_from_slice(value);
    }
    out
}
