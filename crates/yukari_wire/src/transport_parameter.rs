//! Yukari transport parameters.
//!
//! Defines [`MaxCandidateAddresses`] (`max_candidate_addresses`, `C(10)`).

use bytes::{Buf, BufMut};
use sakuya_var_int::VarInt;
use sakuya_var_int::codec::ReadVarIntFieldError;
use sakuya_wire_v1::parameters::{KeyedParameter, ReadValueError, ValueSource};
use sakuya_wire_v1::transport_parameters::integer::codec::{
    read_integer_value, write_integer_value,
};
use sakuya_wire_v1::transport_parameters::{
    RememberedForZeroRtt, SentBy, TransportParameterAttributes, TransportParameterSpace,
};
use snafu::Snafu;

use crate::codepoint;

/// `max_candidate_addresses` (`C(10)`): the maximum number of active candidate
/// addresses a client is willing to accept simultaneously.
///
/// Must be strictly greater than `0`; decoding `0` fails with
/// `TRANSPORT_PARAMETER_ERROR`. Has no [`Default`]. Only a client sends this
/// parameter (`SentBy::Either` is set here, and a client receiving it must
/// reject it by role at the connection layer with `TRANSPORT_PARAMETER_ERROR`).
/// It MUST NOT be remembered for 0-RTT ([`RememberedForZeroRtt::Prohibited`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MaxCandidateAddresses(VarInt);

impl MaxCandidateAddresses {
    /// Constructs a `max_candidate_addresses` parameter with `value`.
    ///
    /// # Errors
    ///
    /// [`MaxCandidateAddressesZeroError`] if `value` is `0`.
    pub const fn new(value: VarInt) -> Result<Self, MaxCandidateAddressesZeroError> {
        if value.get() == 0 {
            return Err(MaxCandidateAddressesZeroError);
        }
        Ok(Self(value))
    }

    /// The advertised maximum number of candidate addresses.
    pub const fn get(self) -> VarInt {
        self.0
    }
}

impl TryFrom<VarInt> for MaxCandidateAddresses {
    type Error = MaxCandidateAddressesZeroError;

    fn try_from(value: VarInt) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<MaxCandidateAddresses> for VarInt {
    fn from(parameter: MaxCandidateAddresses) -> Self {
        parameter.0
    }
}

impl KeyedParameter for MaxCandidateAddresses {
    type Space = TransportParameterSpace;
    type ValueError = ReadValueError<ReadVarIntFieldError<MaxCandidateAddressesZeroError>>;

    const ID: VarInt = codepoint(0x10);
    const ATTRIBUTES: TransportParameterAttributes = TransportParameterAttributes {
        // Sent only by a client; the connection layer rejects it by role if a
        // client receives it (`TRANSPORT_PARAMETER_ERROR`).
        sent_by: SentBy::Either,
        remembered_for_zero_rtt: RememberedForZeroRtt::Prohibited,
    };

    fn read_value<D: Buf>(value: &mut ValueSource<D>) -> Result<Self, Self::ValueError> {
        read_integer_value(value).map_err(|source| ReadValueError::Content { source })
    }

    fn value_len(&self) -> usize {
        VarInt::from(*self).encoded_len()
    }

    fn write_value<B: BufMut>(&self, dst: &mut B) {
        write_integer_value(dst, *self);
    }
}

/// `max_candidate_addresses` was `0`, which is prohibited.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("max_candidate_addresses must be nonzero"))]
pub struct MaxCandidateAddressesZeroError;

#[cfg(test)]
mod tests {
    use super::{MaxCandidateAddresses, MaxCandidateAddressesZeroError};
    use crate::{Part, codepoint};
    use core::marker::PhantomData;
    use sakuya_var_int::VarInt;
    use sakuya_var_int::codec::{ReadVarIntFieldError, write_var_int};
    use sakuya_wire::parts::List;
    use sakuya_wire_multipath as multipath;
    use sakuya_wire_v1 as v1;
    use sakuya_wire_v1::assert_parameters_distinct;
    use sakuya_wire_v1::parameters::{
        KeyedParameter, ParameterSpace, ReadValueError, UnknownParameter,
        codec::ReadParametersError,
    };
    use sakuya_wire_v1::role::Role;
    use sakuya_wire_v1::transport_error::TransportErrorCode;
    use sakuya_wire_v1::transport_parameters::{
        RememberedForZeroRtt, SentBy, TransportParameterList, TransportParameterSpace,
        TransportParameters,
        codec::{
            ReadTransportParametersError, read_transport_parameters, write_transport_parameters,
        },
    };

    type AllParts = List![v1::Part, multipath::Part, Part];
    type YukariFirst = List![Part, v1::Part, multipath::Part];

    assert_parameters_distinct!(TransportParameterSpace, TransportParameterList<AllParts>);
    assert_parameters_distinct!(TransportParameterSpace, TransportParameterList<YukariFirst>);

    fn read_params(
        mut input: &[u8],
        sender: Role,
    ) -> Result<TransportParameters<&[u8], AllParts>, ReadTransportParametersError<AllParts>> {
        read_transport_parameters(&mut input, sender, PhantomData::<AllParts>)
    }

    #[test]
    fn attributes_id_and_round_trip() {
        assert_eq!(MaxCandidateAddresses::ID, codepoint(0x10));
        assert_eq!(MaxCandidateAddresses::ATTRIBUTES.sent_by, SentBy::Either);
        assert_eq!(
            MaxCandidateAddresses::ATTRIBUTES.remembered_for_zero_rtt,
            RememberedForZeroRtt::Prohibited
        );

        let mut id_bytes = Vec::new();
        write_var_int(&mut id_bytes, MaxCandidateAddresses::ID);
        assert_eq!(id_bytes, [0xc0, 0x79, 0x75, 0x6b, 0x61, 0x72, 0x69, 0x10]);

        for raw in [1u64, 16, VarInt::MAX.get()] {
            let value = VarInt::new(raw).unwrap();
            let param = MaxCandidateAddresses::new(value).unwrap();
            assert_eq!(param.get(), value);
            assert_eq!(MaxCandidateAddresses::try_from(value), Ok(param));
            assert_eq!(VarInt::from(param), value);

            let mut params = TransportParameters::<&[u8], AllParts>::new();
            params.set(param);
            let mut encoded = Vec::new();
            write_transport_parameters(&mut encoded, params.clone(), Role::Client).unwrap();
            assert_eq!(encoded.len(), params.encoded_len());
            assert!(encoded.starts_with(&id_bytes));

            let decoded = read_params(&encoded, Role::Client).unwrap();
            assert_eq!(
                decoded.get::<MaxCandidateAddresses, _>().map(|p| p.get()),
                Some(value)
            );
            assert!(decoded.unknown.is_empty());
        }
    }

    #[test]
    fn rejects_zero_and_duplicates() {
        assert_eq!(
            MaxCandidateAddresses::new(VarInt::ZERO),
            Err(MaxCandidateAddressesZeroError)
        );
        assert_eq!(
            MaxCandidateAddresses::try_from(VarInt::ZERO),
            Err(MaxCandidateAddressesZeroError)
        );

        let mut input = Vec::new();
        write_var_int(&mut input, MaxCandidateAddresses::ID);
        input.extend_from_slice(&[0x01, 0x00]); // length 1, value 0
        let err = read_params(&input, Role::Client).unwrap_err();
        assert!(!err.is_incomplete());
        assert_eq!(
            TransportParameterSpace::ERROR_CODE,
            TransportErrorCode::TRANSPORT_PARAMETER_ERROR
        );
        assert!(matches!(
            err.value_error::<MaxCandidateAddresses>(),
            Some(ReadValueError::Content {
                source: ReadVarIntFieldError::Value {
                    source: MaxCandidateAddressesZeroError,
                    ..
                }
            })
        ));

        // Duplicate parameter
        let mut dup = Vec::new();
        write_var_int(&mut dup, MaxCandidateAddresses::ID);
        dup.extend_from_slice(&[0x01, 0x01]);
        write_var_int(&mut dup, MaxCandidateAddresses::ID);
        dup.extend_from_slice(&[0x01, 0x02]);
        let err = read_params(&dup, Role::Client).unwrap_err();
        assert!(matches!(
            err,
            ReadParametersError::Duplicate { source } if source.id() == MaxCandidateAddresses::ID
        ));
    }

    #[test]
    fn absent_without_part_is_unknown() {
        let mut input = Vec::new();
        write_var_int(&mut input, MaxCandidateAddresses::ID);
        input.extend_from_slice(&[0x01, 0x04]);
        let mut slice = input.as_slice();
        let params =
            read_transport_parameters(&mut slice, Role::Client, PhantomData::<List![v1::Part]>)
                .unwrap();
        assert_eq!(
            params.unknown,
            [UnknownParameter::new(
                MaxCandidateAddresses::ID,
                &[0x04][..]
            )]
        );
    }
}
