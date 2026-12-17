//! Yukari transport error codes (`C(20)..=C(21)`).
//!
//! These [`TransportErrorCode`] constants identify protocol failures defined by
//! the Yukari NAT traversal extension.

use crate::codepoint;
use sakuya_wire_v1::transport_error::TransportErrorCode;

/// `PAIRING_REQUIRED` (`C(20)`): the entity closes the connection (in
/// `CONNECTION_CLOSE`) when pairing was required and the client did not pair
/// in time according to the application's policy.
pub const PAIRING_REQUIRED: TransportErrorCode = TransportErrorCode::new(codepoint(0x20));

/// `CANDIDATE_ADDRESS_WITHDRAWN` (`C(21)`): used in `PATH_ABANDON` when a
/// `PAIR_PATH` references an address not in the entity's current candidate
/// table, or when the entity explicitly abandons a path after withdrawing its
/// candidate address.
pub const CANDIDATE_ADDRESS_WITHDRAWN: TransportErrorCode =
    TransportErrorCode::new(codepoint(0x21));

#[cfg(test)]
mod tests {
    use super::{CANDIDATE_ADDRESS_WITHDRAWN, PAIRING_REQUIRED};
    use crate::codepoint;
    use sakuya_var_int::codec::write_var_int;

    #[test]
    fn error_code_values_and_wire_bytes() {
        assert_eq!(PAIRING_REQUIRED.get(), codepoint(0x20));
        assert_eq!(CANDIDATE_ADDRESS_WITHDRAWN.get(), codepoint(0x21));

        for (code, xx) in [
            (PAIRING_REQUIRED, 0x20u8),
            (CANDIDATE_ADDRESS_WITHDRAWN, 0x21u8),
        ] {
            let mut buf = Vec::new();
            write_var_int(&mut buf, code.get());
            assert_eq!(buf, [0xc0, 0x79, 0x75, 0x6b, 0x61, 0x72, 0x69, xx]);
        }
    }
}
