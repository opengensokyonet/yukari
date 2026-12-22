//! The datagram that registers the entity with a forwarder.
//!
//! It is [`REGISTRATION_PREFIX`] followed by the bytes of the token, up to the
//! end of the datagram. A datagram that starts with the prefix is always a
//! registration, whether or not its token is right: a forwarder never passes
//! it on.

use core::fmt;

use snafu::{Snafu, ensure};

/// The bytes every registration datagram starts with.
pub const REGISTRATION_PREFIX: &[u8] = b"yukari-forwarder-registration:";

/// The longest registration datagram, prefix and token together.
pub const MAX_REGISTRATION_LEN: usize = 256;

/// The longest token, in bytes.
pub const MAX_TOKEN_LEN: usize = MAX_REGISTRATION_LEN - REGISTRATION_PREFIX.len();

/// The secret a registration must carry, of 1 to [`MAX_TOKEN_LEN`] bytes.
///
/// It travels as it is in the registration datagram, so it only keeps out
/// those who cannot see that datagram. Its `Debug` form does not show it.
#[derive(Clone)]
pub struct RegistrationToken(Box<[u8]>);

impl RegistrationToken {
    /// The token made of `bytes`.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, RegistrationTokenError> {
        let bytes = bytes.into();
        ensure!(!bytes.is_empty(), EmptySnafu);
        ensure!(
            bytes.len() <= MAX_TOKEN_LEN,
            TooLongSnafu {
                len: OversizedTokenLen(bytes.len())
            }
        );
        Ok(Self(bytes.into_boxed_slice()))
    }

    /// The datagram that registers its sender with a forwarder that holds
    /// this token.
    pub fn registration_datagram(&self) -> Vec<u8> {
        [REGISTRATION_PREFIX, &self.0].concat()
    }

    /// What `datagram` is to a forwarder that holds this token.
    pub fn recognize(&self, datagram: &[u8]) -> Recognition {
        match datagram.strip_prefix(REGISTRATION_PREFIX) {
            None => Recognition::NotRegistration,
            Some(presented) if self.matches(presented) => Recognition::Accepted,
            Some(_) => Recognition::Rejected,
        }
    }

    /// Looks at every byte of the token whatever `presented` holds, so that
    /// the time taken does not tell how much of a guess was right.
    fn matches(&self, presented: &[u8]) -> bool {
        let mut difference = u8::from(presented.len() != self.0.len());
        for (index, expected) in self.0.iter().enumerate() {
            difference |= expected ^ presented.get(index).copied().unwrap_or(0);
        }
        difference == 0
    }
}

impl fmt::Debug for RegistrationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegistrationToken(..)")
    }
}

/// What a datagram is to a forwarder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recognition {
    /// It does not start with the prefix.
    NotRegistration,
    /// A registration with the right token.
    Accepted,
    /// A registration with another token.
    Rejected,
}

/// Bytes that cannot be a [`RegistrationToken`].
#[derive(Debug, Snafu)]
pub enum RegistrationTokenError {
    /// There are no bytes.
    #[snafu(display("the token is empty; use 1 to {MAX_TOKEN_LEN} bytes"))]
    Empty,
    /// There are more bytes than [`MAX_TOKEN_LEN`].
    #[snafu(display(
        "the token is {} bytes; use at most {MAX_TOKEN_LEN}",
        len.get()
    ))]
    TooLong {
        /// How long the rejected token was.
        len: OversizedTokenLen,
    },
}

/// A length above [`MAX_TOKEN_LEN`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OversizedTokenLen(usize);

impl OversizedTokenLen {
    /// The length in bytes.
    pub fn get(self) -> usize {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(bytes: &str) -> RegistrationToken {
        RegistrationToken::new(bytes).expect("valid token")
    }

    #[test]
    fn token_length_bounds() {
        assert!(matches!(
            RegistrationToken::new(""),
            Err(RegistrationTokenError::Empty)
        ));
        let longest = RegistrationToken::new(vec![7; MAX_TOKEN_LEN]).expect("longest token");
        assert_eq!(longest.registration_datagram().len(), MAX_REGISTRATION_LEN);
        assert!(matches!(
            RegistrationToken::new(vec![7; MAX_TOKEN_LEN + 1]),
            Err(RegistrationTokenError::TooLong { len }) if len.get() == MAX_TOKEN_LEN + 1
        ));
    }

    #[test]
    fn registration_datagram_is_prefix_then_token() {
        let token = token("secret");
        let datagram = token.registration_datagram();
        assert_eq!(datagram, b"yukari-forwarder-registration:secret");
        assert_eq!(token.recognize(&datagram), Recognition::Accepted);
    }

    #[test]
    fn other_tokens_are_rejected() {
        let token = token("secret");
        for presented in ["", "s", "secre", "secrets", "Secret", "secre\0"] {
            let datagram = [REGISTRATION_PREFIX, presented.as_bytes()].concat();
            assert_eq!(
                token.recognize(&datagram),
                Recognition::Rejected,
                "{presented:?}"
            );
        }
    }

    #[test]
    fn datagrams_without_the_whole_prefix_are_not_registrations() {
        let token = token("secret");
        for datagram in [
            &b""[..],
            b"secret",
            b"yukari-forwarder-registration",
            b" yukari-forwarder-registration:secret",
        ] {
            assert_eq!(token.recognize(datagram), Recognition::NotRegistration);
        }
    }

    #[test]
    fn debug_does_not_show_the_token() {
        assert_eq!(format!("{:?}", token("secret")), "RegistrationToken(..)");
    }
}
