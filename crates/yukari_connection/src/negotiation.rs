//! Yukari extension handshake negotiation and role checks.

use sakuya_wire_v1::role::Role;
use sakuya_wire_v1::transport_error::TransportErrorCode;
use snafu::Snafu;
use yukari_wire::transport_parameter::MaxCandidateAddresses;

/// Outcome of negotiating the Yukari NAT traversal extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NegotiationState {
    /// The extension is disabled; receiving any Yukari frame is a
    /// `PROTOCOL_VIOLATION`.
    Disabled,
    /// The extension is enabled with the client's advertised candidate slot
    /// capacity `max_candidate_addresses`.
    Enabled {
        /// Maximum number of simultaneous candidate address slots advertised by
        /// the client.
        max_candidate_addresses: MaxCandidateAddresses,
    },
}

impl NegotiationState {
    /// Returns `true` when the extension was negotiated as enabled.
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled { .. })
    }

    /// Returns the negotiated `max_candidate_addresses` limit if enabled.
    pub const fn max_candidate_addresses(self) -> Option<MaxCandidateAddresses> {
        match self {
            Self::Disabled => None,
            Self::Enabled {
                max_candidate_addresses,
            } => Some(max_candidate_addresses),
        }
    }
}

/// Handshake inputs required to negotiate Yukari support.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NegotiationInput {
    /// Endpoint role in the QUIC connection.
    pub role: Role,
    /// Whether QUIC multipath (RFC 10069) was negotiated by both endpoints.
    pub multipath_negotiated: bool,
    /// The local endpoint's `max_candidate_addresses` transport parameter, if sent.
    pub local_max_candidate_addresses: Option<MaxCandidateAddresses>,
    /// The peer endpoint's `max_candidate_addresses` transport parameter, if received.
    pub peer_max_candidate_addresses: Option<MaxCandidateAddresses>,
}

/// Failures during Yukari transport parameter negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum NegotiationError {
    /// A client received `max_candidate_addresses` from the server
    /// (`TRANSPORT_PARAMETER_ERROR`).
    #[snafu(display("client received max_candidate_addresses from peer"))]
    UnexpectedPeerParameter,
    /// A server attempted to advertise `max_candidate_addresses`, which only a
    /// client may send.
    #[snafu(display("server must not send local max_candidate_addresses"))]
    UnexpectedLocalParameter,
}

impl NegotiationError {
    /// The QUIC transport error code to send to the peer, if the failure was
    /// caused by a peer violation.
    pub const fn transport_error_code(self) -> Option<TransportErrorCode> {
        match self {
            Self::UnexpectedPeerParameter => Some(TransportErrorCode::TRANSPORT_PARAMETER_ERROR),
            Self::UnexpectedLocalParameter => None,
        }
    }
}

/// Negotiates Yukari extension state from role, multipath status, and
/// `max_candidate_addresses` transport parameters.
///
/// # Errors
///
/// - [`NegotiationError::UnexpectedPeerParameter`] if a client received
///   `max_candidate_addresses` from the peer (`TRANSPORT_PARAMETER_ERROR`).
/// - [`NegotiationError::UnexpectedLocalParameter`] if a server configured a
///   local `max_candidate_addresses` parameter.
pub const fn negotiate(input: NegotiationInput) -> Result<NegotiationState, NegotiationError> {
    match input.role {
        Role::Client if input.peer_max_candidate_addresses.is_some() => {
            return Err(NegotiationError::UnexpectedPeerParameter);
        }
        Role::Server if input.local_max_candidate_addresses.is_some() => {
            return Err(NegotiationError::UnexpectedLocalParameter);
        }
        Role::Client | Role::Server => {}
    }

    if !input.multipath_negotiated {
        return Ok(NegotiationState::Disabled);
    }

    match (
        input.role,
        input.local_max_candidate_addresses,
        input.peer_max_candidate_addresses,
    ) {
        (Role::Client, Some(max_candidate_addresses), None)
        | (Role::Server, None, Some(max_candidate_addresses)) => Ok(NegotiationState::Enabled {
            max_candidate_addresses,
        }),
        _ => Ok(NegotiationState::Disabled),
    }
}

#[cfg(test)]
mod tests {
    use super::{NegotiationError, NegotiationInput, NegotiationState, negotiate};
    use sakuya_var_int::VarInt;
    use sakuya_wire_v1::role::Role;
    use sakuya_wire_v1::transport_error::TransportErrorCode;
    use yukari_wire::transport_parameter::MaxCandidateAddresses;

    fn limit(n: u32) -> MaxCandidateAddresses {
        MaxCandidateAddresses::new(VarInt::from_u32(n)).unwrap()
    }

    #[test]
    fn client_matrix() {
        let n = limit(16);

        // Client with multipath + local param -> Enabled
        let enabled = negotiate(NegotiationInput {
            role: Role::Client,
            multipath_negotiated: true,
            local_max_candidate_addresses: Some(n),
            peer_max_candidate_addresses: None,
        })
        .unwrap();
        assert_eq!(
            enabled,
            NegotiationState::Enabled {
                max_candidate_addresses: n
            }
        );
        assert!(enabled.is_enabled());
        assert_eq!(enabled.max_candidate_addresses(), Some(n));

        // Client without multipath -> Disabled even with local param
        let no_mp = negotiate(NegotiationInput {
            role: Role::Client,
            multipath_negotiated: false,
            local_max_candidate_addresses: Some(n),
            peer_max_candidate_addresses: None,
        })
        .unwrap();
        assert_eq!(no_mp, NegotiationState::Disabled);
        assert!(!no_mp.is_enabled());
        assert_eq!(no_mp.max_candidate_addresses(), None);

        // Client with multipath but no local param -> Disabled
        assert_eq!(
            negotiate(NegotiationInput {
                role: Role::Client,
                multipath_negotiated: true,
                local_max_candidate_addresses: None,
                peer_max_candidate_addresses: None,
            }),
            Ok(NegotiationState::Disabled)
        );

        // Client receiving peer param -> UnexpectedPeerParameter regardless of multipath
        for multipath_negotiated in [false, true] {
            for local in [None, Some(n)] {
                let err = negotiate(NegotiationInput {
                    role: Role::Client,
                    multipath_negotiated,
                    local_max_candidate_addresses: local,
                    peer_max_candidate_addresses: Some(n),
                })
                .unwrap_err();
                assert_eq!(err, NegotiationError::UnexpectedPeerParameter);
                assert_eq!(
                    err.transport_error_code(),
                    Some(TransportErrorCode::TRANSPORT_PARAMETER_ERROR)
                );
            }
        }
    }

    #[test]
    fn server_matrix() {
        let n = limit(8);

        // Server with multipath + peer param -> Enabled
        assert_eq!(
            negotiate(NegotiationInput {
                role: Role::Server,
                multipath_negotiated: true,
                local_max_candidate_addresses: None,
                peer_max_candidate_addresses: Some(n),
            }),
            Ok(NegotiationState::Enabled {
                max_candidate_addresses: n
            })
        );

        // Server without multipath -> Disabled even with peer param
        assert_eq!(
            negotiate(NegotiationInput {
                role: Role::Server,
                multipath_negotiated: false,
                local_max_candidate_addresses: None,
                peer_max_candidate_addresses: Some(n),
            }),
            Ok(NegotiationState::Disabled)
        );

        // Server with multipath and no peer param -> Disabled
        assert_eq!(
            negotiate(NegotiationInput {
                role: Role::Server,
                multipath_negotiated: true,
                local_max_candidate_addresses: None,
                peer_max_candidate_addresses: None,
            }),
            Ok(NegotiationState::Disabled)
        );

        // Server with local param -> UnexpectedLocalParameter regardless of multipath
        for multipath_negotiated in [false, true] {
            for peer in [None, Some(n)] {
                let err = negotiate(NegotiationInput {
                    role: Role::Server,
                    multipath_negotiated,
                    local_max_candidate_addresses: Some(n),
                    peer_max_candidate_addresses: peer,
                })
                .unwrap_err();
                assert_eq!(err, NegotiationError::UnexpectedLocalParameter);
                assert_eq!(err.transport_error_code(), None);
            }
        }
    }
}
