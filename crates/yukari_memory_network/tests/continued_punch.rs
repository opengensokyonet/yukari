//! The same LAN route as the ordinary matrix with both stream sets chosen
//! by their hosts after the external TLS handshake reaches the handoff.

#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]

#[allow(dead_code, reason = "this target uses only the shared LAN topology")]
mod common;

#[allow(dead_code, reason = "only admission and binding setup are shared here")]
#[path = "../../yukari_connection/tests/support/host.rs"]
mod host;

mod hole_punching {
    type Streams = sakuya_connection::v1::streams::owner::DeferredStreams;

    mod endpoint;
    #[allow(
        unused_macros,
        reason = "the ordinary handles use a different stream API"
    )]
    mod harness;
    #[macro_use]
    mod continued;
    #[path = "nat_matrix/lan.rs"]
    mod nat_matrix;
    mod rigs;
}
