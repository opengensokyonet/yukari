//! Endpoints of `sakuya` on the network in memory: a server and a client,
//! each behind a NAT, meet through a forwarder on the public network.

#![recursion_limit = "512"]

#[allow(
    dead_code,
    unused_imports,
    reason = "the scenarios' shared helpers, of which these tests use a few"
)]
#[path = "../scenarios/common.rs"]
mod common;

mod forwarded_connection;
mod gateway_restart;
mod mapping_expiry;
mod scene;
mod support;
mod world;
