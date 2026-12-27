//! End-to-end driver-tree smoke tests assembling `v1::Part`,
//! `sakuya_connection_multipath::Part`, and `yukari_connection::Part` via
//! `sakuya_connection::composition!`.

#![recursion_limit = "1024"]

#[macro_use]
mod driver_tree {
    #[macro_use]
    pub mod fixtures;
    pub mod lifecycle_regressions;
    mod pairing_notification;
    pub mod prepayment_bounds;
    pub mod protocol_audit;
    pub mod raw_frames;
    #[macro_use]
    pub mod rogue_part;
    pub mod scenarios;
    pub mod security_audit;
    pub mod security_regressions;
    pub mod support;
    pub mod target_prepayment_bounds;
    pub mod target_prepayment_edge_cases;
    pub mod withdrawal_crossing;
}

use yukari_test_support::host;
