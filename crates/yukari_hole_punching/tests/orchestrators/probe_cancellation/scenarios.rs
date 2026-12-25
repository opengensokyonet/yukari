use super::*;
use core::net::{IpAddr, Ipv4Addr};
use std::{cell::RefCell, rc::Rc};

use sakuya_connection::{
    connection_driver::ConnectionDriver,
    prelude::{CloseConnection as _, HandshakeCompleted as _},
};
use sakuya_endpoint_v1::{
    choices::LinkOf,
    endpoint::{BindingHandle, Endpoint},
};
use tokio::task::JoinHandle;
use yukari_address::shared::{OpenAddress, SharedAddressTable};
use yukari_connection::{
    YukariArgs,
    capabilities::{EntityProbe, ObserverChanged},
    policy::AddressFilterPolicy,
    quota::{ProbeQuotaConfig, ReachabilityReserve},
};
use yukari_hole_punching::external_driver::drive_entity_publisher;

use crate::orchestrators::fixtures::{
    BaseClientComposition, BaseEndpointParts, InMemory, assert_live_source, attach_client_source,
    auxiliary_peer, path_state,
};

mod close;
mod handshake_address;
mod probing;
mod quota_recovery;
mod refused;
mod takeover;

use probing::{
    CLIENT_ADDR, CLIENT_ADDR_2, CLIENT_ADDR_3, ClientConnection, EntityConnection, FirstProbe,
    Probing, SERVER_ADDR, Terms, await_pending_take, pending_probe,
};
use quota_recovery::{Recovery, probe_quota};

/// One instantiation of the runtime entry for every scenario.
fn run_scenario(scenario: Pin<Box<dyn Future<Output = ()>>>) {
    run(scenario);
}

#[test]
fn n_m2_entity_active_probe_cancels_pending_connect_on_client_packet_arrival() {
    run_scenario(Box::pin(takeover::client_packet_cancels_pending_take()));
}

#[test]
fn another_driver_can_take_over_an_unavailable_link() {
    run_scenario(Box::pin(refused::another_driver_takes_over(false)));
}

#[test]
fn failed_probe_allows_parallel_progress_and_takeover() {
    run_scenario(Box::pin(refused::another_driver_takes_over(true)));
}

#[test]
fn close_cancels_a_pending_probe_link_and_completes_observers() {
    run_scenario(Box::pin(close::close_cancels_pending_take()));
}

#[test]
fn network_change_restores_current_punch_candidates_after_withdrawal() {
    run_scenario(Box::pin(
        quota_recovery::candidates_return_after_withdrawal(Recovery::NetworkChange),
    ));
}

#[test]
fn timed_refill_restores_current_punch_candidates_after_withdrawal() {
    run_scenario(Box::pin(
        quota_recovery::candidates_return_after_withdrawal(Recovery::Refill),
    ));
}

#[test]
fn probe_of_a_forbidden_handshake_address_is_skipped_and_leaves_its_path_to_the_client() {
    run_scenario(Box::pin(handshake_address::request_ends_without_a_charge()));
}

#[test]
fn skipped_probes_of_the_handshake_address_leave_room_for_another_request() {
    run_scenario(Box::pin(handshake_address::requests_leave_the_queue()));
}
