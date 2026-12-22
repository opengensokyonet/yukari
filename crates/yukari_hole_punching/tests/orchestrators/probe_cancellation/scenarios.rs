use super::*;
use core::net::{IpAddr, Ipv4Addr};
use std::{cell::RefCell, rc::Rc};

use sakuya_connection::{
    connection_driver::ConnectionDriver,
    prelude::{AwaitHandshake as _, CloseConnection as _},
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
mod probing;
mod quota_recovery;
mod refused;
mod takeover;

use probing::{
    CLIENT_ADDR_2, CLIENT_ADDR_3, ClientConnection, EntityConnection, FirstProbe, Probing,
    SERVER_ADDR, await_pending_take, pending_probe,
};
use quota_recovery::Recovery;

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
