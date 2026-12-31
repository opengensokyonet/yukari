//! Keep a pending connect through timer work, but cancel it when selection changes.

use super::*;
use crate::orchestrators::fixtures::{BaseClientComposition, BaseServerComposition};
use sakuya_connection::connection_driver::Connection;
use sakuya_connection_multipath::application::PathValidated;
use std::cell::Cell;
use tokio::time::{Instant, sleep_until, timeout_at};
use yukari_address::{
    ExternalAddressChange,
    shared::{SharedAddressTable, SourceRegistration},
};

type Observation = SourceRegistration<MemoryLink<TokioClock>>;

fn replacement() -> SocketAddr {
    addr("192.0.2.91:50101")
}

#[derive(Clone, Copy)]
enum Check {
    Keepalive,
    Consent,
    Resume,
    Withdraw,
    ReplaceObservation,
    ReplaceOnReady,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Attempt {
    NotPolled,
    Waiting,
    Cancelled,
    Returned,
}

#[derive(Clone)]
pub(super) struct Case {
    check: Check,
    blocked: SocketAddr,
    attempt: Rc<Cell<Attempt>>,
}

struct Waiting<'a>(&'a Cell<Attempt>);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if self.0.get() == Attempt::Waiting {
            self.0.set(Attempt::Cancelled);
        }
    }
}

impl Case {
    fn new(check: Check) -> Self {
        Self {
            check,
            blocked: addr("198.51.100.3:443"),
            attempt: Rc::new(Cell::new(Attempt::NotPolled)),
        }
    }

    pub(super) async fn before_connect(&self, peer: SocketAddr) {
        if peer == self.blocked && !matches!(self.check, Check::ReplaceOnReady) {
            if matches!(self.check, Check::ReplaceObservation)
                && self.attempt.get() == Attempt::Cancelled
            {
                self.attempt.set(Attempt::Returned);
                return;
            }
            // This runs on the first poll, not on construction of the future.
            assert_eq!(
                self.attempt.replace(Attempt::Waiting),
                Attempt::NotPolled,
                "restarted the pending request"
            );
            let _waiting = Waiting(&self.attempt);
            if matches!(self.check, Check::Resume) {
                tokio::time::sleep(
                    OrchestratorConfig::standard().keepalive_interval() + Duration::from_secs(2),
                )
                .await;
                self.attempt.set(Attempt::Returned);
            } else {
                core::future::pending::<()>().await;
            }
        }
    }

    // Called after obtaining a real link, in the very poll that returns it.
    pub(super) fn link_ready(&self, local: SocketAddr, source: &Observation) {
        if matches!(self.check, Check::ReplaceOnReady)
            && self.attempt.replace(Attempt::Returned) == Attempt::NotPolled
        {
            source.apply(ExternalAddressChange::Observed {
                local,
                external: replacement(),
            });
        }
    }

    pub(super) fn second_address(&self) -> Option<SocketAddr> {
        matches!(self.check, Check::Resume).then_some(self.blocked)
    }

    pub(super) fn verify_finished(&self) {
        let expected = match self.check {
            Check::Resume | Check::ReplaceObservation | Check::ReplaceOnReady => Attempt::Returned,
            Check::Keepalive | Check::Consent | Check::Withdraw => Attempt::Cancelled,
        };
        assert_eq!(self.attempt.get(), expected);
    }

    pub(super) fn reselection_local(
        &self,
        primary: SocketAddr,
        direct: SocketAddr,
    ) -> Option<SocketAddr> {
        match self.check {
            // The unbound advertised address cannot deliver a packet
            // first. The entity needs a link on the advertised local end
            // to initiate its own probe from there.
            Check::ReplaceObservation | Check::ReplaceOnReady => Some(primary),
            Check::Withdraw => Some(direct),
            Check::Keepalive | Check::Consent | Check::Resume => None,
        }
    }

    pub(super) async fn verify_reselection(
        &self,
        net: &MemoryNetwork<TokioClock>,
        probe_local: SocketAddr,
        table: &SharedAddressTable<MemoryLink<TokioClock>>,
        local: SocketAddr,
        source: &Observation,
        client: &Rc<RefCell<Connection<BaseClientComposition>>>,
    ) {
        let old = addr("192.0.2.90:50100");
        let new = replacement();
        if matches!(
            self.check,
            Check::ReplaceObservation | Check::ReplaceOnReady
        ) {
            source.apply(ExternalAddressChange::Observed {
                local,
                external: old,
            });
        }
        let publish = |address| {
            table.writer.set_local_punch_addresses([LocalPunchAddress {
                address,
                local: probe_local,
            }]);
        };
        publish(self.blocked);
        if !matches!(self.check, Check::ReplaceOnReady) {
            wait_until("the original connect is pending", || {
                self.attempt.get() == Attempt::Waiting
            })
            .await;
            assert!(net.sent_to(self.blocked).is_empty());
        }

        // Neither a network epoch change nor a failed-connect timer should
        // be needed to replace a request that no longer matches selection.
        let deadline = Instant::now() + OrchestratorConfig::standard().retry_backoff_initial();
        timeout_at(deadline, async {
            match self.check {
                Check::Withdraw => {
                    table.writer.set_local_punch_addresses([]);
                    wait_until("withdrawal alone drops the old connect", || {
                        self.attempt.get() == Attempt::Cancelled
                    })
                    .await;
                    publish(probe_local);
                    wait_until("the replacement candidate opens a path", || {
                        path_state(client, PathId::new(1)) == Some(PathState::Open)
                    })
                    .await;
                    assert!(!net.sent_to(probe_local).is_empty());
                    assert!(net.sent_to(self.blocked).is_empty());
                }
                Check::ReplaceObservation | Check::ReplaceOnReady => {
                    // No listener at the candidate: only PAIR_PATH can tell
                    // the entity which observed address it should probe.
                    if matches!(self.check, Check::ReplaceObservation) {
                        source.apply(ExternalAddressChange::Observed {
                            local,
                            external: new,
                        });
                    }
                    wait_until("the entity probes the replacement observation", || {
                        !net.sent_to(new).is_empty()
                    })
                    .await;
                    assert_eq!(self.attempt.get(), Attempt::Returned);
                    assert!(net.sent_to(old).is_empty());
                    assert!(!net.sent_to(self.blocked).is_empty());
                }
                _ => unreachable!(),
            }
        })
        .await
        .expect("selection changes must not wait for the pending request or backoff");
    }

    pub(super) async fn verify(
        &self,
        net: &MemoryNetwork<TokioClock>,
        direct: SocketAddr,
        blackhole: SocketAddr,
        table: &SharedAddressTable<MemoryLink<TokioClock>>,
        server: &Rc<RefCell<Connection<BaseServerComposition>>>,
        client: &Rc<RefCell<Connection<BaseClientComposition>>>,
    ) {
        let candidate = |address| LocalPunchAddress::<MemoryLink<TokioClock>> {
            address,
            local: if self.second_address() == Some(address) {
                address
            } else {
                direct
            },
        };
        table.writer.set_local_punch_addresses([candidate(direct)]);
        let path = PathId::new(1);
        wait_until("the first direct path opens on both ends", || {
            path_state(client, path) == Some(PathState::Open)
                && path_state(server, path) == Some(PathState::Open)
        })
        .await;
        let handle =
            ConnectionHandle::new(Rc::clone(client)).expect("shared driver already claimed");
        assert!(
            within(
                "client validates the direct path",
                handle.path_validated(path)
            )
            .await
            .is_ok()
        );

        let other =
            ConnectionHandle::new(Rc::clone(server)).expect("shared driver already claimed");
        assert!(
            within(
                "server validates the direct path",
                other.path_validated(path)
            )
            .await
            .is_ok()
        );

        // Keep the original candidate published. Only the second connect
        // stalls. The initial path can still carry control frames.
        let deadline = Instant::now() + Duration::from_secs(1);
        table
            .writer
            .set_local_punch_addresses([candidate(direct), candidate(self.blocked)]);
        timeout_at(
            deadline,
            wait_until("second connect is polled", || {
                self.attempt.get() == Attempt::Waiting
            }),
        )
        .await
        .expect("second connect must already be pending before the first keepalive");
        net.redirect(direct, Some(blackhole));
        let start = Instant::now();
        let config = OrchestratorConfig::standard();
        let margin = Duration::from_secs(1);
        match self.check {
            Check::Keepalive | Check::Resume => {
                let due = start + config.keepalive_interval();
                // Exclude traffic from validation and candidate publication.
                sleep_until(due - margin).await;
                assert_eq!(self.attempt.get(), Attempt::Waiting);
                let before = net.sent_to(direct).len();
                sleep_until(due + margin).await;
                assert!(
                    net.sent_to(direct).len() > before,
                    "no keepalive traffic on the first path while the second connect waited"
                );
                assert_eq!(path_state(client, path), Some(PathState::Open));
                assert_eq!(self.attempt.get(), Attempt::Waiting);
                if matches!(self.check, Check::Resume) {
                    let second = PathId::new(2);
                    wait_until("the delayed link opens a second direct path", || {
                        path_state(client, second) == Some(PathState::Open)
                            && path_state(server, second) == Some(PathState::Open)
                    })
                    .await;
                    assert_eq!(self.attempt.get(), Attempt::Returned);
                    assert!(!net.sent_to(self.blocked).is_empty());
                }
            }
            Check::Withdraw | Check::ReplaceObservation | Check::ReplaceOnReady => unreachable!(),
            Check::Consent => {
                let due = start + config.consent_timeout();
                sleep_until(due - margin).await;
                assert_eq!(self.attempt.get(), Attempt::Waiting);
                assert_eq!(path_state(client, path), Some(PathState::Open));
                sleep_until(due + margin).await;
                assert_eq!(path_state(client, path), None, "client did not abandon");
                assert_eq!(
                    path_state(server, path),
                    None,
                    "server did not see abandonment"
                );
                assert_eq!(self.attempt.get(), Attempt::Waiting);
            }
        }
        assert_eq!(path_state(client, PathId::ZERO), Some(PathState::Open));
        assert_eq!(path_state(server, PathId::ZERO), Some(PathState::Open));
    }
}

#[test]
fn keeps_the_validated_path_alive_while_another_connect_is_pending() {
    external_driver_case(Some(Case::new(Check::Keepalive)));
}

#[test]
fn abandons_the_validated_path_on_consent_timeout_while_another_connect_is_pending() {
    external_driver_case(Some(Case::new(Check::Consent)));
}

#[test]
fn uses_the_same_pending_request_after_the_first_paths_keepalive() {
    external_driver_case(Some(Case::new(Check::Resume)));
}

#[test]
fn withdrawal_cancels_pending_connect_before_another_candidate_is_published() {
    external_driver_case(Some(Case::new(Check::Withdraw)));
}

#[test]
fn replacing_the_external_observation_restarts_connect_for_the_same_candidate() {
    external_driver_case(Some(Case::new(Check::ReplaceObservation)));
}

#[test]
fn observation_changed_by_the_ready_connector_is_reselected_before_pair_path() {
    external_driver_case(Some(Case::new(Check::ReplaceOnReady)));
}
