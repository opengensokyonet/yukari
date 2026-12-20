//! Taking another candidate link must not suspend timers on a validated path.

use super::*;
use crate::orchestrators::fixtures::{BaseClientComposition, BaseServerComposition};
use sakuya_connection::connection_driver::ConnectionDriver;
use sakuya_connection_multipath::application::AwaitPathValidation;
use std::cell::Cell;
use tokio::time::{Instant, sleep_until, timeout_at};
use yukari_address::shared::SharedAddressTable;

#[derive(Clone, Copy)]
enum Check {
    Keepalive,
    Consent,
    Resume,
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
        if peer == self.blocked {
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

    pub(super) fn second_address(&self) -> Option<SocketAddr> {
        matches!(self.check, Check::Resume).then_some(self.blocked)
    }

    pub(super) fn verify_finished(&self) {
        let expected = match self.check {
            Check::Resume => Attempt::Returned,
            Check::Keepalive | Check::Consent => Attempt::Cancelled,
        };
        assert_eq!(self.attempt.get(), expected);
    }

    pub(super) async fn verify(
        &self,
        net: &MemoryNetwork<TokioClock>,
        direct: SocketAddr,
        blackhole: SocketAddr,
        table: &SharedAddressTable<MemoryLink<TokioClock>>,
        server: &Rc<RefCell<ConnectionDriver<BaseServerComposition>>>,
        client: &Rc<RefCell<ConnectionDriver<BaseClientComposition>>>,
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
        let handle = ConnectionHandle::new(Rc::clone(client));
        assert!(
            within(
                "client validates the direct path",
                handle.path_validated(path)
            )
            .await
            .is_ok()
        );

        let other = ConnectionHandle::new(Rc::clone(server));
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
