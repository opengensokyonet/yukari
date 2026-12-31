use super::{
    fixtures::{
        ClientChoices, ClientComposition, Handle, Parts, ServerChoices, ServerComposition, run,
        within,
    },
    support::Harness,
};
use core::{
    pin::Pin,
    task::{Context, Waker},
};
use std::{
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Wake,
};

use nitori_driver::need::Cap;
use sakuya_connection::v1::application_handles::entry::ConnectionLoan;
use yukari_connection::capabilities::{ObserverChanged, YukariClientCap, YukariEntityCap};

enum Target {
    Client(Handle<ClientComposition>),
    Entity(Handle<ServerComposition>),
}

// The real handles use Rc<RefCell<_>>. Keep them on the harness thread.
thread_local! {
    static TARGET: Cell<Option<Target>> = const { Cell::new(None) };
}

#[derive(Default)]
struct Reenter(AtomicUsize);

impl Wake for Reenter {
    fn wake(self: Arc<Self>) {
        match TARGET.take().expect("one synchronous wake") {
            Target::Client(handle) => handle
                .lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|loan| {
                    assert!(matches!(loan, ConnectionLoan::Live(_)));
                }),
            Target::Entity(handle) => handle
                .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|loan| {
                    assert!(matches!(loan, ConnectionLoan::Live(_)));
                }),
        }
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

pub(super) struct Probe {
    changed: ObserverChanged,
    task: Arc<Reenter>,
}

impl Probe {
    fn register(mut changed: ObserverChanged, target: Target) -> Self {
        let task = Arc::new(Reenter::default());
        let waker = Waker::from(task.clone());
        assert!(TARGET.replace(Some(target)).is_none());
        assert!(
            Pin::new(&mut changed)
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        Self { changed, task }
    }

    pub(super) fn client(h: &Harness) -> Self {
        Self::register(
            h.lend_client(|g| g.observer_changed()),
            Target::Client(h.client_conn.clone()),
        )
    }

    pub(super) fn entity(handle: &Handle<ServerComposition>, changed: ObserverChanged) -> Self {
        Self::register(changed, Target::Entity(handle.clone()))
    }

    pub(super) fn assert_woken(mut self) {
        assert_eq!(self.task.0.load(Ordering::Relaxed), 1);
        assert!(
            Pin::new(&mut self.changed)
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        );
    }
}

#[test]
fn entity_observers_reenter_after_their_connection_loan() {
    use yukari_connection::publish_table::PublishedCandidate;
    use yukari_wire::reachability::Reachability;

    run(async {
        let h = Harness::connect_enabled().await;
        let observe = || Probe::entity(&h.server_conn, h.lend_entity(|g| g.observer_changed()));
        let request = observe();
        h.lend_entity(|g| g.request_pairing(true)).unwrap();
        request.assert_woken();

        let publication = observe();
        h.lend_client(|_| {
            h.lend_entity(|g| {
                g.sync_desired(&[PublishedCandidate {
                    address: h.server_addr,
                    reachability: Reachability::Punch,
                }])
                .unwrap();
                assert_eq!(publication.task.0.load(Ordering::Relaxed), 0);
            });
            // The unrelated client loan does not own the entity's queue.
            assert_eq!(publication.task.0.load(Ordering::Relaxed), 1);
        });
        publication.assert_woken();

        let refill = observe();
        h.lend_entity(|g| g.refill_quota_on_network_change());
        refill.assert_woken();
        let refill = Probe::client(&h);
        h.lend_client(|g| g.refill_quota_on_network_change());
        refill.assert_woken();
        h.shut_down().await;
    });
}

#[test]
fn close_reaction_releases_the_driver_before_observer_reentry() {
    use sakuya_connection::prelude::CloseConnection;

    run(async {
        let h = Harness::connect_enabled().await;
        let probe = Probe::entity(&h.server_conn, h.lend_entity(|g| g.observer_changed()));
        // Only the actor is scheduled here. CloseReasonWritten is fired by
        // the next driver poll, outside any application loan.
        h.lend_entity(|g| g.close_pairing_required());
        assert_eq!(probe.task.0.load(Ordering::Relaxed), 0);
        let _ = within("driver processes pairing close", h.server_conn.closed()).await;
        probe.assert_woken();
        h.shut_down().await;
    });
}

#[test]
fn direct_connection_loan_releases_before_observer_reentry() {
    run(async {
        let h = Harness::connect_enabled().await;
        let probe = Probe::client(&h);
        h.client_conn
            .lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|loan| {
                let ConnectionLoan::Live(mut client) = loan else {
                    panic!("client already ended");
                };
                client.refill_quota_on_network_change();
                assert_eq!(probe.task.0.load(Ordering::Relaxed), 0);
            });
        probe.assert_woken();
        h.shut_down().await;
    });
}

struct Panics;

impl Wake for Panics {
    fn wake(self: Arc<Self>) {
        panic!("pairing observer");
    }
}

#[test]
fn a_panicking_observer_cannot_skip_request_pairing_transmission() {
    run(async {
        let h = Harness::connect_enabled().await;
        let mut changed = h.lend_entity(|g| g.observer_changed());
        let task = Waker::from(Arc::new(Panics));
        assert!(
            Pin::new(&mut changed)
                .poll(&mut Context::from_waker(&task))
                .is_pending()
        );

        let result = catch_unwind(AssertUnwindSafe(|| {
            h.lend_entity(|g| g.request_pairing(true))
        }));
        let panic = result.unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"pairing observer"));
        assert!(h.lend_entity(|g| g.request_pairing_state().unwrap().is_required()));
        // No retry, ping or other control traffic to restart the sender.
        within(
            "client receives required REQUEST_PAIRING after observer panic",
            async {
                loop {
                    let changed = h.lend_client(|g| {
                        (!g.request_pairing().unwrap().is_required()).then(|| g.observer_changed())
                    });
                    let Some(wait) = changed else { break };
                    wait.await;
                }
            },
        )
        .await;
        h.shut_down().await;
    });
}

#[test]
fn first_packet_write_notifies_the_entity_without_polling_the_table() {
    use sakuya_var_int::VarInt;
    use yukari_connection::publish_table::{OutboundCandidateFrame, PublishedCandidate};
    use yukari_wire::reachability::Reachability;

    run(async {
        let h = Harness::connect_enabled().await;
        let (generation, changed) = h.lend_entity(|guard| {
            guard
                .set_slot(
                    VarInt::ZERO,
                    PublishedCandidate {
                        address: h.server_addr,
                        reachability: Reachability::Punch,
                    },
                )
                .unwrap();
            let Some(OutboundCandidateFrame::Candidate(frame)) =
                guard.publish_table().unwrap().peek_pending_frame()
            else {
                panic!("expected an advertisement")
            };
            (frame.generation().get(), guard.observer_changed())
        });
        within("first packet write", changed).await;
        assert!(h.lend_entity(|guard| {
            guard
                .publish_table()
                .unwrap()
                .packet_written(VarInt::ZERO, generation)
        }));
        h.shut_down().await;
    });
}
