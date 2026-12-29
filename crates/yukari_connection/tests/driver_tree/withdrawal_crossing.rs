//! A client can abandon a paired path while the entity's abandonment of the
//! same path is still on its way.

use core::{
    future::Future as _,
    pin::Pin,
    task::{Context, Waker},
    time::Duration,
};
use yukari_connection::capabilities::YukariConnectionExt as _;

use nitori_driver::need::Cap;
use sakuya_connection::v1::application_handles::entry::ConnectionLoan;
use sakuya_connection_multipath::{application::AbandonPaths as _, paths::State as PathState};
use sakuya_endpoint_v1::config::BindingDeclarations;
use sakuya_recovery_v1::loss::{LossThresholds, PacketThreshold, RECOMMENDED_TIME_THRESHOLD};
use sakuya_test_support::network::{Direction, DirectionImpairments, Impairments};
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::{error::PATH_UNSTABLE_OR_POOR, path_id::PathId};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Wake,
};
use tokio::sync::Notify;
use yukari_connection::{
    capabilities::{
        PathAbandonment, YukariClientCap, YukariClientGuard, YukariClientPairCap, YukariEntityCap,
        YukariEntityGuard,
    },
    publish_table::PublishedCandidate,
};
use yukari_wire::reachability::Reachability;

use super::{
    fixtures::{
        ClientChoices, DEADLINE, Parts, ServerChoices, addr, run, spawn_binding_driver,
        standard_client_yukari, standard_entity_yukari, thresholds, wait_until, within,
    },
    support::{ClientYukariPos, CustomEndpoints, pair_addrs},
};

#[derive(Default)]
struct ObserverTask {
    wakes: AtomicUsize,
    notified: Notify,
}

impl Wake for ObserverTask {
    fn wake(self: Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::Relaxed);
        self.notified.notify_one();
    }
}

fn lend_client<R>(
    c: &CustomEndpoints,
    op: impl for<'a> FnOnce(&mut YukariClientGuard<'a, ClientChoices, Parts, ClientYukariPos>) -> R,
) -> R {
    c.client_conn
        .lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|loan| match loan {
            ConnectionLoan::Live(mut guard) => op(&mut guard),
            ConnectionLoan::Ended(_) => panic!("client connection already ended"),
        })
}

fn lend_entity<R>(
    c: &CustomEndpoints,
    op: impl for<'a> FnOnce(&mut YukariEntityGuard<'a, ServerChoices, Parts>) -> R,
) -> R {
    c.server_conn
        .lend_yukari::<Cap<YukariEntityCap<ServerChoices, Parts>>, _>(|loan| match loan {
            ConnectionLoan::Live(mut guard) => op(&mut guard),
            ConnectionLoan::Ended(_) => panic!("server connection already ended"),
        })
}

#[test]
fn withdrawal_crossing_a_local_abandonment_wakes_client_observers() {
    run(async {
        // Only datagrams towards the client take time to cross, so the client
        // can abandon the path before the entity's abandonment reaches it.
        let impairments = Impairments {
            to_client: DirectionImpairments {
                delay: Duration::from_millis(100),
                ..Default::default()
            },
            ..Default::default()
        };
        // The coarse server loss timer keeps the dropped withdrawal from being
        // repeated before the client has handled the path abandonment.
        let slow_server_thresholds = LossThresholds::new(
            PacketThreshold::RECOMMENDED,
            RECOMMENDED_TIME_THRESHOLD,
            Duration::from_secs(5),
            Duration::from_millis(1),
        )
        .unwrap();
        let mut c = CustomEndpoints::start_impaired(
            impairments,
            24,
            slow_server_thresholds,
            thresholds(),
            standard_entity_yukari(),
            standard_client_yukari(8),
        )
        .await;
        c.wait_handshakes_and_yukari().await;

        let path_id = PathId::new(1);
        let generation = VarInt::from(1u8);
        let candidate = PublishedCandidate {
            address: c.server_addr,
            reachability: Reachability::Punch,
        };
        lend_entity(&c, |g| g.sync_desired(&[candidate])).unwrap();
        wait_until("client receives the candidate", || {
            lend_client(&c, |g| {
                g.candidates()
                    .is_some_and(|t| t.effective_candidates().len() == 1)
            })
        })
        .await;
        wait_until("path 1 prepared on both ends", || {
            c.client_path_state(path_id) == Some(PathState::Prepared)
                && c.server_path_state(path_id) == Some(PathState::Prepared)
        })
        .await;

        let client_addr_2 = addr("192.0.2.2:50001");
        let (handle_2, driver_2) = c
            .client_endpoint
            .add_connect_only_binding::<_, super::fixtures::Primary>(
                c.net.bind(client_addr_2),
                BindingDeclarations::default(),
            )
            .unwrap();
        c.tasks.push(spawn_binding_driver(driver_2));
        super::support::attach_client_source(&c.client_state, &handle_2).await;
        let link_2 = within("second link", handle_2.connect_link(c.server_addr))
            .await
            .unwrap()
            .link()
            .clone();

        // Lose the withdrawal, so that the client keeps the candidate.
        let dropped = c.net.dropped(Direction::ToClient).len();
        c.net.set_path_mtu(Direction::ToClient, Some(16));
        lend_entity(&c, |g| g.sync_desired(&[])).unwrap();
        wait_until("the withdrawal is dropped", || {
            c.net.dropped(Direction::ToClient).len() > dropped
        })
        .await;
        c.net.set_path_mtu(Direction::ToClient, None);

        let paired = c
            .client_conn
            .lend_yukari::<Cap<YukariClientPairCap<ClientChoices, Parts>>, _>(|loan| {
                let ConnectionLoan::Live(guard) = loan else {
                    panic!("client connection already ended");
                };
                guard.begin_pair_and_probe(
                    link_2,
                    pair_addrs(c.server_addr, client_addr_2),
                    Reachability::Punch,
                    generation,
                )
            })
            .unwrap();
        assert_eq!(paired, path_id);
        let retained = lend_client(&c, |g| g.client_path(path_id).unwrap());
        let blocked = |generation| {
            lend_client(&c, |g| {
                g.pairing()
                    .unwrap()
                    .is_withdrawn_blocked(c.server_addr, generation)
            })
        };

        wait_until("the entity abandons the withdrawn pairing", || {
            c.server_path_state(path_id).is_none()
        })
        .await;
        c.client_conn.abandon_path(path_id, PATH_UNSTABLE_OR_POOR);
        // The next path's preparation wakes observers too, so subscribe after.
        wait_until(
            "the client has abandoned path 1 and prepared path 2",
            || {
                retained.snapshot().abandoned.is_some()
                    && c.client_path_state(path_id).is_none()
                    && c.client_path_state(PathId::new(2)) == Some(PathState::Prepared)
            },
        )
        .await;
        let first = retained.snapshot().abandoned;
        assert!(matches!(
            first,
            Some(PathAbandonment::Local {
                error: PATH_UNSTABLE_OR_POOR,
                ..
            })
        ));
        assert!(!blocked(generation));

        let mut changed = lend_client(&c, |g| g.observer_changed());
        let task = Arc::new(ObserverTask::default());
        let waker = Waker::from(task.clone());
        let mut context = Context::from_waker(&waker);
        assert!(Pin::new(&mut changed).poll(&mut context).is_pending());
        assert_eq!(task.wakes.load(Ordering::Relaxed), 0);
        let notified = tokio::time::timeout(DEADLINE, task.notified.notified()).await;
        let wakes = task.wakes.load(Ordering::Relaxed);
        let is_blocked = blocked(generation);
        assert!(
            notified.is_ok() && wakes == 1 && is_blocked,
            "withdrawal of {:?} generation {generation:?} within {DEADLINE:?}: blocked={is_blocked}, wakes={wakes}",
            c.server_addr,
        );
        assert!(Pin::new(&mut changed).poll(&mut context).is_ready());

        assert!(!blocked(VarInt::from(2u8)));
        assert_eq!(retained.snapshot().abandoned, first);
        // The candidate is still known: the withdrawal frame has not arrived,
        // so the wake came from the path abandonment.
        assert!(lend_client(&c, |g| {
            g.candidates()
                .unwrap()
                .effective_candidates()
                .iter()
                .any(|entry| entry.address == c.server_addr && entry.generation == generation)
        }));

        c.shut_down_within(true, Duration::from_secs(20)).await;
    });
}
