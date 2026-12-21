//! The client may change its binding preferences on an unchanged network.

use super::*;
use crate::orchestrators::fixtures::BaseClientComposition;
use nitori_driver::need::Cap;
use sakuya_connection::v1::application_handles::entry::ConnectionLoan;
use std::cell::Cell;
use tokio::sync::watch;
use yukari_connection::capabilities::YukariClientCap;

#[derive(Clone)]
pub(super) struct Selection {
    addresses: watch::Sender<Vec<SocketAddr>>,
    queries: Rc<Cell<usize>>,
    blocked: Rc<Cell<bool>>,
    cancelled: Rc<Cell<bool>>,
}

struct MarkCancellation(Rc<Cell<bool>>);

impl Drop for MarkCancellation {
    fn drop(&mut self) {
        self.0.set(true);
    }
}

impl Selection {
    pub(super) fn new() -> Self {
        Self {
            addresses: watch::channel(Vec::new()).0,
            queries: Rc::default(),
            blocked: Rc::default(),
            cancelled: Rc::default(),
        }
    }

    pub(super) fn read(&self, locals: &mut Vec<SocketAddr>) -> impl Future<Output = ()> + use<> {
        self.queries.set(self.queries.get() + 1);
        let mut updates = self.addresses.subscribe();
        locals.extend_from_slice(&updates.borrow_and_update());
        async move {
            if updates.changed().await.is_err() {
                core::future::pending().await
            }
        }
    }

    pub(super) async fn block(&self) -> ! {
        self.blocked.set(true);
        let _cancel = MarkCancellation(self.cancelled.clone());
        core::future::pending().await
    }

    pub(super) async fn replace_pending(&self, first: SocketAddr, second: SocketAddr) {
        wait_until("first list read", || self.queries.get() > 0).await;
        self.addresses.send_replace(vec![first]);
        wait_until("first connector polled", || self.blocked.get()).await;
        self.addresses.send_replace(Vec::new());
        wait_until("removed local cancels the pending connector", || {
            self.cancelled.get()
        })
        .await;
        self.addresses.send_replace(vec![second]);
    }

    pub(super) async fn verify_quota(
        &self,
        client: &ConnectionHandle<Rc<RefCell<ConnectionDriver<BaseClientComposition>>>>,
    ) {
        let quota = || {
            client.lend_connection::<Cap<YukariClientCap<BaseClientChoices, BaseParts>>, (), _>(
                |loan| {
                    let ConnectionLoan::Live(mut guard) = loan else {
                        panic!("client ended")
                    };
                    guard.probe_quota().unwrap()
                },
            )
        };
        let before = quota();
        assert_eq!(
            before.available_bytes,
            before.config.capacity() - before.config.prepaid_per_probe()
        );
        let count = self.queries.get();
        self.addresses.send_replace(Vec::new());
        wait_until("new list consumed", || self.queries.get() > count).await;
        tokio::time::sleep(OrchestratorConfig::standard().network_change_debounce() * 2).await;
        let after = quota();
        assert!(after.observed_at < before.next_refill_at.unwrap());
        assert_eq!(after.available_bytes, before.available_bytes);
    }
}

pub(super) fn single_charge() -> yukari_connection::YukariArgs {
    use yukari_connection::{
        policy::AddressFilterPolicy,
        quota::{ProbeQuotaConfig, ReachabilityReserve},
    };
    let quota = ProbeQuotaConfig::new(
        512,
        512,
        Duration::from_secs(120),
        512,
        ReachabilityReserve::new(0, 0, 0).unwrap(),
    )
    .unwrap();
    yukari_connection::YukariArgs::client(
        crate::orchestrators::fixtures::max_candidates(8),
        quota,
        AddressFilterPolicy::default(),
    )
}
