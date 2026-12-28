use super::*;
use core::{
    future::{Pending, pending},
    net::SocketAddr,
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};
use nitori_hetero::sum::Sum3;
use sakuya_connection::v1::application_handles::capabilities::ConnectionCloseCause;
use sakuya_connection_address_discovery::ObservedAddress;
use sakuya_link::{LinkId, OutgoingDatagram, SendAcceptance};
use sakuya_stream_v1::connection::CloseReason;
use tokio::sync::watch;
use yukari_address::{
    driver::drive_external_address_source,
    external_lookup::{ExternalAddressLookup, ObservationVersion},
    shared::SharedAddressTable,
};

type Peer = Sum3<SocketAddr, u8, SocketAddr>;
#[derive(Clone)]
struct TestLink(LinkId<u16, Peer>);
impl Link for TestLink {
    type Local = u16;
    type Peer = Peer;
    type LentPayload<'a> = Box<[u8]>;
    type Instant = Duration;
    type RecvError = !;
    type Recv<'a> = Pending<Result<sakuya_link::ReceivedDatagram<Box<[u8]>, Self>, !>>;
    type Ended = Pending<!>;
    type MaxDatagramSizeError = !;
    type SendError = !;
    type Send<'a> = Pending<Result<SendAcceptance<Duration>, !>>;
    type MaxDatagramSizeChanged = Pending<()>;
    fn id(&self) -> &LinkId<u16, Peer> {
        &self.0
    }
    fn may_mark_ecn(&self) -> bool {
        false
    }
    fn max_datagram_size(&self) -> Result<usize, !> {
        Ok(sakuya_link::MIN_DATAGRAM_SIZE)
    }
    fn recv(&self) -> Self::Recv<'_> {
        pending()
    }
    fn ended(&self) -> Self::Ended {
        pending()
    }
    fn send<'a>(&self, _: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        pending()
    }
    fn max_datagram_size_changed(&self) -> Self::MaxDatagramSizeChanged {
        pending()
    }
}

type Reports = Vec<(u16, Peer, SocketAddr)>;
#[derive(Clone)]
struct Provider(watch::Receiver<Reports>);
impl ConnectionCloseCause for Provider {
    type CloseCause = std::io::Error;
}
impl WatchObservedAddresses<TestLink> for Provider {
    type Watch = Self;
    fn watch_observed_addresses(&self) -> Self {
        self.clone()
    }
}
type Closed = ConnectionClosedError<std::io::Error>;
fn closed() -> Closed {
    Closed::new(CloseReason::IdleTimeout)
}
impl ReadObservedAddresses<TestLink> for Provider {
    type Changed<'a> = impl Future<Output = Result<(), Closed>> + 'a;
    fn read(&mut self, mut read: impl FnMut(ObservedAddress<'_, TestLink>)) -> Result<(), Closed> {
        self.0.has_changed().map_err(|_| closed())?;
        for (local, observer, address) in self.0.borrow_and_update().iter() {
            read(ObservedAddress {
                local,
                observer,
                address: *address,
            });
        }
        Ok(())
    }
    fn changed(&self) -> Self::Changed<'_> {
        let mut rx = self.0.clone();
        async move { rx.changed().await.map_err(|_| closed()) }
    }
}
type Source = QadAddressSource<TestLink, Provider>;
type Change = ExternalAddressChange<TestLink>;
fn setup(reports: Reports) -> (watch::Sender<Reports>, Source) {
    let (tx, rx) = watch::channel(reports);
    (tx, QadAddressSource::new(&Provider(rx)))
}
fn addr(port: u16) -> SocketAddr {
    ([203, 0, 113, 1], port).into()
}
fn report(local: u16, port: u16) -> (u16, Peer, SocketAddr) {
    (local, Peer::V2(addr(443)), addr(port))
}
fn observed(local: u16, port: u16) -> Change {
    Change::Observed {
        local,
        external: Peer::V2(addr(port)),
    }
}
fn poll_once<F: Future>(f: std::pin::Pin<&mut F>) -> Poll<F::Output> {
    f.poll(&mut Context::from_waker(Waker::noop()))
}
fn ready<F: Future>(f: F) -> F::Output {
    let Poll::Ready(result) = poll_once(pin!(f)) else {
        panic!("expected an immediate result")
    };
    result
}

#[test]
fn initial_change_replacement_loss_and_cancellation() {
    let (tx, mut source) = setup(vec![report(1, 10)]);
    assert_eq!(ready(source.next_change()).unwrap(), observed(1, 10));
    tx.send_replace(vec![report(1, 10)]);
    {
        let mut waiting = pin!(source.next_change());
        assert!(poll_once(waiting.as_mut()).is_pending());
        tx.send_replace(vec![report(1, 11)]);
        // Drop the notified wait before it can consume the change.
    }
    assert_eq!(ready(source.next_change()).unwrap(), observed(1, 11));
    tx.send_replace(vec![]);
    assert_eq!(
        ready(source.next_change()).unwrap(),
        Change::Lost { local: 1 }
    );
    assert!(poll_once(pin!(source.next_change())).is_pending());
    drop(tx);
    let error = ready(source.next_change()).unwrap_err();
    assert!(std::error::Error::source(&error).unwrap().is::<Closed>());
    assert!(
        matches!(error, QadSourceError::Closed { source } if matches!(source.reason(), CloseReason::IdleTimeout))
    );
}

#[test]
fn unsupported_and_conflicting_reports_do_not_publish_stale_mappings() {
    let (tx, mut source) = setup(vec![report(1, 10), report(1, 10)]);
    assert_eq!(ready(source.next_change()).unwrap(), observed(1, 10));
    tx.send_replace(vec![(1, Peer::V1(2), addr(9))]);
    assert_eq!(
        ready(source.next_change()).unwrap(),
        Change::Lost { local: 1 }
    );
    tx.send_replace(vec![report(1, 10), report(1, 11), report(1, 10)]);
    assert!(poll_once(pin!(source.next_change())).is_pending());
    tx.send_replace(vec![report(1, 11)]);
    assert_eq!(ready(source.next_change()).unwrap(), observed(1, 11));
}

#[test]
fn churn_drains_removals_first_and_overflow_is_terminal() {
    let batch = |start: u16| (start..).take(MAX_REPORTS).map(|i| report(i, i)).collect();
    let (tx, mut source) = setup(batch(0));
    for start in [0, 100, 200, 300] {
        tx.send_replace(batch(start));
        if start > 0 {
            for _ in 0..MAX_REPORTS {
                assert!(
                    matches!(ready(source.next_change()), Ok(Change::Lost { local }) if local < start)
                );
            }
        }
        for _ in 0..MAX_REPORTS {
            drop(source.next_change());
            assert!(
                matches!(ready(source.next_change()), Ok(Change::Observed { local, .. }) if local >= start)
            );
        }
        assert!(source.pending.is_empty());
        assert_eq!(source.previous.len(), MAX_REPORTS);
    }
    tx.send_replace(vec![report(0, 0); MAX_REPORTS + 1]);
    assert!(matches!(
        ready(source.next_change()),
        Err(QadSourceError::TooManyReports)
    ));
    tx.send_replace(vec![]);
    assert!(matches!(
        ready(source.next_change()),
        Err(QadSourceError::TooManyReports)
    ));
}

#[test]
fn connection_close_invalidates_the_unconsumed_batch() {
    let (tx, mut source) = setup(vec![report(1, 10), report(2, 20)]);
    assert!(ready(source.next_change()).is_ok());
    drop(tx);
    assert!(matches!(
        ready(source.next_change()),
        Err(QadSourceError::Closed { .. })
    ));
}

#[tokio::test]
async fn driver_isolates_locals_and_clears_only_this_provider() {
    let (tx, source) = setup(vec![report(1, 10), report(2, 20)]);
    let table = SharedAddressTable::<TestLink>::new();
    let other = table.writer.register_source();
    other.apply(observed(1, 99));
    let task = tokio::spawn(drive_external_address_source(
        source,
        table.writer.register_source(),
    ));
    let check = async {
        let reader = &table.reader;
        let addresses = |i| {
            let mut set = Vec::new();
            reader.visit_external_addresses(&i, |peer| set.push(*peer));
            set
        };
        reader
            .wait_external_change(&2, ObservationVersion::EMPTY)
            .await
            .unwrap();
        assert!(addresses(1).contains(&Peer::V2(addr(10))));
        assert_eq!(addresses(2), [Peer::V2(addr(20))]);
        let unchanged = reader.observation_version(&2);
        let seen = reader.observation_version(&1);
        tx.send_replace(vec![report(2, 20)]);
        reader.wait_external_change(&1, seen).await.unwrap();
        assert_eq!(addresses(1), [Peer::V2(addr(99))]);
        assert_eq!(reader.observation_version(&2), unchanged);
        drop(tx);
        assert!(
            matches!(task.await.unwrap(), QadSourceError::Closed { source } if matches!(source.reason(), CloseReason::IdleTimeout))
        );
        assert!(addresses(2).is_empty());
        assert_eq!(addresses(1), [Peer::V2(addr(99))]);
    };
    tokio::time::timeout(Duration::from_secs(2), check)
        .await
        .expect("provider update or close failed to wake the driver");
}

#[test]
fn overflow_between_deliveries_discards_batch_and_registration() {
    let (tx, mut source) = setup(vec![report(1, 10), report(2, 20)]);
    let table = SharedAddressTable::<TestLink>::new();
    let registration = table.writer.register_source();
    registration.apply(ready(source.next_change()).unwrap());
    assert_eq!(source.pending.len(), 1);
    tx.send_replace(vec![report(3, 30); MAX_REPORTS + 1]);
    assert!(matches!(
        ready(source.next_change()),
        Err(QadSourceError::TooManyReports)
    ));
    assert_eq!(source.previous.capacity(), 0);
    assert_eq!(source.pending.capacity(), 0);
    tx.send_replace(vec![report(4, 40)]);
    assert!(matches!(
        ready(drive_external_address_source(source, registration)),
        QadSourceError::TooManyReports
    ));
    for local in 1..=4 {
        assert_eq!(
            table.reader.observation_version(&local),
            ObservationVersion::EMPTY
        );
    }
}

#[test]
fn update_during_delivery_and_cancel_before_last_removal() {
    let (tx, mut source) = setup(vec![report(1, 10), report(2, 20)]);
    let first = ready(source.next_change()).unwrap();
    tx.send_replace(Vec::new());
    let second = ready(source.next_change()).unwrap();
    assert_ne!(first, second);
    assert!(matches!(second, Change::Observed { .. }));
    let Change::Lost { local } = ready(source.next_change()).unwrap() else {
        panic!()
    };
    drop(source.next_change());
    assert_eq!(
        ready(source.next_change()).unwrap(),
        Change::Lost { local: 3 - local }
    );
    assert!(poll_once(pin!(source.next_change())).is_pending());
}

#[test]
fn cancelled_waits_release_wakers_and_only_the_latest_is_notified() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::task::Wake;
    #[derive(Default)]
    struct Counter(AtomicUsize);
    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    let (tx, mut source) = setup(vec![]);
    let old = Arc::new(Counter::default());
    let new = Arc::new(Counter::default());
    fn poll<F: Future>(future: std::pin::Pin<&mut F>, counter: &Arc<Counter>) -> Poll<F::Output> {
        future.poll(&mut Context::from_waker(&Waker::from(counter.clone())))
    }
    for _ in 0..8 {
        assert!(poll(pin!(source.next_change()), &old).is_pending());
        assert_eq!(Arc::strong_count(&old), 1);
    }
    {
        let mut wait = pin!(source.next_change());
        assert!(poll(wait.as_mut(), &old).is_pending());
        assert!(poll(wait.as_mut(), &new).is_pending());
        assert_eq!(Arc::strong_count(&old), 1);
        tx.send_replace(vec![report(1, 10)]);
        assert_eq!(old.0.load(Ordering::Relaxed), 0);
        assert_eq!(new.0.load(Ordering::Relaxed), 1);
    }
    assert_eq!(ready(source.next_change()).unwrap(), observed(1, 10));
    drop(tx);
    assert!(ready(source.next_change()).is_err());
    assert_eq!(source.previous.capacity(), 0);
}
