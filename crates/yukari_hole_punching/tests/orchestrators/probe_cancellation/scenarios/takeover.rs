//! A pending take is cancelled, replaced and finally overtaken by a packet
//! from the client.

use super::*;

type Link = LinkOf<GatedEndpoint>;
type TakingLink<'a> = Pin<Box<dyn Future<Output = Result<Link, ()>> + 'a>>;
type TakeLink<'a> = Box<dyn FnMut(SocketAddr, SocketAddr) -> TakingLink<'a> + 'a>;

/// Boxes each connector, so the driver is instantiated once for all of them.
fn drive_with<'a>(
    probing: &Probing,
    take: impl FnMut(SocketAddr, SocketAddr) -> TakingLink<'a> + 'a,
) -> Pin<Box<dyn Future<Output = ()> + 'a>> {
    let take: TakeLink<'a> = Box::new(take);
    Box::pin(drive_entity_probes_with(
        probing.server_conn.clone(),
        probing.table.reader.clone(),
        take,
    ))
}

fn poll_once(future: Pin<&mut (dyn Future<Output = ()> + '_)>) -> Poll<()> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

struct TakeFlags {
    polled: Arc<AtomicBool>,
    dropped: Arc<AtomicBool>,
}

impl TakeFlags {
    fn pending_on(&self, peer: SocketAddr) -> BlockedConnectBeside {
        BlockedConnectBeside::Pending {
            peer,
            polled: Arc::clone(&self.polled),
            dropped: Arc::clone(&self.dropped),
        }
    }

    fn reset(&self) {
        self.polled.store(false, Ordering::Release);
        self.dropped.store(false, Ordering::Release);
    }
}

// A host connector can consult the connection. Replacing only the local
// mapping cancels the old wait without settling the request.
fn mapping_change_replaces_the_wait(
    probing: &Probing,
    first: &FirstProbe,
    other: SocketAddr,
    flags: &TakeFlags,
) {
    let called = RefCell::new(Vec::new());
    let mut custom = drive_with(probing, |local, peer| {
        assert!(
            pending_probe(&probing.server_conn, first.path)
                .unwrap()
                .same_request(&first.request)
        );
        assert_eq!(peer, CLIENT_ADDR_2);
        called.borrow_mut().push(local);
        let polled = flags.polled.clone();
        let dropped = flags.dropped.clone();
        Box::pin(async move {
            if local == other {
                return Err(());
            }
            let pending = PendOrReady::Pending { polled, dropped };
            let _ = pending.await;
            Err(())
        })
    });
    assert!(poll_once(custom.as_mut()).is_pending());
    assert!(flags.polled.load(Ordering::Acquire));
    assert!(!flags.dropped.load(Ordering::Acquire));
    probing.set_local(other);
    assert!(poll_once(custom.as_mut()).is_pending());
    assert!(flags.dropped.load(Ordering::Acquire));
    assert!(poll_once(custom.as_mut()).is_pending());
    assert_eq!(*called.borrow(), [SERVER_ADDR, other]);
    drop(custom);
}

/// Returns a valid link from a new binding, with the handle of that binding.
async fn alternate_link(
    probing: &mut Probing,
    other: SocketAddr,
    flags: &TakeFlags,
) -> (BindingHandle<GatedBinding, GatedEndpoint>, Link) {
    let (other_handle, other_driver) = probing
        .server_endpoint
        .add_connect_only_binding(
            GatedBinding {
                inner: probing.net.bind(other),
                blocked: flags.pending_on(CLIENT_ADDR_2),
                gate: probing.gate.clone(),
            },
            BindingDeclarations::default(),
        )
        .unwrap();
    probing.tasks.push(spawn_binding_driver(other_driver));
    let link = within(
        "alternate server link",
        other_handle.connect_link(CLIENT_ADDR_2),
    )
    .await
    .unwrap()
    .link()
    .clone();
    (other_handle, link)
}

// The mapping changes during the very poll that completes the old attempt.
fn mapping_change_during_the_last_poll_discards_the_link(
    probing: &Probing,
    first: &FirstProbe,
    other: SocketAddr,
    old: Link,
    flags: &TakeFlags,
) {
    let selections = RefCell::new(Vec::new());
    let mut remapped = drive_with(probing, |local, peer| {
        assert_eq!(peer, CLIENT_ADDR_2);
        selections.borrow_mut().push(local);
        let old = old.clone();
        Box::pin(async move {
            if local == other {
                probing.set_local(SERVER_ADDR);
                Ok(old)
            } else {
                Err(())
            }
        })
    });
    assert!(poll_once(remapped.as_mut()).is_pending());
    assert_eq!(*selections.borrow(), [other, SERVER_ADDR]);
    assert!(
        pending_probe(&probing.server_conn, first.path)
            .unwrap()
            .same_request(&first.request)
    );
    drop(remapped);
    flags.reset();
}

// Losing the task while taking a link only cancels its attempt. No other task
// runs between the poll and the ownership checks.
fn lost_task_only_cancels_its_take(probing: &Probing, first: &FirstProbe, flags: &TakeFlags) {
    let mut original = Box::pin(drive_entity_probes(
        probing.server_conn.clone(),
        probing.table.reader.clone(),
    ));
    assert!(
        original
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert!(flags.polled.load(Ordering::Acquire));
    drop(original);
    assert!(flags.dropped.load(Ordering::Acquire));
    assert!(
        pending_probe(&probing.server_conn, first.path)
            .unwrap()
            .same_request(&first.request)
    );
    assert!(matches!(
        first.request.observe(),
        EntityProbeObservation::Waiting(_)
    ));
    flags.reset();
}

async fn replace_takes(probing: &mut Probing, first: &FirstProbe, flags: &TakeFlags) {
    let other = addr("198.51.100.2:443");
    mapping_change_replaces_the_wait(probing, first, other, flags);
    let (_other_handle, old) = alternate_link(probing, other, flags).await;
    mapping_change_during_the_last_poll_discards_the_link(probing, first, other, old, flags);
    lost_task_only_cancels_its_take(probing, first, flags);
}

pub(super) async fn client_packet_cancels_pending_take() {
    let flags = TakeFlags {
        polled: Arc::new(AtomicBool::new(false)),
        dropped: Arc::new(AtomicBool::new(false)),
    };
    let (mut probing, link_2, link_3) =
        Probing::start(flags.pending_on(CLIENT_ADDR_2), standard_entity_yukari()).await;
    let first = probing.first_pairing(link_2).await;
    Box::pin(replace_takes(&mut probing, &first, &flags)).await;
    probing.spawn_probes();
    await_pending_take(&flags.polled, &flags.dropped).await;

    let p2 = probing.second_pairing(link_3);
    wait_until(
        "second active probe passes the first pending attempt",
        || !probing.net.sent_to(CLIENT_ADDR_3).is_empty(),
    )
    .await;
    assert!(!flags.dropped.load(Ordering::Acquire));
    assert_eq!(
        probing.server_path_state(first.path),
        Some(PathState::Prepared)
    );

    // Receiving the first client's direct probe cancels its pending connect.
    probing.gate.release(CLIENT_ADDR_2);
    wait_until(
        "PathId(1) pending connect_fut is cancelled and dropped",
        || flags.dropped.load(Ordering::Acquire),
    )
    .await;
    probing.second_probe_sent().await;

    within("independent probe decision", first.wait).await;
    let EntityProbeObservation::Decided(outcome) = first.request.observe() else {
        panic!("the first decision must be retained");
    };
    assert!(matches!(outcome, EntityProbeOutcome::PathOpened));
    probing.open_both_paths(first.path, p2).await;
}
