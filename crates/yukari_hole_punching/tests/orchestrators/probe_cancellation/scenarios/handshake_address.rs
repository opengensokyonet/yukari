//! The client sent `disable_active_migration` and asks for a probe of the
//! address of its handshake, to which RFC 10069 §2.2 permits no other path.

use super::*;
use yukari_connection::capabilities::ProbeFailure;

const LOCAL_1: SocketAddr = local(444);
const LOCAL_2: SocketAddr = local(445);

const fn local(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)), port)
}

/// The local end and the peer of each link the host was asked for.
type Contacts = Rc<RefCell<Vec<(SocketAddr, SocketAddr)>>>;

/// Runs the server's probes over bindings of [`LOCAL_1`] and [`LOCAL_2`],
/// the first of which holds the published address.
fn probe_from_new_bindings(probing: &mut Probing) -> Contacts {
    let handles = [LOCAL_1, LOCAL_2].map(|local| {
        let binding = GatedBinding {
            inner: probing.net.bind(local),
            blocked: BlockedConnectBeside::None,
            gate: Arc::clone(&probing.gate),
        };
        let (handle, driver) = probing
            .server_endpoint
            .add_connect_only_binding(binding, BindingDeclarations::default())
            .unwrap();
        probing.tasks.push(spawn_binding_driver(driver));
        Rc::new(handle)
    });
    probing.set_local(LOCAL_1);
    let contacts = Contacts::default();
    let log = Rc::clone(&contacts);
    probing
        .tasks
        .push(tokio::task::spawn_local(drive_entity_probes_with(
            probing.server_conn.clone(),
            probing.table.reader.clone(),
            move |local, peer| {
                log.borrow_mut().push((local, peer));
                let handle = Rc::clone(&handles[usize::from(local == LOCAL_2)]);
                async move {
                    handle
                        .connect_link(peer)
                        .await
                        .map(|outgoing| outgoing.link().clone())
                }
            },
        )));
    contacts
}

fn has_pending(probing: &Probing) -> bool {
    probing
        .server_conn
        .lend_connection::<Cap<YukariEntityCap<PendingServerChoices, Parts>>, (), _>(|loan| {
            let ConnectionLoan::Live(guard) = loan else {
                panic!("server ended");
            };
            !guard.pending_probes().is_empty()
        })
}

pub(super) async fn request_ends_without_a_charge() {
    let terms = Terms {
        paths: 4,
        client_stays: true,
        client: standard_client_yukari(8),
    };
    let (mut probing, link, _) =
        Probing::start_on(terms, BlockedConnectBeside::None, standard_entity_yukari()).await;
    let first = probing.first_pairing_toward(link, CLIENT_ADDR).await;
    let quota = probe_quota(&probing.server_conn).available_bytes;
    let contacts = probe_from_new_bindings(&mut probing);

    within("probe decision", first.wait).await;
    let EntityProbeObservation::Decided(outcome) = first.request.observe() else {
        panic!("the decision must be retained");
    };
    assert!(
        matches!(
            outcome,
            EntityProbeOutcome::Skipped {
                reason: ProbeFailure::SubmissionFailed,
                ..
            }
        ),
        "{outcome:?}"
    );
    assert!(!has_pending(&probing));
    assert_eq!(probe_quota(&probing.server_conn).available_bytes, quota);
    assert_eq!(*contacts.borrow(), [(LOCAL_1, CLIENT_ADDR)]);

    // Another local end would meet the same refusal.
    probing.set_local(LOCAL_2);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(contacts.borrow().len(), 1);

    assert_eq!(
        probing.server_path_state(first.path),
        Some(PathState::Prepared)
    );
    probing.gate.release(CLIENT_ADDR_2);
    wait_until("the client's own packets open the path", || {
        probing.server_path_state(first.path) == Some(PathState::Open)
            && probing.client_path_state(first.path) == Some(PathState::Open)
    })
    .await;
    probing.close_client().await;
    probing.shutdown("driver task ended").await;
}

pub(super) async fn requests_leave_the_queue() {
    // One more than the entity keeps pending.
    const REQUESTS: u32 = 17;
    let charge = ProbeQuotaConfig::standard().prepaid_per_probe();
    let quota = ProbeQuotaConfig::new(
        charge * 32,
        charge,
        Duration::from_secs(2),
        charge,
        ReachabilityReserve::new(0, 0, 0).unwrap(),
    )
    .unwrap();
    let terms = Terms {
        paths: 20,
        client_stays: true,
        client: YukariArgs::client(
            crate::orchestrators::fixtures::max_candidates(8),
            quota,
            AddressFilterPolicy::default(),
        ),
    };
    let (mut probing, link_2, link_3) =
        Probing::start_on(terms, BlockedConnectBeside::None, standard_entity_yukari()).await;
    let last = PathId::new(REQUESTS + 1);
    wait_until("a path for each request", || {
        probing.client_path_state(last) == Some(PathState::Prepared)
            && probing.server_path_state(last) == Some(PathState::Prepared)
    })
    .await;
    let contacts = probe_from_new_bindings(&mut probing);

    for request in 1..=REQUESTS {
        let path = probing.begin_pairing(link_2.clone(), CLIENT_ADDR);
        assert_eq!(path, PathId::new(request));
        let handled = usize::try_from(request).unwrap();
        wait_until(&format!("a link for request {request}"), || {
            contacts.borrow().len() == handled
        })
        .await;
    }
    wait_until("no request stays pending", || !has_pending(&probing)).await;

    probing.begin_pairing(link_3, CLIENT_ADDR_3);
    wait_until("the entity probes another address", || {
        !probing.net.sent_to(CLIENT_ADDR_3).is_empty()
    })
    .await;
    probing.close_client().await;
    probing.shutdown("driver task ended").await;
}
