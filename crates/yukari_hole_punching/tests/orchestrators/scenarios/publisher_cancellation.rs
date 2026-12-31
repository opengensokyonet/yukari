//! An external driver can move between tasks and be cancelled while the connection stays open.

use super::*;
use nitori_driver::need::Cap;
use sakuya_connection::v1::application_handles::entry::ConnectionLoan;
use std::{
    sync::Weak,
    task::{Context, Wake, Waker},
};
use tokio::sync::Notify;
use yukari_connection::capabilities::YukariClientCap;

struct Task(Arc<Notify>);

impl Wake for Task {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

fn poll_waiting(wait: Pin<&mut impl Future>, woke: &Arc<Notify>) -> Weak<Task> {
    let task = Arc::new(Task(Arc::clone(woke)));
    let weak = Arc::downgrade(&task);
    let waker = Waker::from(task);
    assert!(wait.poll(&mut Context::from_waker(&waker)).is_pending());
    drop(waker);
    assert!(
        weak.upgrade().is_some(),
        "pending observation lost its task"
    );
    weak
}

// No other task runs between either poll and the release observations.
fn assert_released(driver: impl Future) {
    let mut driver = Box::pin(driver);
    let woke = Arc::new(Notify::new());
    let old = poll_waiting(driver.as_mut(), &woke);
    let current = poll_waiting(driver.as_mut(), &woke);
    assert!(old.upgrade().is_none(), "driver kept the replaced task");
    drop(driver);
    assert!(current.upgrade().is_none(), "driver kept the last task");
    let mut cx = Context::from_waker(Waker::noop());
    assert!(std::pin::pin!(woke.notified()).poll(&mut cx).is_pending());
}

#[test]
fn entity_publisher_releases_replaced_and_cancelled_tasks() {
    run(async {
        let server_addr = addr("198.51.100.1:443");
        let client_addr = addr("192.0.2.1:50000");
        let net = MemoryNetwork::new(TokioClock, 4, server_addr, Impairments::default());

        let server_cfg = ServerConnectionConfig::new(
            server_crypto_capacities(),
            thresholds(),
            list![
                v1_config!(BaseServerChoices, BaseParts),
                multipath_args(true),
                standard_entity_yukari(),
            ],
        )
        .unwrap();
        let crate::host::Listening {
            endpoint: server_endpoint,
            mut incoming,
            service,
        } = crate::host::server(
            endpoint_config(0x5e5e_3000_0000_0000),
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                CapacityFraction::new(1, core::num::NonZeroU32::new(2).unwrap()).unwrap(),
            ),
            crate::orchestrators::fixtures::DEADLINE,
        );
        let (_, server_binding_driver) = server_endpoint
            .add_accepting_binding::<_, Primary>(
                net.bind(server_addr),
                BindingDeclarations::default(),
            )
            .unwrap();

        let client_cfg = ClientConfig::new(
            client_crypto_capacities(),
            thresholds(),
            list![
                v1_config!(BaseClientChoices, BaseParts),
                multipath_args(true),
                standard_client_yukari(8),
            ],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let client_endpoint = crate::host::client(endpoint_config(0xc11e_3000_0000_0000));
        let (client_handle, client_binding_driver) = client_endpoint
            .add_connect_only_binding::<_, Primary>(
                net.bind(client_addr),
                BindingDeclarations::default(),
            )
            .unwrap();

        let mut tasks = vec![
            service,
            spawn_binding_driver(server_binding_driver),
            spawn_binding_driver(client_binding_driver),
        ];

        let outgoing = within(
            "client takes initial link",
            client_handle.connect_link(server_addr),
        )
        .await
        .unwrap();
        let outgoing = outgoing.configure::<BaseClient>(client_cfg, target());
        let sakuya_test_support::driving::SharedStart {
            connection: client_state,
            driver: client_work,
        } = crate::host::share(
            outgoing.start().unwrap(),
            crate::host::client_handshake(crate::host::client_tickets()),
        );
        let client_conn =
            ConnectionHandle::new(client_state.clone()).expect("shared driver already claimed");
        tasks.push(crate::host::spawn(client_work));

        let Some(input) = within("incoming connection", incoming.recv()).await else {
            panic!("server stopped accepting");
        };
        let started = input.start::<BaseServer>(server_cfg).unwrap();
        let sakuya_test_support::driving::SharedStart {
            connection: server_state,
            driver: server_work,
        } = crate::host::share(started, crate::host::server_handshake());
        let server_conn =
            ConnectionHandle::new(server_state.clone()).expect("shared driver already claimed");

        let observe = |source: CountingAddressStub| {
            assert_released(drive_entity_publisher::<_, NoAddressLink, _>(
                server_conn.clone(),
                source,
                (),
                core::time::Duration::from_secs(10),
            ));
        };
        let client_source = CountingAddressStub::default();
        let observe_client = || {
            assert_released(drive_client_beside::<_, NoAddressLink, _, _>(
                client_conn.clone(),
                OrchestratorConfig::standard(),
                client_source.clone(),
                client_source.clone(),
            ));
        };

        // Only negotiation can wake this publisher before the server driver starts.
        let source = CountingAddressStub::default();
        observe(source.clone());
        assert_released(drive_entity_probes::<_, NoAddressLink, _>(
            server_conn.clone(),
            CountingAddressStub::default(),
        ));
        source.assert_untouched();
        observe_client();
        client_source.assert_untouched();

        tasks.push(crate::host::spawn(server_work));
        within("client handshake", client_conn.handshake_completed())
            .await
            .unwrap();
        within("server handshake", server_conn.handshake_completed())
            .await
            .unwrap();

        // The address wait returns Ready(None) without retaining a waker.
        observe(source.clone());
        assert_released(drive_entity_probes::<_, NoAddressLink, _>(
            server_conn.clone(),
            CountingAddressStub::default(),
        ));
        assert!(source.total_visit_calls() > 0);
        assert_eq!(source.total_wait_calls(), 1);
        observe_client();
        assert!(client_source.total_visit_calls() > 0);
        assert!(client_source.total_wait_calls() > 0);

        // Keep both drivers running. The close reaction runs when the
        // client driver processes the close request. Wait for the task's
        // actual wake before polling the subscription again.
        type Client = Cap<YukariClientCap<BaseClientChoices, BaseParts>>;
        let mut changed = client_conn.lend_connection::<Client, (), _>(|loan| match loan {
            ConnectionLoan::Live(mut guard) => guard.observer_changed(),
            ConnectionLoan::Ended(_) => panic!("client already ended"),
        });
        let woke = Arc::new(Notify::new());
        let current = poll_waiting(Pin::new(&mut changed), &woke);
        client_conn.close(AppClose(0));
        within("client observer notified on close", woke.notified()).await;
        assert!(current.upgrade().is_none());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(Pin::new(&mut changed).poll(&mut cx).is_ready());
        let _ = within("client closed", client_conn.closed()).await;
        drop((incoming, client_handle));
        server_endpoint.close();
        client_endpoint.close();
        for task in tasks {
            within("task ended", task).await.unwrap();
        }
    });
}
