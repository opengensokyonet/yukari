//! Endpoint admission and external TLS for the local integration fixtures.

use std::{cell::RefCell, future::Future, rc::Rc, time::Duration};

use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    connection_driver::{ConnectionComposition, ConnectionDriver},
    v1::{
        common_choices::V1Choices,
        handshake::{HandshakeConnection, Started},
    },
};
use sakuya_endpoint_v1::{
    address_token::{AddressTokens, AeadAddressTokens},
    choices::{EndpointChoices, PeerOf},
    config::EndpointConfig,
    endpoint::Endpoint,
    incoming::registered::ReadyInput,
    quota::ServerQuotas,
    retry::LoadStatelessRetryPolicy,
    unmatched::{
        RoutingConfig,
        admission::{Admission, ServerLoad},
        queue::{QueuedReceiver, queued},
        serving::{InitialService, initial_server, serve_versions},
    },
};
use sakuya_test_support::driving::{self, HandshakeRole, SharedStart};
use tokio::{
    sync::mpsc,
    task::{JoinHandle, JoinSet},
};

type Tokens = AeadAddressTokens<AwsLcBackend>;
pub(crate) type Incoming<E> = mpsc::Receiver<ReadyInput<E, Tokens>>;

pub(crate) struct Listening<E: EndpointChoices>
where
    Tokens: AddressTokens<PeerOf<E>>,
{
    pub(crate) endpoint: Endpoint<E>,
    pub(crate) incoming: Incoming<E>,
    pub(crate) service: JoinHandle<()>,
}

pub(crate) fn server<E>(
    config: EndpointConfig<E>,
    tokens: Tokens,
    retry: LoadStatelessRetryPolicy,
    deadline: Duration,
) -> Listening<E>
where
    E: EndpointChoices<Unmatched = QueuedReceiver<E>>,
    Tokens: AddressTokens<PeerOf<E>>,
{
    let limits = ServerQuotas::default();
    let queues = queued::<E>(limits.version_negotiation_queue_capacity);
    let endpoint = Endpoint::<E>::new(config, RoutingConfig::default(), queues.receiver).unwrap();
    let InitialService {
        mut server,
        replies,
    } = initial_server(
        queues.initials,
        Admission::new(tokens, limits.used_new_tokens_capacity),
        retry,
        limits.retry_send_set_capacity,
    );
    let versions = serve_versions(
        queues.versions,
        AwsLcBackend,
        limits.version_negotiation_send_set_capacity,
    );
    let capacity = limits.incoming_queue_capacity;
    let (ready, incoming) = mpsc::channel(capacity.get());
    let receive = async move {
        let mut waits = JoinSet::<(bool, Option<ReadyInput<E, Tokens>>)>::new();
        let mut early = 0_usize;
        loop {
            let waiting = waits.len() + (capacity.get() - ready.capacity());
            tokio::select! {
                biased;
                () = ready.closed() => break,
                Some(finished) = waits.join_next(), if !waits.is_empty() => {
                    let (born_early, result) = finished.unwrap();
                    early -= usize::from(born_early);
                    if let Some(input) = result
                        && ready.send(input).await.is_err()
                    {
                        break;
                    }
                }
                next = server.next(|| ServerLoad { waiting, capacity }) => {
                    let Some(next) = next else { break };
                    let Ok(input) = next else { continue };
                    let born_early = input.facts().born_from_zero_rtt;
                    // A full set must not prevent the next queued Initial
                    // from being offered to an existing 0-RTT registration.
                    if waiting >= capacity.get() || (born_early && early >= limits.zero_rtt_incoming_limit) {
                        continue;
                    }
                    early += usize::from(born_early);
                    waits.spawn_local(async move {
                        let ready = tokio::time::timeout(deadline, input.initial_arrived())
                            .await.ok().and_then(Result::ok);
                        (born_early, ready)
                    });
                }
            }
        }
        waits.shutdown().await;
    };
    let service = tokio::task::spawn_local(async move {
        tokio::join!(receive, replies.run(), versions.replies.run());
    });
    Listening {
        endpoint,
        incoming,
        service,
    }
}

pub(crate) fn client<E: EndpointChoices<Unmatched = QueuedReceiver<E>>>(
    config: EndpointConfig<E>,
) -> Endpoint<E> {
    let queues = queued::<E>(std::num::NonZeroUsize::MIN);
    queues.control.pause();
    Endpoint::<E>::new(config, RoutingConfig::default(), queues.receiver).unwrap()
}

pub(crate) fn share<C: HandshakeConnection>(
    started: Started<C>,
) -> SharedStart<Rc<RefCell<ConnectionDriver<C>>>>
where
    <<C as ConnectionComposition>::Choices as V1Choices>::Side: HandshakeRole<C>,
{
    driving::share(started, |driver| Rc::new(RefCell::new(driver)))
}

pub(crate) fn spawn(driver: impl Future + 'static) -> JoinHandle<()> {
    tokio::task::spawn_local(async move {
        let _ = driver.await;
    })
}
