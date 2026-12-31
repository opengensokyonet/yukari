//! The provider and the two traversal applications. Each application owns
//! one binding, one discovery connection and one end-to-end connection.
macro_rules! event {
    ($record:expr, $($args:tt)*) => {
        $record.events.emit(format_args!($($args)*))
    };
}
mod endpoint;
mod failure;
pub(crate) mod output;
mod record;
mod shutdown;
#[cfg(test)]
mod tests;

use nitori_hetero::sum::Sum1;
use sakuya_connection::{
    connection_driver::Connection, prelude::*,
    v1::application_handles::connection::ConnectionHandle,
};
use sakuya_connection_keep_alive::{KeepAliveInterval, keep_alive};
use sakuya_endpoint_v1::{choices::LinkOf, config::BindingDeclarations, endpoint::BindingHandle};
use sakuya_link::{EcnMarking, Link, OutgoingDatagram};
use std::{cell::RefCell, net::SocketAddr, rc::Rc, time::Duration};
use tokio::{task::JoinSet, time::timeout};
use yukari_address::{
    ExternalAddressChange, ExternalAddressSource,
    driver::drive_external_address_source,
    external_lookup::{ExternalAddressLookup, ObservationVersion},
    shared::{SharedAddressReader, SharedAddressTable},
};
use yukari_address_discovery::QadAddressSource;
use yukari_hole_punching::{
    external_driver::{drive_client_beside, drive_entity_probes, drive_entity_publisher},
    policy::OrchestratorConfig,
};
use yukari_test_support::{composition::target, host};

use endpoint::*;
pub(super) use failure::TrialError;
use failure::*;
pub(super) use record::Record;
use record::Stage;
use sakuya_stream_v1::connection::{CloseReason, ConnectionClosedError, ImmediateClose};
pub(super) use shutdown::serve;
use shutdown::{Connections, stop_service};
use snafu::{OptionExt, ResultExt};
pub(super) type Result<T> = std::result::Result<T, TrialError>;
type Handle<C> = ConnectionHandle<Rc<RefCell<Connection<C>>>>;
type Bound = BindingHandle<Binding, Network>;
type Reader = SharedAddressReader<SocketLink>;
const SETUP: Duration = Duration::from_secs(30);

#[cfg(test)]
async fn provider(binding: Binding) -> Result<()> {
    serve(binding, std::future::pending()).await
}

fn only<T>(value: Sum1<T>) -> T {
    match value {
        Sum1::V0(inner) => inner,
        Sum1::Next(empty) => match empty {},
    }
}

// The endpoint wraps each address in a one-member sum. The default
// traversal drivers use the underlying socket addresses in their table.
struct SocketSource<'a, S> {
    source: S,
    record: &'a RefCell<Record>,
    publishing: bool,
}
impl<S: ExternalAddressSource<LinkOf<Network>>> ExternalAddressSource<SocketLink>
    for SocketSource<'_, S>
{
    type Error = S::Error;
    type NextChange<'a>
        = impl Future<Output = std::result::Result<ExternalAddressChange<SocketLink>, Self::Error>>
    where
        Self: 'a;
    fn next_change(&mut self) -> Self::NextChange<'_> {
        async move {
            Ok(match self.source.next_change().await? {
                ExternalAddressChange::Observed { local, external } => {
                    let local = only(local);
                    let external = only(external);
                    {
                        let mut record = self.record.borrow_mut();
                        let previous = record.external.replace(external);
                        record.last_observed = Some(external);
                        if self.publishing {
                            if let Some(old) = previous {
                                event!(
                                    record,
                                    "event=publication_intent address={old} withdrawn=true elapsed_ms={}",
                                    record.elapsed().as_millis()
                                );
                            }
                            event!(
                                record,
                                "event=publication_intent address={external} withdrawn=false elapsed_ms={}",
                                record.elapsed().as_millis()
                            );
                        }
                    }
                    event!(
                        self.record.borrow(),
                        "event=observed local={local} external={external} elapsed_ms={}",
                        self.record.borrow().elapsed().as_millis()
                    );
                    ExternalAddressChange::Observed { local, external }
                }
                ExternalAddressChange::Lost { local } => {
                    let local = only(local);
                    let previous = self.record.borrow_mut().external.take();
                    if let Some(old) = previous
                        && self.publishing
                    {
                        event!(
                            self.record.borrow(),
                            "event=publication_intent address={old} withdrawn=true elapsed_ms={}",
                            self.record.borrow().elapsed().as_millis()
                        );
                    }
                    event!(
                        self.record.borrow(),
                        "event=lost local={local} elapsed_ms={}",
                        self.record.borrow().elapsed().as_millis()
                    );
                    ExternalAddressChange::Lost { local }
                }
            })
        }
    }
}

pub(super) enum Side {
    Client,
    Entity { registration: Vec<u8> },
}

pub(super) struct Trial {
    pub(super) provider: SocketAddr,
    pub(super) forwarder: SocketAddr,
    pub(super) side: Side,
    pub(super) duration: Duration,
}

async fn setup<T>(
    record: &RefCell<Record>,
    stage: Stage,
    wait: impl Future<Output = T>,
) -> Result<T> {
    record.borrow_mut().stage = stage;
    let limit = if matches!(stage, Stage::Admission) {
        Duration::from_secs(120)
    } else {
        SETUP
    };
    timeout(limit, wait).await.context(TimeoutSnafu)
}

// Completion is meaningful only after the end-to-end handshake. The
// first window to expire ends observation for both sides. Neither a
// provider close nor a generic clean application close can satisfy this.
fn peer_finished<C>(
    reason: CloseReason<C>,
    record: &RefCell<Record>,
) -> std::result::Result<(), ConnectionClosedError<C>> {
    if matches!(&reason, CloseReason::Peer(ImmediateClose::Application(close))
        if close.code.get().get() == u64::from(shutdown::COMPLETE))
        && record.borrow().stage == Stage::Traversal
    {
        record.borrow_mut().peer_completed = true;
        Ok(())
    } else {
        Err(ConnectionClosedError::new(reason))
    }
}

impl Trial {
    pub(super) async fn run_until(
        self,
        binding: Binding,
        record: &RefCell<Record>,
        stop: impl Future<Output = std::io::Result<()>>,
    ) -> Result<()> {
        let (endpoint, incoming, service) = match self.side {
            Side::Client => (client(), None, None),
            Side::Entity { .. } => {
                let host::Listening {
                    endpoint,
                    incoming,
                    service,
                } = listen();
                (endpoint, Some(incoming), Some(service))
            }
        };
        let result = async {
            let (handle, driver) = endpoint
                .add_accepting_binding(binding, BindingDeclarations::default())
                .context(AddBindingSnafu)?;
            tokio::pin!(driver);
            let mut connections = Connections::new();
            let mut ended = false;
            let result = {
                // Inspect a synchronous writer failure after every poll,
                // including polls that otherwise leave the trial pending.
                let work = self.discover(handle, incoming, record, &mut connections);
                tokio::pin!(work);
                tokio::select! {
                    biased;
                    requested = stop => requested.context(StopSnafu).and(Err(TrialError::Interrupted)),
                    reason = &mut driver => { ended = true; Err(TrialError::binding(reason)) },
                    result = std::future::poll_fn(|cx| {
                        let progress = work.as_mut().poll(cx);
                        if let Err(error) = record.borrow().events.check() {
                            return std::task::Poll::Ready(Err(error));
                        }
                        progress
                    }) => result,
                }
            };
            if matches!(&result, Err(TrialError::Discovery { .. } | TrialError::DiscoveryClosed { .. } | TrialError::TableClosed | TrialError::BindingEnded { .. } | TrialError::EndpointStopped)) {
                record.borrow_mut().external = None;
            }
            record.borrow_mut().snapshots();
            let result = result.and(record.borrow().events.check());
            let code = match &result {
                Ok(()) => shutdown::COMPLETE,
                Err(TrialError::Interrupted) => shutdown::INTERRUPTED,
                Err(_) => shutdown::FAILED,
            };
            result.and(connections.close(&mut driver, ended, code).await)
        }
        .await;
        endpoint.close();
        result.and(stop_service(service).await)
    }

    async fn discover(
        self,
        binding: Bound,
        incoming: Option<host::Incoming<Network>>,
        record: &RefCell<Record>,
        connections: &mut Connections,
    ) -> Result<()> {
        let link = setup(
            record,
            Stage::ProviderLink,
            binding.connect_link(self.provider),
        )
        .await?
        .context(ConnectSnafu {
            remote: self.provider,
        })?;
        let local = only(link.link().id().local);
        record.borrow_mut().local = Some(local);
        event!(
            record.borrow(),
            "event=discovery local={local} provider={} forwarder={}",
            self.provider,
            self.forwarder
        );
        record.borrow_mut().stage = Stage::ProviderHandshake;
        record.borrow().events.check()?;
        let outgoing = link.configure::<Receiver>(receiver_config(), target());
        let shared = host::share(
            outgoing.start().context(StartDiscoverySnafu)?,
            host::client_handshake(host::client_tickets()),
        );
        let handle =
            ConnectionHandle::new(shared.connection).expect("shared driver already claimed");
        connections.drive(
            shutdown::Role::Discovery,
            handle.clone(),
            shared.driver,
            std::future::pending(),
        );
        setup(
            record,
            Stage::ProviderHandshake,
            handle.handshake_completed(),
        )
        .await?
        .context(DiscoveryClosedSnafu)?;
        let elapsed = record.borrow().elapsed();
        record.borrow_mut().provider_handshake = Some(elapsed);
        let source = SocketSource {
            source: QadAddressSource::new(&handle),
            record,
            publishing: matches!(self.side, Side::Entity { .. }),
        };
        let table = SharedAddressTable::<SocketLink>::new();
        let changes = drive_external_address_source(source, table.writer.register_source());
        let traversal = async {
            setup(
                record,
                Stage::Observation,
                table
                    .reader
                    .wait_external_change(&local, ObservationVersion::EMPTY),
            )
            .await?
            .context(TableClosedSnafu)?;
            self.traverse(binding, incoming, local, table.reader, record, connections)
                .await
        };
        tokio::select! {
            biased;
            source = changes => Err(TrialError::Discovery { source }),
            reason = keep_alive(handle.clone(), KeepAliveInterval::TEN_SECONDS) => Err(TrialError::DiscoveryClosed { source: ConnectionClosedError::new(reason) }),
            result = traversal => result,
        }
    }

    async fn traverse(
        self,
        binding: Bound,
        incoming: Option<host::Incoming<Network>>,
        local: SocketAddr,
        reader: Reader,
        record: &RefCell<Record>,
        connections: &mut Connections,
    ) -> Result<()> {
        let link = setup(
            record,
            Stage::ForwarderLink,
            binding.connect_link(self.forwarder),
        )
        .await?
        .context(ConnectSnafu {
            remote: self.forwarder,
        })?;
        if only(link.link().id().local) != local {
            return Err(TrialError::LocalMismatch);
        }
        match self.side {
            Side::Client => {
                record.borrow_mut().stage = Stage::Handshake;
                let outgoing = link.configure::<Client>(client_config(), target());
                let shared = host::share(
                    outgoing.start().context(StartClientSnafu)?,
                    host::client_handshake(host::client_tickets()),
                );
                let handle = ConnectionHandle::new(shared.connection)
                    .expect("shared driver already claimed");
                connections.drive(
                    shutdown::Role::Client,
                    handle.clone(),
                    shared.driver,
                    std::future::pending(),
                );
                setup(record, Stage::Handshake, handle.handshake_completed())
                    .await?
                    .context(ClientClosedSnafu)?;
                record.borrow_mut().connected();
                let drive = drive_client_beside(
                    handle.clone(),
                    OrchestratorConfig::default(),
                    reader.clone(),
                    reader,
                );
                tokio::select! {
                    biased;
                    reason = handle.closed() => peer_finished(reason, record).context(ClientClosedSnafu),
                    () = drive => Err(TrialError::TraversalStopped),
                    result = record::client(&handle, record, self.forwarder, self.duration) => result,
                }
            }
            Side::Entity { registration } => {
                let mut incoming = incoming.context(AdmissionStoppedSnafu)?;
                let datagrams = [OutgoingDatagram {
                    payload: &registration,
                    ecn: EcnMarking::NotEct,
                }];
                let accept = async {
                    loop {
                        link.link()
                            .send(&datagrams)
                            .await
                            .map_err(only)
                            .context(RegistrationSnafu)?;
                        event!(
                            record.borrow(),
                            "event=registration_sent local={local} forwarder={}",
                            self.forwarder
                        );
                        record.borrow().events.check()?;
                        tokio::select! {
                            input = incoming.recv() => {
                                let input = input.context(AdmissionStoppedSnafu)?;
                                let first = input.first_link_id();
                                if only(first.peer) == self.forwarder && only(first.local) == local {
                                    return Ok::<_, TrialError>(input);
                                }
                            },
                            _ = tokio::time::sleep(Duration::from_secs(10)) => {},
                        }
                    }
                };
                let input = setup(record, Stage::Admission, accept).await??;
                record.borrow_mut().stage = Stage::Handshake;
                let started = input
                    .start::<Entity>(entity_config())
                    .context(StartEntitySnafu)?;
                drop(incoming);
                let shared = host::share(started, host::server_handshake());
                let handle = ConnectionHandle::new(shared.connection)
                    .expect("shared driver already claimed");
                connections.drive(
                    shutdown::Role::Entity,
                    handle.clone(),
                    shared.driver,
                    std::future::pending(),
                );
                setup(record, Stage::Handshake, handle.handshake_completed())
                    .await?
                    .context(EntityClosedSnafu)?;
                record.borrow_mut().connected();
                let publish = drive_entity_publisher(
                    handle.clone(),
                    reader.clone(),
                    reader.clone(),
                    Duration::from_secs(10),
                );
                let probes = drive_entity_probes(handle.clone(), reader);
                tokio::select! {
                    biased;
                    reason = handle.closed() => peer_finished(reason, record).context(EntityClosedSnafu),
                    result = publish => {
                        result.context(PublishSnafu)?;
                        Err(TrialError::PublisherStopped)
                    }
                    () = probes => Err(TrialError::ProbesStopped),
                    result = record::entity(&handle, record, self.forwarder, self.duration) => result,
                }
            }
        }
    }
}
