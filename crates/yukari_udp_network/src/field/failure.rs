//! Failed operations and their original transport causes.
use super::*;
use sakuya_endpoint_v1::{
    binding::BindingStopReason,
    config::ServerConnectionConfig,
    endpoint::{AddBindingError, BindingHandleConnectError},
    incoming::{StartIncomingError, registered::ReadyInput},
    outgoing::{Outgoing, StartOutgoingError},
};
use sakuya_link::{ConnectingLinkBinding, LinkBinding};
use sakuya_stream_v1::connection::ConnectionClosedError;
use snafu::Snafu;
use yukari_address_discovery::QadSourceError;
use yukari_connection::capabilities::EntityMutationError;

type Cause<C> = <Handle<C> as ConnectionCloseCause>::CloseCause;
type IncomingFailure = StartIncomingError<
    ReadyInput<Network, Tokens>,
    ServerConnectionConfig<ServerChoices, Traversal>,
>;

#[derive(Debug, Snafu)]
#[snafu(visibility(pub(super)))]
pub(crate) enum TrialError {
    #[snafu(display("adding the UDP binding"))]
    AddBinding { source: AddBindingError },
    #[snafu(display("UDP binding stopped"))]
    BindingEnded {
        source: <Binding as LinkBinding>::EndReason,
    },
    #[snafu(display("endpoint stopped"))]
    EndpointStopped,
    #[snafu(display("connecting link to {remote}"))]
    Connect {
        remote: SocketAddr,
        source: BindingHandleConnectError<<Binding as ConnectingLinkBinding>::ConnectError>,
    },
    #[snafu(display("starting discovery"))]
    StartDiscovery {
        #[snafu(source(from(StartOutgoingError<Outgoing<Network, Receiver>>, Box::new)))]
        source: Box<StartOutgoingError<Outgoing<Network, Receiver>>>,
    },
    #[snafu(display("starting client"))]
    StartClient {
        #[snafu(source(from(StartOutgoingError<Outgoing<Network, Client>>, Box::new)))]
        source: Box<StartOutgoingError<Outgoing<Network, Client>>>,
    },
    #[snafu(display("starting entity"))]
    StartEntity {
        #[snafu(source(from(IncomingFailure, Box::new)))]
        source: Box<IncomingFailure>,
    },
    #[snafu(display("discovery connection closed"))]
    DiscoveryClosed {
        source: ConnectionClosedError<Cause<ReceiverComposition>>,
    },
    #[snafu(display("client connection closed"))]
    ClientClosed {
        source: ConnectionClosedError<Cause<ClientComposition>>,
    },
    #[snafu(display("entity connection closed"))]
    EntityClosed {
        source: ConnectionClosedError<Cause<EntityComposition>>,
    },
    #[snafu(display("reading external addresses"))]
    Discovery {
        source: QadSourceError<Cause<ReceiverComposition>>,
    },
    #[snafu(display("address table closed"))]
    TableClosed,
    #[snafu(display("bind a specific IP shared by both connections"))]
    LocalMismatch,
    #[snafu(display("sending registration"))]
    Registration {
        source: <SocketLink as Link>::SendError,
    },
    #[snafu(display("admission stopped"))]
    AdmissionStopped,
    #[snafu(display("publishing candidate addresses"))]
    Publish { source: EntityMutationError },
    #[snafu(display("publisher stopped"))]
    PublisherStopped,
    #[snafu(display("entity probes stopped"))]
    ProbesStopped,
    #[snafu(display("client traversal stopped"))]
    TraversalStopped,
    #[snafu(display("connection task failed"))]
    Task { source: tokio::task::JoinError },
    #[snafu(display("admission task failed"))]
    AdmissionTask { source: tokio::task::JoinError },
    #[snafu(display("stage timed out"))]
    Timeout { source: tokio::time::error::Elapsed },
    #[snafu(display("waiting for stop request"))]
    Stop { source: std::io::Error },
    #[snafu(display("writing trial events"))]
    Output { source: std::io::Error },
    #[snafu(display("trial interrupted"))]
    Interrupted,
    #[snafu(display("too many simultaneous paths to track"))]
    PathLimit,
}

impl TrialError {
    pub(super) fn binding(reason: BindingStopReason<<Binding as LinkBinding>::EndReason>) -> Self {
        match reason {
            BindingStopReason::BindingEnded(source) => Self::BindingEnded { source },
            BindingStopReason::EndpointStopped => Self::EndpointStopped,
        }
    }
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::AddBinding { .. } => "add_binding",
            Self::BindingEnded { .. } => "binding_ended",
            Self::EndpointStopped => "endpoint_stopped",
            Self::Connect { .. } => "connect",
            Self::StartDiscovery { .. } => "start_discovery",
            Self::StartClient { .. } => "start_client",
            Self::StartEntity { .. } => "start_entity",
            Self::DiscoveryClosed { .. } => "discovery_closed",
            Self::ClientClosed { .. } => "client_closed",
            Self::EntityClosed { .. } => "entity_closed",
            Self::Discovery {
                source: QadSourceError::Closed { .. },
            } => "discovery_closed",
            Self::Discovery {
                source: QadSourceError::TooManyReports,
            } => "too_many_reports",
            Self::TableClosed => "table_closed",
            Self::LocalMismatch => "local_mismatch",
            Self::Registration { .. } => "registration",
            Self::AdmissionStopped => "admission_stopped",
            Self::Publish { .. } => "publish",
            Self::PublisherStopped => "publisher_stopped",
            Self::ProbesStopped => "probes_stopped",
            Self::TraversalStopped => "traversal_stopped",
            Self::Task { .. } => "connection_task",
            Self::AdmissionTask { .. } => "admission_task",
            Self::Timeout { .. } => "timeout",
            Self::Stop { .. } => "stop",
            Self::Output { .. } => "output",
            Self::Interrupted => "interrupted",
            Self::PathLimit => "path_limit",
        }
    }
}
