//! Shared in-memory endpoint, composition, and runtime fixtures for
//! `orchestrators` integration tests.

use core::{future::Future, net::SocketAddr, time::Duration};
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{Arc, atomic::Ordering},
};

use nitori_clock_tokio::TokioClock;
use nitori_driver::driver::ViewField;
use sakuya_connection::{connection_driver::Connection, kind::Open};
use sakuya_connection_multipath::{
    MultipathChoices, paths::State as PathState, preparation::PathTableOf,
};
use sakuya_endpoint_v1::endpoint::BindingHandle;
use sakuya_test_support::network::MemoryBinding;
use sakuya_wire_multipath::path_id::PathId;
use yukari_address::{
    external_lookup::{ExternalAddressLookup, ObservationVersion},
    network_change::LocalNetworkChanges,
    published::PublishedCandidateAddresses,
};
use yukari_hole_punching::NoAddressLink;

pub use yukari_test_support::composition::{
    AppClose, Client as BaseClient, ClientChoices as BaseClientChoices,
    ClientComposition as BaseClientComposition, ClientTokens, CountingConnectionIds,
    EndpointParts as BaseEndpointParts, Host as BaseHost, InMemory, InMemorySynchronization,
    Parts as BaseParts, Primary, Server as BaseServer, ServerChoices as BaseServerChoices,
    ServerComposition as BaseServerComposition, addr, aead_tokens, endpoint_config, max_candidates,
    multipath_args, run, spawn_binding_driver, standard_client_yukari, standard_entity_yukari,
    target, thresholds,
};

/// Time allowed for one asynchronous test step.
pub const DEADLINE: Duration = Duration::from_secs(10);
/// Maximum idle time advertised by the test endpoints.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// An empty address source that counts reads and waits across all clones.
#[derive(Clone, Default)]
pub struct CountingAddressStub {
    /// Reads of the local network epoch.
    pub network_epoch_calls: Arc<std::sync::atomic::AtomicUsize>,
    /// Waits for a local network change.
    pub wait_network_calls: Arc<std::sync::atomic::AtomicUsize>,
    /// Reads of the external address observation version.
    pub observation_version_calls: Arc<std::sync::atomic::AtomicUsize>,
    /// Requests to visit observed external addresses.
    pub visit_external_calls: Arc<std::sync::atomic::AtomicUsize>,
    /// Waits for a change in external addresses.
    pub wait_external_calls: Arc<std::sync::atomic::AtomicUsize>,
    /// Reads of the published candidate version.
    pub published_version_calls: Arc<std::sync::atomic::AtomicUsize>,
    /// Requests to visit published candidates.
    pub visit_published_calls: Arc<std::sync::atomic::AtomicUsize>,
    /// Waits for a change in published candidates.
    pub wait_published_calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl CountingAddressStub {
    /// Counts waits across all three change sources.
    pub fn total_wait_calls(&self) -> usize {
        self.wait_network_calls.load(Ordering::SeqCst)
            + self.wait_external_calls.load(Ordering::SeqCst)
            + self.wait_published_calls.load(Ordering::SeqCst)
    }

    /// Counts visits to both observed addresses and published candidates.
    pub fn total_visit_calls(&self) -> usize {
        self.visit_external_calls.load(Ordering::SeqCst)
            + self.visit_published_calls.load(Ordering::SeqCst)
    }

    /// Fails if any clone has been queried or asked to wait for a change.
    pub fn assert_untouched(&self) {
        assert_eq!(self.network_epoch_calls.load(Ordering::SeqCst), 0);
        assert_eq!(self.observation_version_calls.load(Ordering::SeqCst), 0);
        assert_eq!(self.published_version_calls.load(Ordering::SeqCst), 0);
        assert_eq!(self.total_wait_calls(), 0);
        assert_eq!(self.total_visit_calls(), 0);
    }
}

impl LocalNetworkChanges for CountingAddressStub {
    type WaitChange<'a> = core::future::Ready<Option<u64>>;

    fn network_epoch(&self) -> u64 {
        self.network_epoch_calls.fetch_add(1, Ordering::SeqCst);
        0
    }

    fn wait_network_change(&self, _seen: u64) -> Self::WaitChange<'_> {
        self.wait_network_calls.fetch_add(1, Ordering::SeqCst);
        core::future::ready(None)
    }
}

impl ExternalAddressLookup<NoAddressLink> for CountingAddressStub {
    type WaitChange<'a> = core::future::Ready<Option<ObservationVersion>>;

    fn observation_version(&self, _local: &SocketAddr) -> ObservationVersion {
        self.observation_version_calls
            .fetch_add(1, Ordering::SeqCst);
        ObservationVersion::EMPTY
    }

    fn visit_external_addresses(
        &self,
        _local: &SocketAddr,
        _visit: impl FnMut(&SocketAddr),
    ) -> ObservationVersion {
        self.visit_external_calls.fetch_add(1, Ordering::SeqCst);
        ObservationVersion::EMPTY
    }

    fn wait_external_change<'a>(
        &'a self,
        _local: &'a SocketAddr,
        _seen: ObservationVersion,
    ) -> Self::WaitChange<'a> {
        self.wait_external_calls.fetch_add(1, Ordering::SeqCst);
        core::future::ready(None)
    }
}

impl PublishedCandidateAddresses<NoAddressLink> for CountingAddressStub {
    type WaitChange<'a> = core::future::Ready<Option<u64>>;

    fn published_version(&self) -> u64 {
        self.published_version_calls.fetch_add(1, Ordering::SeqCst);
        0
    }

    fn visit_published_candidates(
        &self,
        _visit: impl FnMut(yukari_address::published::CandidateAddressRef<'_, NoAddressLink>),
    ) -> u64 {
        self.visit_published_calls.fetch_add(1, Ordering::SeqCst);
        0
    }

    fn wait_published_change(&self, _seen: u64) -> Self::WaitChange<'_> {
        self.wait_published_calls.fetch_add(1, Ordering::SeqCst);
        core::future::ready(None)
    }
}

macro_rules! v1_config {
    ($t:ty, $p:ty $(, $extra:expr)?) => {{
        let mut parameters =
            sakuya_wire_v1::transport_parameters::TransportParameters::<Vec<u8>>::new();
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::MaxIdleTimeout::new(
                sakuya_var_int::VarInt::from_u32(
                    $crate::orchestrators::fixtures::IDLE_TIMEOUT.as_millis() as u32,
                ),
            ),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::InitialMaxData::new(
                sakuya_var_int::VarInt::from_u32(65_536),
            ),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::InitialMaxStreamDataBidiLocal::new(
                sakuya_var_int::VarInt::from_u32(16_384),
            ),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::InitialMaxStreamDataBidiRemote::new(
                sakuya_var_int::VarInt::from_u32(16_384),
            ),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::InitialMaxStreamsBidi::new(
                sakuya_wire_v1::stream_count::StreamCount::new(8).unwrap(),
            ),
        );
        $(parameters.set($extra);)?
        sakuya_endpoint_v1::v1::ConnectionConfig::<$t, $p> {
            transport_parameters: parameters.known,
            ..Default::default()
        }
    }};
}

/// Runs a step to completion or fails with its name when the deadline expires.
pub async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .unwrap_or_else(|_| panic!("{what} within {DEADLINE:?}"))
}

/// Checks a condition every millisecond until it holds or the step times out.
pub async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    within(what, async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
}

/// Reads the state of a path if it is present in the open connection.
pub fn path_state<C>(state: &Rc<RefCell<Connection<C>>>, path: PathId) -> Option<PathState>
where
    C: sakuya_connection::connection_driver::ConnectionComposition<
            Choices: sakuya_connection::v1::Choices<Host: MultipathChoices>,
        >,
    C::Protocol: sakuya_connection::share::LogicalPathKeys<Key = PathId>,
    C::Driver: nitori_driver::driver::OperationView<Open<C::Choices, C::Protocol>>,
    for<'a> <C::Driver as nitori_driver::driver::OperationView<Open<C::Choices, C::Protocol>>>::View<'a>:
        ViewField<PathTableOf<C::Choices>>,
{
    state
        .borrow_mut()
        .operate(&Open::<C::Choices, C::Protocol>::at(), |view| {
            ViewField::<PathTableOf<C::Choices>>::field(&view)
                .paths()
                .and_then(|paths| paths.state(path))
        })
        .unwrap()
        .flatten()
}

pub(super) fn auxiliary_peer() -> SocketAddr {
    addr("203.0.113.254:4444")
}

// Register this binding on the existing connection without consuming either
// prepared path or sending to the server through the gated client address.
pub(super) async fn attach_client_source(
    state: &Rc<RefCell<Connection<BaseClientComposition>>>,
    handle: &BindingHandle<MemoryBinding<TokioClock>, InMemory>,
) {
    use nitori_driver::{
        need::{Ref, Requests, Under},
        request::NodeRequest,
        structure::KeyAddress,
    };
    use sakuya_connection::{
        clock::LinkIdOf,
        kind::{Connection, ConnectionRequest, LinkPathStart},
        role::{ActiveLinkPath, LinkPathInitialRole},
        v1::{amplification::AddressValidation, close_request::DatagramAcceptance},
    };
    use sakuya_link::Link as _;

    type Root = Connection<BaseClientChoices, BaseParts>;
    type Active = Under<DatagramAcceptance, Ref<ActiveLinkPath<LinkIdOf<BaseClientChoices>>>>;
    let link = within("auxiliary link", handle.connect_link(auxiliary_peer()))
        .await
        .unwrap()
        .link()
        .clone();
    let active = || {
        state
            .borrow_mut()
            .lend::<Root, Active, _>(&KeyAddress::here(), |links| {
                links.iter().find_map(|(&path, active)| {
                    (path == PathId::ZERO)
                        .then(|| active.link().cloned())
                        .flatten()
                })
            })
            .unwrap()
            .flatten()
            .expect("path zero has an active link")
    };
    let original = active();
    assert_ne!(original.binding, link.id().binding);
    state
        .borrow_mut()
        .test_lend::<Root, Requests<NodeRequest<Root, Root>>, _>(&KeyAddress::here(), |requests| {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::AddLinkPath {
                    path: PathId::ZERO,
                    link: link.id().clone(),
                    start: LinkPathStart {
                        link,
                        role: LinkPathInitialRole::Candidate {
                            activate_on_validation: false,
                        },
                        peer_switched_local_id: false,
                        amplification_prepayment: 0,
                        validation: Some(AddressValidation::NotValidated),
                        peer_address_may_change: false,
                    },
                },
            ));
        })
        .unwrap()
        .expect("live client root");
    assert_eq!(active(), original);
}

pub(super) fn assert_live_source(
    client: &sakuya_connection::v1::application_handles::connection::ConnectionHandle<
        Rc<RefCell<Connection<BaseClientComposition>>>,
    >,
    local: SocketAddr,
) {
    client.lend_connection::<nitori_driver::need::Cap<
        yukari_connection::capabilities::YukariClientCap<BaseClientChoices, BaseParts>,
    >, (), _>(|loan| {
        let sakuya_connection::v1::application_handles::entry::ConnectionLoan::Live(mut guard) =
            loan
        else {
            panic!("client ended while registering the auxiliary binding");
        };
        assert!(guard.local_addresses().contains(&local));
    });
}
