//! Client-side symmetric capabilities for Yukari state, orchestration, and
//! atomic path-pair probing.

use core::{marker::PhantomData, net::SocketAddr, task::Waker};
use std::collections::BTreeMap;

use nitori_driver::{
    capability::Capability,
    driver::{AuthorizedCapability, AuthorizedNeed},
    need::{Cap, Clock, Keyed, Mut, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{
        List, for_sum_shapes, list, list_pat,
        sum::{FullSum, Sum0},
    },
};
use sakuya_connection::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    connection_driver::FindPartRetained,
    error::ConnectionErrorsOf,
    role::ActiveLinkPath,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        amplification::AddressValidation,
        application_handles::atomic_caps::{CandidateLinkOptions, PingPathCap, WakeNormalCap},
        close_request::DatagramAcceptance,
        common_choices::ClientSideTypes,
        link::LinkClone,
        migration::rules::LinkPathMigrationOf,
    },
};
use sakuya_connection_multipath::{
    MultipathChoices, Part as MultipathPart,
    paths::{ClaimNextAndAddError, ClaimPathCap, ClaimPathPosition, PathAdmissions},
};
use sakuya_link::Link;
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::path_id::PathId;
use snafu::{ResultExt as _, Snafu};
use yukari_wire::{frame::pair_path::PairAddresses, reachability::Reachability};

use crate::{
    Part, YUKARI_AUTH,
    candidate_table::CandidateTable,
    driver_state::{YukariMechanismEvent, YukariStateOf},
    negotiation::NegotiationState,
    orchestrator::{ClientOrchestrator, ClientOrchestratorAction, LocalSocketInfo},
    pairing::{BeginPairError, ClientPairingCore, RequestPairingReceiver},
    policy::AddressFilterPolicy,
    quota::QuotaExhaustedError,
};

/// Extracts a [`SocketAddr`] from a link's local-endpoint type.
pub trait LocalSocketAddr {
    /// Returns the underlying [`SocketAddr`], if this endpoint carries one.
    fn as_socket_addr(&self) -> Option<SocketAddr>;
}

impl LocalSocketAddr for SocketAddr {
    fn as_socket_addr(&self) -> Option<SocketAddr> {
        Some(*self)
    }
}

impl LocalSocketAddr for Sum0 {
    fn as_socket_addr(&self) -> Option<SocketAddr> {
        match *self {}
    }
}

macro_rules! local_socket_addr_sum {
    (empty $empty:path) => {};
    (segment $krate:ident::sum::$sum:ident; $r:ident Next;
     ($first:ident $first_value:ident $first_variant:ident) $(($member:ident $value:ident $variant:ident))*) => {
        impl<$first: LocalSocketAddr, $($member: LocalSocketAddr,)* $r: FullSum + LocalSocketAddr>
            LocalSocketAddr for $krate::sum::$sum<$first, $($member,)* $r>
        {
            fn as_socket_addr(&self) -> Option<SocketAddr> {
                match self {
                    Self::$first_variant(inner) => inner.as_socket_addr(),
                    $(Self::$variant(inner) => inner.as_socket_addr(),)*
                    Self::Next(tail) => tail.as_socket_addr(),
                }
            }
        }
    };
}

for_sum_shapes!(local_socket_addr_sum);

/// Position bounds required by [`YukariClientGuard`].
#[doc(hidden)]
pub trait YukariClientPosition<T, P>:
    Pos<
    Inner: Pos<
        Head: Pos<Shape = Keyed<LinkIdOf<T>>>,
        Tail: Pos<
            Head: Pos<Shape = Keyed<PathId>>,
            Tail: Pos<Head: Pos<Shape = Keyed<List![PathId, LinkIdOf<T>]>>>,
        >,
    >,
>
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId> + 'static,
{
}

impl<I, T, P> YukariClientPosition<T, P> for I
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId> + 'static,
    I: Pos<
        Inner: Pos<
            Head: Pos<Shape = Keyed<LinkIdOf<T>>>,
            Tail: Pos<
                Head: Pos<Shape = Keyed<PathId>>,
                Tail: Pos<Head: Pos<Shape = Keyed<List![PathId, LinkIdOf<T>]>>>,
            >,
        >,
    >,
{
}

/// Needs borrowed by [`YukariClientCap`].
#[doc(hidden)]
pub type YukariClientCapNeeds<T, P> = SequentialNeeds<
    List![
        Under<DatagramAcceptance, Ref<LinkClone<<T as ConnectionChoices>::Link>>>,
        Under<DatagramAcceptance, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
        Under<DatagramAcceptance, Ref<LinkPathMigrationOf<T>>>,
        List![
            Mut<YukariStateOf<T>>,
            Clock<<T as ConnectionChoices>::Clock>,
            Cap<PingPathCap<T, P>>,
        ],
    ],
>;

/// Symmetric capability for querying client-side Yukari state, stepping
/// [`ClientOrchestrator`], and requesting path keepalive pings.
pub struct YukariClientCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`YukariClientCap`].
pub struct YukariClientGuard<
    'a,
    T: Choices<Side: ClientSideTypes, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + FindPartRetained<Part, T, P> + 'static,
    I: Pos,
> {
    steps: View<'a, YukariClientCapNeeds<T, P>, I>,
}

impl<T, P, I> YukariClientGuard<'_, T, P, I>
where
    T: Choices<Side: ClientSideTypes, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + FindPartRetained<Part, T, P> + 'static,
    I: YukariClientPosition<T, P>,
{
    fn with_state<R>(
        &mut self,
        f: impl FnOnce(
            &mut YukariStateOf<T>,
            &nitori_driver::need::LentClock<T::Clock>,
            sakuya_connection::v1::application_handles::atomic_caps::PingPath<'_, T, P>,
        ) -> R,
    ) -> R {
        self.steps
            .reborrow()
            .skip()
            .skip()
            .skip()
            .next(|list_pat![state, clock, ping]| f(state, clock, ping))
            .0
    }

    /// Returns the concluded Yukari negotiation state, or `None` while
    /// negotiation is still pending.
    pub fn negotiation(&mut self) -> Option<NegotiationState> {
        self.with_state(|state, _, _| state.negotiation_state())
    }

    /// Returns a snapshot of the client's [`CandidateTable`] if Yukari is
    /// enabled as a client.
    pub fn candidates(&mut self) -> Option<CandidateTable> {
        self.with_candidates(|c| c.cloned())
    }

    /// Borrows the client's [`CandidateTable`] for the duration of `f`.
    pub fn with_candidates<R>(&mut self, f: impl FnOnce(Option<&CandidateTable>) -> R) -> R {
        self.with_state(|state, _, _| f(state.client().map(|c| &c.candidates)))
    }

    /// Returns a snapshot of the client's [`ClientPairingCore`] if Yukari is
    /// enabled as a client.
    pub fn pairing(&mut self) -> Option<ClientPairingCore> {
        self.with_pairing(|p| p.cloned())
    }

    /// Borrows the client's [`ClientPairingCore`] for the duration of `f`.
    pub fn with_pairing<R>(&mut self, f: impl FnOnce(Option<&ClientPairingCore>) -> R) -> R {
        self.with_state(|state, _, _| f(state.client().map(|c| &c.pairing)))
    }

    /// Returns the client's [`RequestPairingReceiver`] state if Yukari is
    /// enabled as a client.
    pub fn request_pairing(&mut self) -> Option<RequestPairingReceiver> {
        self.with_state(|state, _, _| state.client().map(|c| c.request_pairing))
    }

    /// Returns the client's configured [`AddressFilterPolicy`] if Yukari is
    /// enabled as a client.
    pub fn address_filter(&mut self) -> Option<AddressFilterPolicy> {
        self.with_state(|state, _, _| state.client().map(|c| c.address_filter))
    }

    /// Returns the monotonic instant read by the driver for this borrow.
    pub fn clock_now(&mut self) -> InstantOf<T> {
        self.with_state(|_, clock, _| clock.now())
    }

    /// Scans the connection's live link entries and returns deduplicated local
    /// [`SocketAddr`] values in entry order.
    pub fn local_addresses(&mut self) -> Vec<SocketAddr>
    where
        <T::Link as Link>::Local: LocalSocketAddr,
    {
        self.steps
            .reborrow()
            .next(|links| {
                let mut addrs = Vec::new();
                for (_, link) in links.iter() {
                    if let Some(local) = link.id().local.as_socket_addr()
                        && !addrs.contains(&local)
                    {
                        addrs.push(local);
                    }
                }
                addrs
            })
            .0
    }

    /// Registers `waker` to be notified on future Yukari mechanism events or
    /// connection close.
    pub fn register_waker(&mut self, waker: &Waker) {
        self.with_state(|state, _, _| state.register_observer_waker(waker));
    }

    /// Drains all buffered [`YukariMechanismEvent`]s in FIFO order.
    pub fn drain_events(&mut self) -> Vec<YukariMechanismEvent> {
        self.with_state(|state, _, _| state.drain_events())
    }

    /// Atomically drains pending events, feeds active-path `last_new_ack_at`
    /// timestamps from the tree, and polls [`ClientOrchestrator::poll_actions`].
    pub fn step_orchestrator(
        &mut self,
        orchestrator: &mut ClientOrchestrator<InstantOf<T>>,
        locals: &[LocalSocketInfo],
    ) -> Vec<ClientOrchestratorAction> {
        let (active_links, rest) = self.steps.reborrow().skip().next(|actives| {
            actives
                .iter()
                .filter_map(|(&path_id, active)| {
                    active.link().cloned().map(|link_id| (path_id, link_id))
                })
                .collect::<Vec<_>>()
        });
        let (ack_times, rest) = rest.next(|migrations| {
            let mut times = BTreeMap::new();
            for (path_id, link_id) in active_links {
                if let Some(ack_at) = migrations
                    .get(&list![path_id, link_id])
                    .and_then(|m| m.last_new_ack_at())
                {
                    times.insert(path_id, ack_at);
                }
            }
            times
        });

        rest.next(|list_pat![state, clock, _]| {
            let now = clock.now();
            let events = state.drain_events();
            let Some(client) = state.client_mut() else {
                return Vec::new();
            };
            for event in events {
                match event {
                    YukariMechanismEvent::PathValidated { path_id } => {
                        orchestrator.on_path_validated(path_id, now);
                    }
                    YukariMechanismEvent::PathAbandoned { path_id, error } => {
                        orchestrator.on_path_failed_or_abandoned_with(
                            path_id,
                            error,
                            now,
                            |at, by| clock.checked_add(at, by),
                        );
                    }
                    YukariMechanismEvent::Enabled { .. }
                    | YukariMechanismEvent::Disabled
                    | YukariMechanismEvent::CandidatesChanged
                    | YukariMechanismEvent::PairingRequested { .. }
                    | YukariMechanismEvent::PathRetired { .. } => {}
                }
            }
            for (path_id, ack_at) in ack_times {
                if client.tracked_paths.contains(&path_id) {
                    orchestrator.on_new_ack(path_id, ack_at);
                }
            }
            orchestrator.poll_actions_with(
                now,
                &client.candidates,
                &client.pairing,
                &mut client.quota,
                locals,
                |at, by| clock.checked_add(at, by),
            )
        })
        .0
    }

    /// Requests a keepalive `PING` on the active link path of `path`.
    pub fn ping_path(&mut self, path: PathId) {
        self.with_state(|_, _, mut ping| ping.ping::<Part>(YUKARI_AUTH, path));
    }

    /// Notifies `orchestrator` of a verified local network change using the
    /// connection's current monotonic instant.
    pub fn notify_local_network_change(
        &mut self,
        orchestrator: &mut ClientOrchestrator<InstantOf<T>>,
    ) {
        self.with_state(|_, clock, _| {
            let now = clock.now();
            orchestrator.on_local_network_change_with(now, |at, by| clock.checked_add(at, by));
        });
    }

    /// Refills the client probe token bucket immediately for a verified local
    /// network change (for manual callers not driving [`ClientOrchestrator`]).
    pub fn refill_quota_on_network_change(&mut self) {
        self.with_state(|state, clock, _| {
            let now = clock.now();
            if let Some(client) = state.client_mut() {
                client.quota.refill_on_local_network_change(now);
            }
        });
    }
}

impl<T, P> Capability for YukariClientCap<T, P>
where
    T: Choices<Side: ClientSideTypes, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + FindPartRetained<Part, T, P> + 'static,
{
    type Needs = YukariClientCapNeeds<T, P>;
    type Object<'a, I: Pos> = YukariClientGuard<'a, T, P, I>;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        YukariClientGuard { steps }
    }
}

impl<T, P> AuthorizedCapability for YukariClientCap<T, P>
where
    T: Choices<Side: ClientSideTypes, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + FindPartRetained<Part, T, P> + 'static,
{
    fn proof() -> <Self::Needs as AuthorizedNeed>::Proof {
        list![(), (), (), list![YUKARI_AUTH, (), ()]]
    }
}

/// Errors returned by [`YukariClientPairGuard::begin_pair_and_probe`].
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(begin_pair_and_probe_error), visibility(pub(crate)))]
pub enum BeginPairAndProbeError<C> {
    /// Yukari is not negotiated and enabled as a client on this connection.
    #[snafu(display("yukari client state is not enabled"))]
    NotEnabled,
    /// Client probe quota could not cover the probe prepayment and reserve floor.
    #[snafu(display("insufficient client probe quota to start pairing"))]
    QuotaExhausted {
        /// Underlying quota exhaustion details.
        source: QuotaExhaustedError,
    },
    /// Claiming a prepared path and adding the candidate link path failed.
    #[snafu(display("failed to claim multipath path and add candidate link"))]
    ClaimAndAdd {
        /// Underlying multipath claim-and-add error.
        source: ClaimNextAndAddError<C>,
    },
    /// Recording the pairing state in [`ClientPairingCore`] failed.
    #[snafu(display("failed to record client pairing state"))]
    BeginPair {
        /// Underlying pairing core error.
        source: BeginPairError,
    },
}

/// Needs borrowed by [`YukariClientPairCap`].
#[doc(hidden)]
pub type YukariClientPairCapNeeds<T, P> = SequentialNeeds<
    List![
        List![
            Mut<YukariStateOf<T>>,
            Clock<<T as ConnectionChoices>::Clock>
        ],
        Cap<ClaimPathCap<T, P>>,
        List![
            Mut<YukariStateOf<T>>,
            Clock<<T as ConnectionChoices>::Clock>,
            Cap<WakeNormalCap<T, P>>,
        ],
    ],
>;

/// Symmetric capability for atomically checking client quota, claiming a
/// prepared multipath ID with a candidate link, debiting the bucket, and
/// queuing `PAIR_PATH` in one connection borrow.
pub struct YukariClientPairCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`YukariClientPairCap`].
pub struct YukariClientPairGuard<
    'a,
    T: Choices<Side: ClientSideTypes, Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + FindPartRetained<Part, T, P>
        + 'static,
    I: Pos,
> {
    steps: View<'a, YukariClientPairCapNeeds<T, P>, I>,
}

impl<T, P, I> YukariClientPairGuard<'_, T, P, I>
where
    T: Choices<Side: ClientSideTypes, Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + FindPartRetained<Part, T, P>
        + FindPartRetained<MultipathPart, T, P>
        + 'static,
    I: Pos<Inner: Pos<Tail: Pos<Head: Pos<Inner: ClaimPathPosition<T, P>>>>>,
{
    /// Atomically pre-checks client probe quota, claims the next prepared path
    /// and queues `link` as an unvalidated candidate, debits quota, queues
    /// `PAIR_PATH`, and schedules control frame transmission.
    ///
    /// # Errors
    ///
    /// Returns [`BeginPairAndProbeError`] without debiting quota or queuing any
    /// `PAIR_PATH` frame if Yukari is not enabled, quota is exhausted, or
    /// claiming/adding the link path fails.
    pub fn begin_pair_and_probe(
        self,
        link: T::Link,
        addresses: PairAddresses,
        reachability: Reachability,
        generation: VarInt,
    ) -> Result<PathId, BeginPairAndProbeError<CloseCauseOf<T, P>>> {
        let (prepaid, next) = self.steps.next(|list_pat![state, clock]| {
            let now = clock.now();
            let Some(client) = state.client_mut() else {
                return Err(BeginPairAndProbeError::NotEnabled);
            };
            client
                .quota
                .check_charge_client_with(now, reachability, |at, by| clock.checked_add(at, by))
                .context(begin_pair_and_probe_error::QuotaExhaustedSnafu)
        });
        let prepaid = prepaid?;

        let (claimed, next) = next.next(|claim| {
            claim
                .claim_next_and_add::<Part>(
                    YUKARI_AUTH,
                    link,
                    CandidateLinkOptions {
                        amplification_prepayment: prepaid,
                        validation: Some(AddressValidation::NotValidated),
                        peer_address_may_change: true,
                        peer_switched_local_id: false,
                        activate_on_validation: true,
                    },
                )
                .context(begin_pair_and_probe_error::ClaimAndAddSnafu)
        });
        let path_id = claimed?;

        next.next(|list_pat![state, clock, mut wake]| {
            let now = clock.now();
            let Some(client) = state.client_mut() else {
                return Err(BeginPairAndProbeError::NotEnabled);
            };
            client
                .pairing
                .begin_pair_with(
                    path_id,
                    addresses,
                    reachability,
                    generation,
                    &mut client.quota,
                    now,
                    |at, by| clock.checked_add(at, by),
                )
                .context(begin_pair_and_probe_error::BeginPairSnafu)?;
            state.record_client_pair_started(path_id, addresses.entity());
            if let Some(waker) = state.mark_control_pending() {
                wake.wake::<Part>(YUKARI_AUTH, &waker);
            }
            Ok(path_id)
        })
        .0
    }
}

impl<T, P> Capability for YukariClientPairCap<T, P>
where
    T: Choices<Side: ClientSideTypes, Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + FindPartRetained<Part, T, P>
        + 'static,
{
    type Needs = YukariClientPairCapNeeds<T, P>;
    type Object<'a, I: Pos> = YukariClientPairGuard<'a, T, P, I>;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        YukariClientPairGuard { steps }
    }
}

impl<T, P> AuthorizedCapability for YukariClientPairCap<T, P>
where
    T: Choices<Side: ClientSideTypes, Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + FindPartRetained<Part, T, P>
        + 'static,
{
    fn proof() -> <Self::Needs as AuthorizedNeed>::Proof {
        list![list![YUKARI_AUTH, ()], (), list![YUKARI_AUTH, (), ()]]
    }
}
