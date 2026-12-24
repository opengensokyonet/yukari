//! Client-side symmetric capabilities for Yukari state, orchestration, and
//! atomic path-pair probing.

use core::{marker::PhantomData, net::SocketAddr, task::Waker, time::Duration};
use std::collections::BTreeMap;

use nitori_driver::{
    capability::Capability,
    driver::{AuthorizedCapability, AuthorizedNeed},
    need::{Cap, Clock, Keyed, Mut, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list, list_pat},
};
use sakuya_connection::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    connection_driver::FindPartRetained,
    error::ConnectionErrorsOf,
    role::ActiveLinkPath,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, ClientSide, CloseCauseOf,
        application_handles::atomic_caps::{PingPathCap, WakeNormalCap},
        close_request::DatagramAcceptance,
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
    capabilities::operations::{
        candidate_link_options, commit_client_pair_started_prechecked, deduplicate_socket_addrs,
        validate_and_precheck_client_pair,
    },
    driver_state::{PairedPath, YukariStateOf},
    local_addr::LocalSocketAddr,
    negotiation::NegotiationState,
    pairing::{ClientPairingCore, RequestPairingReceiver},
    policy::AddressFilterPolicy,
    quota::{ProbeQuotaConfig, QuotaExhaustedError},
};

/// Probe budget at a single reading of the connection clock. A snapshot
/// grants no reservation. Each submitted pairing checks the live budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeQuotaSnapshot<I> {
    /// Driver instant used for the time-based refill calculation.
    pub observed_at: I,
    /// Available bytes before applying the chosen reachability reserve.
    pub available_bytes: u64,
    /// Capacity, refill, prepayment and reserve rules used by the connection.
    pub config: ProbeQuotaConfig,
    /// Next discrete refill, absent at capacity or on clock overflow.
    pub next_refill_at: Option<I>,
}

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

/// Query client-side Yukari state, take a link beside a live one and
/// request path keepalive pings.
pub struct YukariClientCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`YukariClientCap`].
pub struct YukariClientGuard<
    'a,
    T: Choices<Side: ClientSide, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + FindPartRetained<Part, T, P> + 'static,
    I: Pos,
> {
    steps: View<'a, YukariClientCapNeeds<T, P>, I>,
}

impl<T, P, I> YukariClientGuard<'_, T, P, I>
where
    T: Choices<Side: ClientSide, Clock: 'static>,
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

    /// Returns the results of an accepted pairing until its logical path
    /// retires. A retained record stays readable after retirement or close.
    /// Unpaired paths, including the initial path, have no record.
    pub fn client_path(&mut self, path_id: PathId) -> Option<PairedPath<InstantOf<T>>> {
        self.with_state(|state, _, _| state.client_path(path_id))
    }

    /// Reads the enabled client's probe budget at this loan's instant.
    /// Applies elapsed refill intervals to a copy of the live bucket, so
    /// observation never changes its balance or its refill schedule.
    pub fn probe_quota(&mut self) -> Option<ProbeQuotaSnapshot<InstantOf<T>>> {
        self.with_state(|state, clock, _| {
            Some(super::operations::quota_snapshot(
                &state.client()?.quota,
                clock,
            ))
        })
    }

    /// Returns how long an unvalidated client probe toward `entity` must wait
    /// before the per-target prepayment budget (or tracked-target table) admits
    /// another prepaid probe, or `None` if it is currently admitted or Yukari
    /// client state is not enabled.
    ///
    /// Applies elapsed refill intervals to a copy of the tracked state, so
    /// observation never mutates any bucket or refill schedule.
    pub fn target_probe_retry_after(&mut self, entity: SocketAddr) -> Option<Duration> {
        self.with_state(|state, clock, _| {
            let client = state.client()?;
            let now = clock.now();
            let prepaid = client.quota.config().prepaid_per_probe();
            client
                .prepayments
                .target_retry_after(entity.ip(), prepaid, prepaid, now, |at, by| {
                    clock.checked_add(at, by)
                })
        })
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
                deduplicate_socket_addrs(
                    links
                        .iter()
                        .filter_map(|(_, link)| link.id().local.as_socket_addr()),
                )
            })
            .0
    }

    /// The observer epoch advances on each notification, wrapping at the
    /// counter limit. Compare it in the same loan as [`Self::observer_changed`]
    /// to detect changes since a previous snapshot.
    pub fn observer_epoch(&mut self) -> u64 {
        self.with_state(|state, _, _| state.observer_epoch())
    }

    /// Subscribes to the next observer notification, including connection
    /// close. Check that the connection is still open, inspect the state and
    /// subscribe in the same loan. Poll the returned future outside the loan.
    /// Dropping it cancels only this subscription.
    pub fn observer_changed(&mut self) -> super::ObserverChanged {
        self.with_state(|state, _, _| state.observer_changed())
    }

    /// Registers `waker` to be notified on future Yukari mechanism events or
    /// connection close. This retains the task until notification. Prefer
    /// [`Self::observer_changed`] for waits that can be moved or cancelled.
    pub fn register_waker(&mut self, waker: &Waker) {
        self.with_state(|state, _, _| state.register_observer_waker(waker));
    }

    /// Returns `true` if `waker` (or an equivalent waker) is currently
    /// registered through [`Self::register_waker`]. Independent subscriptions
    /// do not participate in this check.
    pub fn is_waker_registered(&mut self, waker: &Waker) -> bool {
        self.with_state(|state, _, _| state.has_observer_waker(waker))
    }

    /// Ask the first live entry at `local` for a link to `peer`, preserving
    /// the entry's peer alternative. Returns no attempt if the local end is
    /// absent, the peer is incompatible, or the link declines the request.
    /// Poll the returned attempt outside the connection loan.
    pub fn connect_beside(
        &mut self,
        local: SocketAddr,
        peer: SocketAddr,
    ) -> Option<<T::Link as Link>::ConnectBeside>
    where
        <T::Link as Link>::Local: LocalSocketAddr,
        <T::Link as Link>::Peer: nitori_hetero::sum::Sum + 'static,
    {
        self.steps
            .reborrow()
            .next(|links| {
                let (_, entry) = links
                    .iter()
                    .find(|(_, entry)| entry.id().local.as_socket_addr() == Some(local))?;
                super::operations::connect_beside(&entry.id().peer, peer, |addr| {
                    entry.connect_beside(addr)
                })
            })
            .0
    }

    /// Latest new acknowledgment on each logical path's current active
    /// link. Omits paths without an active link or a recorded acknowledgment.
    pub fn active_ack_times(&mut self) -> BTreeMap<PathId, InstantOf<T>> {
        let (active_links, rest) = self.steps.reborrow().skip().next(|actives| {
            actives
                .iter()
                .filter_map(|(&path_id, active)| {
                    active.link().cloned().map(|link_id| (path_id, link_id))
                })
                .collect::<Vec<_>>()
        });
        rest.next(|migrations| {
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
        })
        .0
    }

    /// Requests a keepalive `PING` on the active link path of `path`.
    ///
    /// Returns `true` if `path` is a tracked additional path and the ping was
    /// queued, or `false` for `PathId::ZERO`, untracked paths, or disabled
    /// Yukari state.
    pub fn ping_path(&mut self, path: PathId) -> bool {
        self.with_state(|state, _, mut ping| {
            let tracked = state
                .client()
                .is_some_and(|c| path != PathId::ZERO && c.tracked_paths.contains(&path));
            if !tracked {
                return false;
            }
            ping.ping::<Part>(YUKARI_AUTH, path);
            true
        })
    }

    /// Refills the client probe token bucket and clears per-target prepayment
    /// caps immediately for a verified local network change.
    pub fn refill_quota_on_network_change(&mut self) {
        self.with_state(|state, clock, _| {
            let now = clock.now();
            if let Some(client) = state.client_mut() {
                client.quota.refill_on_local_network_change(now);
                client.prepayments.on_local_network_change();
                state.wake_observers();
            }
        });
    }
}

impl<T, P> Capability for YukariClientCap<T, P>
where
    T: Choices<Side: ClientSide, Clock: 'static>,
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
    T: Choices<Side: ClientSide, Clock: 'static>,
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
    /// Target entity address is not present in the client's candidate table.
    #[snafu(display("candidate address {address} not found in candidate table"))]
    CandidateNotFound {
        /// Entity address that was not found.
        address: SocketAddr,
    },
    /// Target entity candidate's reachability or generation did not match.
    #[snafu(display("candidate {address} reachability or generation mismatch"))]
    CandidateMismatch {
        /// Entity address with mismatched metadata.
        address: SocketAddr,
    },
    /// Target entity address is blocked as withdrawn at `generation`.
    #[snafu(display("candidate address {address} is blocked as withdrawn"))]
    CandidateWithdrawnBlocked {
        /// Blocked entity address.
        address: SocketAddr,
        /// Blocked candidate generation.
        generation: VarInt,
    },
    /// An endpoint address failed the client's address filter policy.
    #[snafu(display("address {address} rejected by address filter"))]
    AddressFiltered {
        /// Rejected endpoint address.
        address: SocketAddr,
    },
    /// The supplied link's peer address does not match `addresses.entity()`.
    #[snafu(display("link peer address does not match expected entity address {expected}"))]
    LinkPeerMismatch {
        /// Expected entity address from `PAIR_PATH`.
        expected: SocketAddr,
    },
    /// Client probe quota could not cover the probe prepayment.
    ///
    /// Either the connection's bucket is short of the prepayment plus the
    /// reserve floor, or the limit on the unvalidated entity target refused
    /// the probe. The latter includes a full table of tracked targets.
    /// [`YukariClientGuard::target_probe_retry_after`] reads that limit.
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
    T: Choices<Side: ClientSide, Host: MultipathChoices, Clock: 'static>,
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
    T: Choices<
            Side: ClientSide,
            Host: MultipathChoices,
            Clock: 'static,
            Link: Link<Peer: LocalSocketAddr>,
        >,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + FindPartRetained<Part, T, P>
        + FindPartRetained<MultipathPart, T, P>
        + 'static,
    I: Pos<Inner: Pos<Tail: Pos<Head: Pos<Inner: ClaimPathPosition<T, P>>>>>,
{
    /// Atomically validates candidate/policy/link invariants, pre-checks client
    /// probe quota, claims the next prepared path and queues `link` as an
    /// unvalidated candidate, debits quota, queues `PAIR_PATH`, and schedules
    /// control frame transmission. The caller associates the supplied link with
    /// the reported client address, which may be translated. Its peer must
    /// match the entity address.
    ///
    /// # Errors
    ///
    /// Returns [`BeginPairAndProbeError`] without debiting quota or queuing any
    /// `PAIR_PATH` frame if Yukari is not enabled, candidate/filter/link checks
    /// fail, quota is exhausted, or claiming/adding the link path fails.
    ///
    /// Claiming also fails for an entity address the connection refuses (RFC
    /// 10069 §2.2): the address of the handshake if the entity sent
    /// `disable_active_migration`, and a preferred address of the entity from
    /// the local address of the initial path before that path has migrated.
    pub fn begin_pair_and_probe(
        self,
        link: T::Link,
        addresses: PairAddresses,
        reachability: Reachability,
        generation: VarInt,
    ) -> Result<PathId, BeginPairAndProbeError<CloseCauseOf<T, P>>> {
        self.begin_pair_with(link, addresses, reachability, generation, |_, id| id)
    }

    /// Performs [`Self::begin_pair_and_probe`] and takes a read-only record
    /// of this pairing before releasing the connection loan.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::begin_pair_and_probe`]. No record
    /// is created for a rejected pairing.
    pub fn begin_pair_and_track(
        self,
        link: T::Link,
        addresses: PairAddresses,
        reachability: Reachability,
        generation: VarInt,
    ) -> Result<PairedPath<InstantOf<T>>, BeginPairAndProbeError<CloseCauseOf<T, P>>> {
        self.begin_pair_with(link, addresses, reachability, generation, |state, id| {
            // The claim gives a fresh additional path ID. Commit records it
            // before this loan can process any path-ending request.
            state.client_path(id).expect("freshly committed pairing")
        })
    }

    fn begin_pair_with<R>(
        self,
        link: T::Link,
        addresses: PairAddresses,
        reachability: Reachability,
        generation: VarInt,
        result: impl FnOnce(&YukariStateOf<T>, PathId) -> R,
    ) -> Result<R, BeginPairAndProbeError<CloseCauseOf<T, P>>> {
        let link_peer_addr = link.id().peer.as_socket_addr();
        let opaque_link = link.id().clone().map(|_| (), |_| ());
        let (prechecked, next) = self.steps.next(|list_pat![state, clock]| {
            validate_and_precheck_client_pair(
                state,
                link_peer_addr,
                Some(&opaque_link),
                addresses,
                reachability,
                generation,
                clock.now(),
                |at, by| clock.checked_add(at, by),
            )
        });
        let prechecked = prechecked?;
        let (claimed, next) = next.next(|claim| {
            claim
                .claim_next_and_add::<Part>(
                    YUKARI_AUTH,
                    link,
                    candidate_link_options(prechecked.link_prepayment),
                )
                .context(begin_pair_and_probe_error::ClaimAndAddSnafu)
        });
        let path_id = claimed?;

        next.next(|list_pat![state, clock, mut wake]| {
            commit_client_pair_started_prechecked(
                state,
                path_id,
                addresses,
                opaque_link,
                reachability,
                generation,
                prechecked,
                |at, by| clock.checked_add(at, by),
            );
            if let Some(waker) = state.mark_control_pending() {
                wake.wake::<Part>(YUKARI_AUTH, &waker);
            }
            Ok(result(state, path_id))
        })
        .0
    }
}

impl<T, P> Capability for YukariClientPairCap<T, P>
where
    T: Choices<Side: ClientSide, Host: MultipathChoices, Clock: 'static>,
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
    T: Choices<Side: ClientSide, Host: MultipathChoices, Clock: 'static>,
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
