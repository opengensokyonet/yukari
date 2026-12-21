//! Short loans for observing an entity probe's link choices and submitting it.

use core::marker::PhantomData;
use nitori_driver::{
    capability::Capability,
    driver::{AuthorizedCapability, AuthorizedNeed},
    need::{Cap, Clock, Members, Mut, Pos, Ref, SequentialNeeds, Under, View},
};
use nitori_hetero::{List, list, list_pat, sum::Sum};
use sakuya_connection::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    connection_driver::FindPartRetained,
    error::ConnectionErrorsOf,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, application_handles::atomic_caps::CandidateLinkOptions,
        close::CloseReasonRecord, close_request::DatagramAcceptance,
        common_choices::ServerSideTypes, link::LinkClone,
    },
};
use sakuya_connection_multipath::{
    MultipathChoices,
    paths::{
        ClaimAndAddError, ClaimPathCap, ClaimPathPosition, PathAdmissions, PathTableOf, State,
    },
};
use sakuya_link::Link;
use sakuya_wire_multipath::path_id::PathId;
use snafu::Snafu;

use super::{
    EntityProbe, EntityProbeOutcome, LocalSocketAddr, PairedPath, ProbeFailure, operations,
};
use crate::{
    Part, YUKARI_AUTH,
    driver_state::{LocalOf, YukariStateOf},
};

type Request<T> = EntityProbe<InstantOf<T>, LocalOf<T>>;

/// Why a supplied link was not accepted for an entity probe.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum StartEntityProbeError<C> {
    /// This connection no longer needs or cannot accept this request.
    #[snafu(display("entity probe no longer pending on a prepared path"))]
    Stale,
    /// No live link on the same binding and local end matches this peer.
    #[snafu(display("link does not match the requested entity probe"))]
    LinkMismatch,
    /// Multipath could not claim the path or add the candidate.
    #[snafu(display("failed to claim the entity probe path and add the link"))]
    ClaimAndAdd {
        /// The multipath operation's original error.
        source: ClaimAndAddError<C>,
    },
}

/// Needs used to recheck the request and submit the correct prepaid candidate.
#[doc(hidden)]
pub type YukariEntityProbeNeeds<T, P> = SequentialNeeds<
    List![
        List![
            Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
            Mut<YukariStateOf<T>>,
            Clock<<T as ConnectionChoices>::Clock>,
        ],
        Under<DatagramAcceptance, Ref<PathTableOf<T>>>,
        Under<DatagramAcceptance, Ref<LinkClone<<T as ConnectionChoices>::Link>>>,
        Cap<ClaimPathCap<T, P>>,
        Mut<YukariStateOf<T>>,
    ],
>;

/// Submit a link or give up one specific prepaid entity probe.
pub struct YukariEntityProbeCap<T, P>(PhantomData<fn() -> (T, P)>);

/// A short loan for an entity's outstanding active probes.
pub struct YukariEntityProbeGuard<'a, T, P, I>
where
    T: Choices<Side: ServerSideTypes, Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
    I: Pos,
{
    steps: View<'a, YukariEntityProbeNeeds<T, P>, I>,
}

impl<T, P, I> YukariEntityProbeGuard<'_, T, P, I>
where
    T: Choices<
            Side: ServerSideTypes,
            Host: MultipathChoices,
            Clock: 'static,
            Link: Link<Local: LocalSocketAddr, Peer: Sum + 'static>,
        >,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + FindPartRetained<Part, T, P>
        + 'static,
    I: Pos<Inner: Pos<Tail: Pos<Tail: Pos<Tail: Pos<Head: Pos<Inner: ClaimPathPosition<T, P>>>>>>>,
{
    fn matches_local(probe: &Request<T>, id: &LinkIdOf<T>) -> bool {
        &id.local == probe.local()
            || matches!((id.local.as_socket_addr(), probe.local().as_socket_addr()),
                (Some(a), Some(b)) if a == b)
    }

    // The state and the path table belong to different levels of the
    // driver. Inspect both during the same loan, releasing each view in turn.
    fn pending(&mut self, probe: &Request<T>) -> Option<(u64, InstantOf<T>)> {
        let (live, next) = self
            .steps
            .reborrow()
            .next(|list_pat![closing, state, clock]| {
                if closing.is_written() {
                    return None;
                }
                Some((state.entity()?.prepaid_bytes(probe)?, clock.now()))
            });
        let prepayment = live?;
        next.next(|tables| {
            let state = tables.iter().next()?.1.paths()?.state(probe.path_id())?;
            (state == State::Prepared).then_some(prepayment)
        })
        .0
    }

    /// Live link identities at the requested local end, in entry order.
    /// Reading them neither takes the request nor starts any link operation.
    pub fn links(&mut self, probe: &Request<T>) -> Vec<LinkIdOf<T>> {
        if self.pending(probe).is_none() {
            return Vec::new();
        }
        let next = self.steps.reborrow().skip().skip();
        next.next(|entries| {
            entries
                .iter()
                .filter_map(|(_, entry)| {
                    let id = entry.id();
                    Self::matches_local(probe, id).then(|| id.clone())
                })
                .collect()
        })
        .0
    }

    /// Ask the selected live link for a link to the client. The attempt is
    /// independent of the loan and must be polled outside it.
    pub fn connect_beside(
        &mut self,
        probe: &Request<T>,
        source: &LinkIdOf<T>,
    ) -> Option<<T::Link as Link>::ConnectBeside> {
        self.pending(probe)?;
        if !Self::matches_local(probe, source) {
            return None;
        }
        self.steps
            .reborrow()
            .skip()
            .skip()
            .next(|entries| {
                let (_, entry) = entries.iter().find(|(_, e)| e.id() == source)?;
                operations::connect_beside(&entry.id().peer, probe.addresses().client(), |peer| {
                    entry.connect_beside(peer)
                })
            })
            .0
    }

    /// Stop trying this request, leaving the path available to direct traffic.
    /// A superseded or already resolved request has no effect.
    pub fn skip(mut self, probe: &Request<T>, reason: ProbeFailure) -> bool {
        let Some((_, at)) = self.pending(probe) else {
            return false;
        };
        self.steps
            .skip()
            .skip()
            .skip()
            .skip()
            .next(|state| state.finish_probe(probe, EntityProbeOutcome::Skipped { at, reason }))
            .0
    }

    /// Claim this exact prepared path and queue the prepaid, unvalidated link.
    /// Success records submission, not validation.
    ///
    /// # Errors
    ///
    /// Returns [`StartEntityProbeError`] if the request is stale, the link
    /// does not match, or multipath rejects the claim or candidate.
    pub fn submit(
        mut self,
        probe: &Request<T>,
        link: T::Link,
    ) -> Result<PairedPath<InstantOf<T>>, StartEntityProbeError<CloseCauseOf<T, P>>> {
        let id = probe.path_id();
        let (prepaid, at) = self.pending(probe).ok_or(StartEntityProbeError::Stale)?;
        let next = self.steps.skip().skip();
        let (matches, next) = next.next(|entries| {
            let candidate = link.id();
            entries.iter().any(|(_, entry)| {
                let source = entry.id();
                source.binding == candidate.binding
                    && source.local == candidate.local
                    && Self::matches_local(probe, source)
                    && source
                        .peer
                        .try_inject_same_alternative(probe.addresses().client())
                        .is_ok_and(|peer| peer == candidate.peer)
            })
        });
        if !matches {
            return Err(StartEntityProbeError::LinkMismatch);
        }
        let options = CandidateLinkOptions {
            peer_address_may_change: false,
            ..operations::candidate_link_options(prepaid)
        };
        let (claimed, next) =
            next.next(|claim| claim.claim_and_add::<Part>(YUKARI_AUTH, id, link, options));
        claimed.map_err(|source| StartEntityProbeError::ClaimAndAdd { source })?;
        let path = PairedPath::new(id, probe.addresses().entity());
        next.next(|state| {
            let recorded = state.finish_probe(
                probe,
                EntityProbeOutcome::Started {
                    at,
                    path: path.clone(),
                },
            );
            debug_assert!(
                recorded,
                "the prechecked request stayed live during the loan"
            );
        });
        Ok(path)
    }
}

impl<T, P> Capability for YukariEntityProbeCap<T, P>
where
    T: Choices<Side: ServerSideTypes, Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + FindPartRetained<Part, T, P>
        + 'static,
{
    type Needs = YukariEntityProbeNeeds<T, P>;
    type Object<'a, I: Pos> = YukariEntityProbeGuard<'a, T, P, I>;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        YukariEntityProbeGuard { steps }
    }
}

impl<T, P> AuthorizedCapability for YukariEntityProbeCap<T, P>
where
    T: Choices<Side: ServerSideTypes, Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + FindPartRetained<Part, T, P>
        + 'static,
{
    fn proof() -> <Self::Needs as AuthorizedNeed>::Proof {
        list![list![(), YUKARI_AUTH, ()], (), (), (), YUKARI_AUTH]
    }
}
