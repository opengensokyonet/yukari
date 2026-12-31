//! Short loans for observing an entity probe's link choices and submitting it.

use crate::publish_table::wire_address;
use core::{marker::PhantomData, net::SocketAddr};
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
        Choices, CloseCauseOf, ServerSide, application_handles::atomic_caps::CandidateLinkOptions,
        close::CloseReasonRecord, close_request::DatagramAcceptance, link::LinkClone,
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
use crate::{Part, YUKARI_AUTH, driver_state::YukariStateOf, quota::QuotaExhaustedError};

type Request<T> = EntityProbe<InstantOf<T>>;

/// Why a supplied link was not accepted for an entity probe.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum StartEntityProbeError<C> {
    /// This connection no longer needs or cannot accept this request.
    #[snafu(display("entity probe no longer pending on a prepared path"))]
    Stale,
    /// The supplied peer is not the requested client socket address.
    #[snafu(display("link does not match the requested entity probe"))]
    LinkMismatch,
    /// The remaining budget cannot cover this probe. The request is closed.
    #[snafu(display("insufficient entity probe quota"))]
    QuotaExhausted {
        /// Budget at submission.
        source: QuotaExhaustedError,
    },
    /// Multipath could not claim the path or add the candidate. The request
    /// is closed if the client forbids additional paths to this address, which
    /// it cannot permit later. After any other error it stays pending.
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

/// Submit a link or give up one specific pending entity probe.
pub struct YukariEntityProbeCap<T, P>(PhantomData<fn() -> (T, P)>);

/// A short loan for an entity's outstanding active probes.
pub struct YukariEntityProbeGuard<'a, T, P, I>
where
    T: Choices<Side: ServerSide, Host: MultipathChoices, Clock: 'static>,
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
    T: Choices<Side: ServerSide, Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + FindPartRetained<Part, T, P>
        + 'static,
    I: Pos<Inner: Pos<Tail: Pos<Tail: Pos<Tail: Pos<Head: Pos<Inner: ClaimPathPosition<T, P>>>>>>>,
{
    // The state and the path table belong to different levels of the
    // driver. Inspect both during the same loan, releasing each view in turn.
    fn pending(&mut self, probe: &Request<T>) -> Option<InstantOf<T>> {
        let (live, next) = self
            .steps
            .reborrow()
            .next(|list_pat![closing, state, clock]| {
                if closing.is_written() {
                    return None;
                }
                state.entity()?.is_pending(probe).then(|| clock.now())
            });
        let at = live?;
        next.next(|tables| {
            let state = tables.iter().next()?.1.paths()?.state(probe.path_id())?;
            (state == State::Prepared).then_some(at)
        })
        .0
    }

    /// Live link identities at the requested local end, in entry order.
    /// Reading them neither takes the request nor starts any link operation.
    pub fn links(&mut self, probe: &Request<T>, local: SocketAddr) -> Vec<LinkIdOf<T>>
    where
        <T::Link as Link>::Local: LocalSocketAddr,
    {
        if self.pending(probe).is_none() {
            return Vec::new();
        }
        let next = self.steps.reborrow().skip().skip();
        next.next(|entries| {
            entries
                .iter()
                .filter_map(|(_, entry)| {
                    let id = entry.id();
                    (id.local.as_socket_addr() == Some(local)).then(|| id.clone())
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
    ) -> Option<<T::Link as Link>::ConnectBeside>
    where
        <T::Link as Link>::Peer: Sum + 'static,
    {
        self.pending(probe)?;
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
        let Some(at) = self.pending(probe) else {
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
    /// does not match, quota is exhausted, or multipath rejects the operation.
    /// Exhausted quota closes the request. So does a client that sent
    /// `disable_active_migration` and asks for a probe of the address of its
    /// handshake (RFC 10069 §2.2): the outcome is [`EntityProbeOutcome::Skipped`]
    /// with [`ProbeFailure::SubmissionFailed`], and nothing is charged.
    pub fn submit(
        mut self,
        probe: &Request<T>,
        link: T::Link,
    ) -> Result<PairedPath<InstantOf<T>>, StartEntityProbeError<CloseCauseOf<T, P>>>
    where
        <T::Link as Link>::Peer: LocalSocketAddr,
    {
        let id = probe.path_id();
        let at = self.pending(probe).ok_or(StartEntityProbeError::Stale)?;
        if link.id().peer.as_socket_addr().map(wire_address)
            != Some(wire_address(probe.addresses().client()))
        {
            return Err(StartEntityProbeError::LinkMismatch);
        }
        let opaque_link = link.id().clone().map(|_| (), |_| ());
        let (checked, next) = self.steps.next(|list_pat![_closing, state, clock]| {
            let entity = state.entity_mut().expect("pending entity probe");
            let quota_bytes = match entity
                .quota
                .check_charge_entity_with(at, |at, by| clock.checked_add(at, by))
            {
                Ok(bytes) => bytes,
                Err(source) => {
                    state.finish_probe(probe, EntityProbeOutcome::QuotaExhausted { at, source });
                    return Err(StartEntityProbeError::QuotaExhausted { source });
                }
            };
            let link_prepayment = entity.prepayments.link_prepayment(
                probe.addresses(),
                Some(&opaque_link),
                quota_bytes,
            );
            if let Err(source) = entity.prepayments.check_target_charge(
                probe.addresses(),
                link_prepayment,
                quota_bytes,
                at,
                |at, by| clock.checked_add(at, by),
            ) {
                state.finish_probe(probe, EntityProbeOutcome::QuotaExhausted { at, source });
                return Err(StartEntityProbeError::QuotaExhausted { source });
            }
            Ok((quota_bytes, link_prepayment))
        });
        let (quota_bytes, link_prepayment) = checked?;
        let next = next.skip().skip();
        let options = CandidateLinkOptions {
            peer_address_may_change: false,
            ..operations::candidate_link_options(link_prepayment)
        };
        let (claimed, next) =
            next.next(|claim| claim.claim_and_add::<Part>(YUKARI_AUTH, id, link, options));
        if let Err(source) = claimed {
            if matches!(source, ClaimAndAddError::HandshakeAddressForbidden { .. }) {
                let reason = ProbeFailure::SubmissionFailed;
                next.next(|state| {
                    state.finish_probe(probe, EntityProbeOutcome::Skipped { at, reason })
                });
            }
            return Err(StartEntityProbeError::ClaimAndAdd { source });
        }
        let path = probe.paired_path();
        next.next(|state| {
            // No other charge can intervene during this connection loan.
            let entity = state.entity_mut().expect("claimed entity probe");
            let charged = entity.quota.commit_entity_charge();
            entity.quota_epoch = entity.quota_epoch.wrapping_add(1);
            debug_assert_eq!(charged.bytes(), quota_bytes);
            entity.prepayments.commit_probe_prechecked(
                id,
                probe.addresses(),
                opaque_link,
                link_prepayment,
                quota_bytes,
                at,
            );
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
    T: Choices<Side: ServerSide, Host: MultipathChoices, Clock: 'static>,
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
    T: Choices<Side: ServerSide, Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + FindPartRetained<Part, T, P>
        + 'static,
{
    fn proof(
        _: nitori_driver::driver::AuthorizeToken<Self>,
    ) -> <Self::Needs as AuthorizedNeed>::Proof {
        list![list![(), YUKARI_AUTH, ()], (), (), (), YUKARI_AUTH]
    }
}
