//! Entity-side (server) symmetric capability for Yukari candidate publishing,
//! `REQUEST_PAIRING`, and `PAIRING_REQUIRED` connection closing.

use core::marker::PhantomData;

use nitori_driver::{
    capability::Capability,
    driver::{AuthorizedCapability, AuthorizedNeed},
    need::{Cap, Clock, ComponentWaker, LentClock, Mut, Pos, View, WakerOf},
    nitori_hetero::{List, list, list_pat},
};
use sakuya_connection::{
    clock::{ConnectionChoices, InstantOf},
    connection_driver::FindPartRetained,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, ServerSide,
        application_handles::atomic_caps::{WakeNormal, WakeNormalCap},
    },
};
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::path_id::PathId;
use snafu::{ResultExt as _, Snafu};

use crate::{
    Part, YUKARI_AUTH,
    capabilities::{EntityProbe, PairedPath, ProbeQuotaSnapshot},
    driver_state::{ObserverWakes, YukariStateOf},
    negotiation::NegotiationState,
    pairing::RequestPairingSender,
    publish_table::{PublishSlotError, PublishTable, PublishedCandidate},
    retention_driver::YukariCloseActor,
};

/// Errors returned when mutating entity-side Yukari state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(entity_mutation_error), visibility(pub(crate)))]
pub enum EntityMutationError {
    /// Yukari is not negotiated and enabled as an entity on this connection.
    #[snafu(display("yukari entity state is not enabled"))]
    NotEnabled,
    /// Mutating the entity publish table failed.
    #[snafu(display("failed to update candidate publish table"))]
    Publish {
        /// Underlying publish slot failure.
        source: PublishSlotError,
    },
}

/// Symmetric capability for querying and mutating entity-side Yukari state.
pub struct YukariEntityCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`YukariEntityCap`].
pub struct YukariEntityGuard<
    'a,
    T: Choices<Side: ServerSide, Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + FindPartRetained<Part, T, P> + 'static,
> {
    state: &'a mut YukariStateOf<T>,
    clock: &'a LentClock<T::Clock>,
    actor: ComponentWaker,
    wake: WakeNormal<'a, T, P>,
}

impl<T, P> YukariEntityGuard<'_, T, P>
where
    T: Choices<Side: ServerSide, Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + FindPartRetained<Part, T, P> + 'static,
{
    fn wake_if_pending(&mut self) {
        if self.state.has_pending_control() {
            self.state.mark_control_pending();
            self.wake.wake::<Part>(YUKARI_AUTH, &self.actor);
        }
    }

    /// Returns the concluded Yukari negotiation state, or `None` while
    /// negotiation is still pending.
    pub fn negotiation(&self) -> Option<NegotiationState> {
        self.state.negotiation_state()
    }

    /// Read the current probe balance, prepayment and refill schedule.
    /// This does not reserve any quota. Recheck after a timed refill.
    pub fn probe_quota(&self) -> Option<ProbeQuotaSnapshot<InstantOf<T>>> {
        Some(super::operations::quota_snapshot(
            &self.state.entity()?.quota,
            self.clock,
        ))
    }

    /// Advances on every accepted probe and explicit local network refill.
    /// Compare epochs alongside balance snapshots to distinguish separate
    /// shortages even if notifications coalesce. This counter wraps. Timed
    /// refills use the schedule in the snapshot and do not advance the epoch.
    pub fn probe_quota_epoch(&self) -> Option<u64> {
        Some(self.state.entity()?.quota_epoch)
    }

    /// Replenish the probe bucket only on a verified local network change.
    /// Peer frames and observed external addresses must not trigger this.
    pub fn refill_quota_on_network_change(&mut self) {
        if let Some(entity) = self.state.entity_mut() {
            entity
                .quota
                .refill_on_local_network_change(self.clock.now());
            entity.prepayments.on_local_network_change();
            entity.quota_epoch = entity.quota_epoch.wrapping_add(1);
            self.state.wake_observers();
        }
    }

    /// Snapshot of active probes still needed by this connection. No request
    /// is consumed. Independent readers can follow the same decision.
    pub fn pending_probes(&self) -> Vec<EntityProbe<InstantOf<T>>> {
        self.state.entity().map_or_else(Vec::new, |entity| {
            entity
                .pending_probes
                .iter()
                .map(|p| p.request.clone())
                .collect()
        })
    }

    /// IDs with a recorded PAIR_PATH, including paths opened by a packet
    /// before the frame arrived. This includes retired logical paths while
    /// their ID is Held for conflict checks, until the path entry ends.
    /// Membership does not establish that a logical path is still active.
    pub fn received_pair_ids(&self) -> Vec<PathId> {
        self.state
            .entity()
            .map_or_else(Vec::new, |entity| entity.pairing.received_pair_ids())
    }

    /// A submitted entity probe's logical path, retained until retirement.
    pub fn probe_path(&self, id: PathId) -> Option<PairedPath<InstantOf<T>>> {
        self.state.entity()?.probe_paths.get(&id).cloned()
    }

    /// Returns the entity's [`PublishTable`] if Yukari is enabled as an entity.
    pub fn publish_table(&self) -> Option<&PublishTable> {
        self.state.entity().map(|e| &e.publish_table)
    }

    /// Returns the entity's [`RequestPairingSender`] state if Yukari is enabled
    /// as an entity.
    pub fn request_pairing_state(&self) -> Option<&RequestPairingSender> {
        self.state.entity().map(|e| &e.request_pairing)
    }

    /// The observer epoch advances on each notification, wrapping at the
    /// counter limit. Compare it in the same loan as [`Self::observer_changed`]
    /// to detect changes since a previous snapshot.
    pub fn observer_epoch(&self) -> u64 {
        self.state.observer_epoch()
    }

    /// Subscribes to the next observer notification, including connection
    /// close, first receipt or removal of a recorded pair (also deferred
    /// and passive pairs), publication changes and the first packet write
    /// per slot generation. Notifications may coalesce. Repeated frames
    /// and rewrites alone do not trigger another notification.
    /// Check that the connection is still open, inspect the state and
    /// subscribe in the same loan. Poll the returned future outside the loan.
    /// Dropping it cancels only this subscription.
    /// Driver reactions and application loans defer wakes until this
    /// connection's outer borrow ends.
    pub fn observer_changed(&mut self) -> super::ObserverChanged {
        self.state.observer_changed()
    }

    /// Exhausts the entity's generation space for a publication failure test.
    ///
    /// # Errors
    ///
    /// Returns [`EntityMutationError::NotEnabled`] without a negotiated entity.
    #[cfg(feature = "test-util")]
    pub fn exhaust_publish_generations_for_test(&mut self) -> Result<(), EntityMutationError> {
        let entity = self
            .state
            .entity_mut()
            .ok_or(EntityMutationError::NotEnabled)?;
        entity
            .publish_table
            .set_next_generation_for_test(VarInt::MAX.get() + 1);
        Ok(())
    }

    /// Synchronizes the entity publish table toward `desired` and schedules
    /// control-frame transmission for any queued changes.
    ///
    /// # Errors
    ///
    /// Returns [`EntityMutationError`] if Yukari is not enabled as an entity or
    /// generation counters are exhausted.
    pub fn sync_desired(
        &mut self,
        desired: &[PublishedCandidate],
    ) -> Result<(), EntityMutationError> {
        self.update_publication(|table| table.sync_desired(desired))
    }

    fn update_publication(
        &mut self,
        update: impl FnOnce(&mut PublishTable) -> Result<(), PublishSlotError>,
    ) -> Result<(), EntityMutationError> {
        let table = &mut self
            .state
            .entity_mut()
            .ok_or(EntityMutationError::NotEnabled)?
            .publish_table;
        let before = table.revision();
        update(table).context(entity_mutation_error::PublishSnafu)?;
        if table.revision() != before {
            let wakes = self.state.publication_changed();
            self.wake_if_pending();
            drop(wakes);
        }
        Ok(())
    }

    /// Sets candidate slot `index` to `candidate` and schedules transmission if
    /// a new generation was queued.
    ///
    /// # Errors
    ///
    /// Returns [`EntityMutationError`] if Yukari is not enabled as an entity,
    /// `index >= peer_limit`, or generation counters are exhausted.
    pub fn set_slot(
        &mut self,
        index: VarInt,
        candidate: PublishedCandidate,
    ) -> Result<(), EntityMutationError> {
        self.update_publication(|table| table.set_slot(index, candidate))
    }

    /// Withdraws candidate slot `index` and schedules transmission if the slot
    /// was occupied.
    ///
    /// # Errors
    ///
    /// Returns [`EntityMutationError`] if Yukari is not enabled as an entity,
    /// `index >= peer_limit`, or generation counters are exhausted.
    pub fn withdraw_slot(&mut self, index: VarInt) -> Result<(), EntityMutationError> {
        self.update_publication(|table| table.withdraw_slot(index))
    }

    /// Escalates the entity's `REQUEST_PAIRING` requirement (`false` for
    /// optional, `true` for required) and schedules transmission if the level
    /// increased.
    ///
    /// # Errors
    ///
    /// Returns [`EntityMutationError::NotEnabled`] if Yukari is not enabled as
    /// an entity.
    pub fn request_pairing(&mut self, required: bool) -> Result<(), EntityMutationError> {
        let entity = self
            .state
            .entity_mut()
            .ok_or(EntityMutationError::NotEnabled)?;
        let before = entity.request_pairing;
        entity.request_pairing.request(required);
        if entity.request_pairing != before {
            let mut wakes = ObserverWakes::default();
            self.state.collect_observers(&mut wakes);
            self.wake_if_pending();
            drop(wakes);
        }
        Ok(())
    }

    /// Requests closing the connection with QUIC transport error code
    /// `PAIRING_REQUIRED`.
    pub fn close_pairing_required(&mut self) {
        self.state.request_pairing_required_close();
        self.wake.wake::<Part>(YUKARI_AUTH, &self.actor);
    }
}

impl<T, P> Capability for YukariEntityCap<T, P>
where
    T: Choices<Side: ServerSide, Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + FindPartRetained<Part, T, P> + 'static,
{
    type Needs = List![
        Mut<YukariStateOf<T>>,
        WakerOf<YukariCloseActor>,
        Cap<WakeNormalCap<T, P>>,
        Clock<<T as ConnectionChoices>::Clock>
    ];
    type Object<'a, I: Pos> = YukariEntityGuard<'a, T, P>;

    fn assemble<'a, I: Pos>(
        list_pat![state, actor, wake, clock]: View<'a, Self::Needs, I>,
    ) -> Self::Object<'a, I> {
        YukariEntityGuard {
            state,
            actor,
            wake,
            clock,
        }
    }
}

impl<T, P> AuthorizedCapability for YukariEntityCap<T, P>
where
    T: Choices<Side: ServerSide, Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + FindPartRetained<Part, T, P> + 'static,
{
    fn proof(
        _: nitori_driver::driver::AuthorizeToken<Self>,
    ) -> <Self::Needs as AuthorizedNeed>::Proof {
        list![YUKARI_AUTH, (), (), ()]
    }
}
