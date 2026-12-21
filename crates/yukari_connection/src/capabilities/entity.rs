//! Entity-side (server) symmetric capability for Yukari candidate publishing,
//! `REQUEST_PAIRING`, and `PAIRING_REQUIRED` connection closing.

use core::{marker::PhantomData, task::Waker};

use nitori_driver::{
    capability::Capability,
    driver::{AuthorizedCapability, AuthorizedNeed},
    need::{Cap, Mut, Pos, View},
    nitori_hetero::{List, list, list_pat},
};
use sakuya_connection::{
    clock::InstantOf,
    connection_driver::FindPartRetained,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices,
        application_handles::atomic_caps::{WakeNormal, WakeNormalCap},
        common_choices::ServerSideTypes,
    },
};
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::path_id::PathId;
use snafu::{ResultExt as _, Snafu};

use crate::{
    Part, YUKARI_AUTH,
    capabilities::{EntityProbe, PairedPath},
    driver_state::{LocalOf, YukariStateOf},
    negotiation::NegotiationState,
    pairing::RequestPairingSender,
    publish_table::{PublishSlotError, PublishTable, PublishedCandidate},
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
    T: Choices<Side: ServerSideTypes>,
    P: LogicalPathKeys + PartStarts<T, P> + FindPartRetained<Part, T, P> + 'static,
> {
    state: &'a mut YukariStateOf<T>,
    wake: WakeNormal<'a, T, P>,
}

impl<T, P> YukariEntityGuard<'_, T, P>
where
    T: Choices<Side: ServerSideTypes>,
    P: LogicalPathKeys + PartStarts<T, P> + FindPartRetained<Part, T, P> + 'static,
{
    fn wake_if_pending(&mut self) {
        if self.state.has_pending_control()
            && let Some(waker) = self.state.mark_control_pending()
        {
            self.wake.wake::<Part>(YUKARI_AUTH, &waker);
        }
    }

    /// Returns the concluded Yukari negotiation state, or `None` while
    /// negotiation is still pending.
    pub fn negotiation(&self) -> Option<NegotiationState> {
        self.state.negotiation_state()
    }

    /// Snapshot of active probes still needed by this connection. No request
    /// is consumed. Independent readers can follow the same decision.
    pub fn pending_probes(&self) -> Vec<EntityProbe<InstantOf<T>, LocalOf<T>>> {
        self.state.entity().map_or_else(Vec::new, |entity| {
            entity
                .pending_probes
                .iter()
                .map(|p| p.request.clone())
                .collect()
        })
    }

    /// A submitted entity probe's logical path, retained until retirement.
    pub fn probe_path(&self, id: PathId) -> Option<PairedPath<InstantOf<T>>> {
        self.state.entity()?.probe_paths.get(&id).cloned()
    }

    /// Returns the entity's [`PublishTable`] if Yukari is enabled as an entity.
    pub fn publish_table(&self) -> Option<&PublishTable<LocalOf<T>>> {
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
    /// close. Check that the connection is still open, inspect the state and
    /// subscribe in the same loan. Poll the returned future outside the loan.
    /// Dropping it cancels only this subscription.
    pub fn observer_changed(&mut self) -> super::ObserverChanged {
        self.state.observer_changed()
    }

    /// Registers `waker` to be notified on future Yukari mechanism events or
    /// connection close. This retains the task until notification. Prefer
    /// [`Self::observer_changed`] for waits that can be moved or cancelled.
    pub fn register_waker(&mut self, waker: &Waker) {
        self.state.register_observer_waker(waker);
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
        desired: &[PublishedCandidate<LocalOf<T>>],
    ) -> Result<(), EntityMutationError>
    where
        LocalOf<T>: Clone + PartialEq,
    {
        crate::capabilities::operations::sync_entity_desired(self.state, desired)?;
        self.state.publication_changed();
        self.wake_if_pending();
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
        candidate: PublishedCandidate<LocalOf<T>>,
    ) -> Result<(), EntityMutationError> {
        let entity = self
            .state
            .entity_mut()
            .ok_or(EntityMutationError::NotEnabled)?;
        entity
            .publish_table
            .set_slot(index, candidate)
            .context(entity_mutation_error::PublishSnafu)?;
        self.state.publication_changed();
        self.wake_if_pending();
        Ok(())
    }

    /// Withdraws candidate slot `index` and schedules transmission if the slot
    /// was occupied.
    ///
    /// # Errors
    ///
    /// Returns [`EntityMutationError`] if Yukari is not enabled as an entity,
    /// `index >= peer_limit`, or generation counters are exhausted.
    pub fn withdraw_slot(&mut self, index: VarInt) -> Result<(), EntityMutationError> {
        let entity = self
            .state
            .entity_mut()
            .ok_or(EntityMutationError::NotEnabled)?;
        entity
            .publish_table
            .withdraw_slot(index)
            .context(entity_mutation_error::PublishSnafu)?;
        self.state.publication_changed();
        self.wake_if_pending();
        Ok(())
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
        entity.request_pairing.request(required);
        self.wake_if_pending();
        Ok(())
    }

    /// Requests closing the connection with QUIC transport error code
    /// `PAIRING_REQUIRED`.
    pub fn close_pairing_required(&mut self) {
        if let Some(waker) = self.state.request_pairing_required_close() {
            self.wake.wake::<Part>(YUKARI_AUTH, &waker);
        }
    }
}

impl<T, P> Capability for YukariEntityCap<T, P>
where
    T: Choices<Side: ServerSideTypes>,
    P: LogicalPathKeys + PartStarts<T, P> + FindPartRetained<Part, T, P> + 'static,
{
    type Needs = List![Mut<YukariStateOf<T>>, Cap<WakeNormalCap<T, P>>];
    type Object<'a, I: Pos> = YukariEntityGuard<'a, T, P>;

    fn assemble<'a, I: Pos>(
        list_pat![state, wake]: View<'a, Self::Needs, I>,
    ) -> Self::Object<'a, I> {
        YukariEntityGuard { state, wake }
    }
}

impl<T, P> AuthorizedCapability for YukariEntityCap<T, P>
where
    T: Choices<Side: ServerSideTypes>,
    P: LogicalPathKeys + PartStarts<T, P> + FindPartRetained<Part, T, P> + 'static,
{
    fn proof() -> <Self::Needs as AuthorizedNeed>::Proof {
        list![YUKARI_AUTH, ()]
    }
}
