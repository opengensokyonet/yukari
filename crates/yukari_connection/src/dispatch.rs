//! Incoming Yukari frame dispatch during packet loan processing.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{Contribute, DispatchRun},
    need::{Clock, Members, Mut, Pos, Ref, Requests, Under, View},
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::{ConnectionChoices, InstantOf},
    dispatch::{DispatchFacts, FrameReceivers},
    error::{ConnectionErrorOf, ConnectionErrorPosition, ConnectionErrorsOf},
    kind::{self, ConnectionRequest},
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    start::PartStarts,
    v1::{
        Choices,
        close_request::DatagramAcceptance,
        common_choices::CommonSide,
        packet_service::{Application, frame::ReceiveWith},
    },
};
use sakuya_connection_multipath::{MultipathChoices, paths::PathTableOf};
use sakuya_wire::parts::{Alternative, PartsError};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::frame::set::FrameKind;
use yukari_wire::frame::{Frame, FrameTypeValue};

use crate::{
    Part,
    candidate_table::TableUpdate,
    driver_state::{YukariStateOf, entity_path_status},
    error::ConnectionError,
    pairing::{EntityPairAction, EntityPathStatus, PairPathProtocolError},
};

type Facts<T, P> = DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>;

/// Frame receiver contribution for the Yukari protocol part.
pub struct ReceiveYukariFrames<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<FrameReceivers> for ReceiveYukariFrames<T, P>
where
    T: Choices<Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    type Needs = List![
        Mut<YukariStateOf<T>>,
        Under<DatagramAcceptance, Ref<PathTableOf<T>>>,
        Clock<<T as ConnectionChoices>::Clock>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
    ];
}

// Yukari controls use the same state and path table with either owner.
impl<'f, T, P, A, D>
    ReceiveWith<Application<A, D>, Frame, (&'f Facts<T, P>, bool), Result<(), ConnectionErrorOf<P>>>
    for ReceiveYukariFrames<T, P>
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf,
    Self: DispatchRun<
            FrameReceivers,
            Frame,
            (&'f Facts<T, P>, bool),
            Result<(), ConnectionErrorOf<P>>,
        >,
{
    fn receive_with<I: Pos>(
        view: View<'_, Self::Needs, I>,
        _: &mut Application<A, D>,
        frame: Frame,
        facts: (&'f Facts<T, P>, bool),
    ) -> Result<(), ConnectionErrorOf<P>> {
        Self::dispatch_run::<I>(view, frame, facts)
    }
}

impl<T, P>
    DispatchRun<FrameReceivers, Frame, (&Facts<T, P>, bool), Result<(), ConnectionErrorOf<P>>>
    for ReceiveYukariFrames<T, P>
where
    T: Choices<Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ConnectionErrorPosition<Part>
        + 'static,
    P::ConnectionErrors: Alternative<ConnectionError, <P as ConnectionErrorPosition<Part>>::Index>,
{
    fn dispatch_run<I: Pos>(
        list_pat![state, tables, clock, requests]: View<'_, Self::Needs, I>,
        frame: Frame,
        (packet, closing): (&Facts<T, P>, bool),
    ) -> Result<(), ConnectionErrorOf<P>> {
        if closing {
            return Ok(());
        }

        let inject = |err: ConnectionError| PartsError(P::ConnectionErrors::inject(err));
        let frame_type = FrameTypeValue::of(frame.type_value())
            .expect("decoded Yukari frame carries a valid FrameTypeValue");
        let kind = frame.frame_type();

        if !kind.can_appear_in(packet.level()) {
            return Err(inject(ConnectionError::FrameWrongEncryptionLevel {
                frame_type,
                level: packet.level(),
            }));
        }

        if !state.is_enabled() {
            return Err(inject(ConnectionError::FrameNotNegotiated { frame_type }));
        }

        let role = <T::Side as CommonSide>::ROLE;
        if !kind.receivable_by(role) {
            return Err(inject(ConnectionError::FrameWrongRole { frame_type, role }));
        }

        match frame {
            Frame::CandidateAddress(f) => {
                let client = state
                    .client_mut()
                    .expect("client frame role already checked");
                match client.candidates.apply_candidate(&f) {
                    Ok(TableUpdate::Applied) => {
                        state.wake_observers();
                    }
                    Ok(TableUpdate::IgnoredStale) => {}
                    Err(source) => {
                        return Err(inject(ConnectionError::SlotIndexOutOfRange {
                            frame_type,
                            source,
                        }));
                    }
                }
            }
            Frame::WithdrawCandidateAddress(f) => {
                let client = state
                    .client_mut()
                    .expect("client frame role already checked");
                let had_entry = client.candidates.slot_entry(f.index().get()).is_some();
                match client.candidates.apply_withdraw(&f) {
                    Ok(TableUpdate::Applied) => {
                        if had_entry {
                            state.wake_observers();
                        }
                    }
                    Ok(TableUpdate::IgnoredStale) => {}
                    Err(source) => {
                        return Err(inject(ConnectionError::SlotIndexOutOfRange {
                            frame_type,
                            source,
                        }));
                    }
                }
            }
            Frame::RequestPairing(f) => {
                let client = state
                    .client_mut()
                    .expect("client frame role already checked");
                if client.request_pairing.on_frame(f) {
                    state.wake_observers();
                }
            }
            Frame::PairPath(f) => {
                let Some((_, table)) = tables.iter().next() else {
                    return Err(inject(ConnectionError::FrameNotNegotiated { frame_type }));
                };
                let Some(paths) = table.paths() else {
                    return Err(inject(ConnectionError::FrameNotNegotiated { frame_type }));
                };
                let mut wakes = state.prune_ended_entity_paths(clock.now(), |id| paths.target(id));
                let path_id = f.path_id().get();
                let path_status = entity_path_status(paths, path_id);
                let entity = state
                    .entity_mut()
                    .expect("entity frame role already checked");
                let map_protocol_err =
                    |source| inject(ConnectionError::PairPathProtocol { frame_type, source });
                if path_id == PathId::ZERO || path_status == EntityPathStatus::ExceedsLocalLimit {
                    entity
                        .pairing
                        .record_pair_without_active_probe(&f, path_status, &entity.publish_table)
                        .map_err(map_protocol_err)?;
                    return Ok(());
                }
                if let Some(seen) = entity.pairing.seen_addresses(path_id) {
                    if seen != f.addresses() {
                        return Err(map_protocol_err(
                            PairPathProtocolError::ConflictingPairPath { path_id },
                        ));
                    }
                    return Ok(());
                }
                if path_status == EntityPathStatus::UnusedOrPrepared
                    && !entity.started_paths.contains(&path_id)
                {
                    entity
                        .defer_pair(&f, packet.at(), |at, by| clock.checked_add(at, by))
                        .map_err(map_protocol_err)?;
                    return Ok(());
                }

                let action = entity
                    .pair_on_ready_path(&f, path_status, packet.at(), |at, by| {
                        clock.checked_add(at, by)
                    })
                    .map_err(map_protocol_err)?;

                match action {
                    EntityPairAction::Ignore
                    | EntityPairAction::AcceptWithoutActiveProbe { .. } => {}
                    EntityPairAction::AbandonPath { path_id, error } => {
                        if entity.started_paths.contains(&path_id) {
                            requests.push(NodeRequest::new(
                                KeyAddress::here(),
                                ConnectionRequest::AbandonPath {
                                    path: path_id,
                                    error,
                                },
                            ));
                        } else {
                            entity.insert_pending_abandon(path_id, error);
                        }
                    }
                    EntityPairAction::ActiveProbe { .. } => {
                        state.collect_observers(&mut wakes);
                    }
                }
            }
        }

        Ok(())
    }
}
