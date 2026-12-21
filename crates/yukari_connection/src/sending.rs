//! Gathering and writing outbound Yukari control frames (`CANDIDATE_ADDRESS`,
//! `WITHDRAW_CANDIDATE_ADDRESS`, `REQUEST_PAIRING`, `PAIR_PATH`).

use core::marker::PhantomData;

use nitori_driver::{
    capability::{BranchOwner, Contribute, DispatchBranch, EachRun},
    need::{Mut, Pos, Ref, View},
    react::{Deferred, ReactionPoint},
};
use sakuya_connection::{
    feedback::InjectSummary,
    frame_source::{
        FrameSource, FrameSourceItemsOf, FrameSourceKind, FrameSourcePart, PacketKind,
        driver::{FrameWriters, PacketForFrameSource},
    },
    part::PartPosition,
    send_strategy::{
        DriverContent, MinimumLengths, PlannedPacketKind, SendIntent, SendIntentPart,
        SendIntentsOf,
        ranked::{RankedIntent, SendPriority, SendRank},
    },
    v1::{
        Choices,
        packet_service::{Application, frame::WriteWith},
        send::{
            ExtensionWriterLoan, GatherPaths,
            pending_driver::{DriverContents, GatherWriterContent},
        },
    },
    write::{ClassOfSource, OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_stream_v1::send_options::destination::Unfulfilled;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{Alternative, In, List, Sum1};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::frame::write::InFlightClass;
use yukari_wire::frame::{
    candidate_address::CandidateAddressFrame, pair_path::PairPathFrame,
    request_pairing::RequestPairingFrame,
    withdraw_candidate_address::WithdrawCandidateAddressFrame,
};

use crate::{Part, driver_state::YukariStateOf, publish_table::OutboundCandidateFrame};

/// Deferred reaction point waking link planners when outbound Yukari control
/// frames become pending.
#[derive(nitori_driver::id::Numbered)]
pub struct YukariControlPending;

impl ReactionPoint for YukariControlPending {
    type Payload<'a> = ();
    type Timing = Deferred;
}

/// Outbound Yukari control frame intent planned for transmission in 1-RTT packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum YukariControlIntent {
    /// `CANDIDATE_ADDRESS` frame.
    CandidateAddress(CandidateAddressFrame),
    /// `WITHDRAW_CANDIDATE_ADDRESS` frame.
    WithdrawCandidateAddress(WithdrawCandidateAddressFrame),
    /// `REQUEST_PAIRING` frame.
    RequestPairing(RequestPairingFrame),
    /// `PAIR_PATH` frame.
    PairPath(PairPathFrame),
}

impl YukariControlIntent {
    /// Returns the wire-encoded byte length of this control frame.
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::CandidateAddress(f) => f.encoded_len(),
            Self::WithdrawCandidateAddress(f) => f.encoded_len(),
            Self::RequestPairing(f) => f.encoded_len(),
            Self::PairPath(f) => f.encoded_len(),
        }
    }

    /// Builds the feedback summary identifying this control frame.
    pub const fn summary(&self) -> YukariControlSummary {
        match self {
            Self::CandidateAddress(f) => YukariControlSummary::CandidateOrWithdraw {
                index: f.index().get(),
                generation: f.generation().get(),
            },
            Self::WithdrawCandidateAddress(f) => YukariControlSummary::CandidateOrWithdraw {
                index: f.index().get(),
                generation: f.generation().get(),
            },
            Self::RequestPairing(f) => YukariControlSummary::RequestPairing {
                required: f.is_required(),
            },
            Self::PairPath(f) => YukariControlSummary::PairPath {
                path_id: f.path_id().get(),
            },
        }
    }
}

/// Summary stored in packet send journals for ACK/loss settlement of Yukari
/// control frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum YukariControlSummary {
    /// `CANDIDATE_ADDRESS` or `WITHDRAW_CANDIDATE_ADDRESS` keyed by slot and generation.
    CandidateOrWithdraw {
        /// Candidate slot index.
        index: VarInt,
        /// Slot generation.
        generation: VarInt,
    },
    /// `REQUEST_PAIRING` frame at the recorded requirement level.
    RequestPairing {
        /// Whether pairing was marked required.
        required: bool,
    },
    /// `PAIR_PATH` frame for `path_id`.
    PairPath {
        /// Target multipath path identifier.
        path_id: PathId,
    },
}

impl SendIntent for YukariControlIntent {
    type SourceKey = Self;
    type Class = InFlightClass;

    fn source_key(&self) -> Self::SourceKey {
        *self
    }

    fn min_lengths(&self) -> MinimumLengths {
        let len = self.encoded_len();
        MinimumLengths {
            with_length: len,
            as_last: len,
        }
    }
}

impl RankedIntent for YukariControlIntent {
    fn rank(&self) -> SendRank {
        SendRank {
            priority: SendPriority::Control,
            holds_place: true,
        }
    }
}

/// Frame source kind marker for Yukari control frames.
pub enum YukariControlFrames {}

impl FrameSourceKind for YukariControlFrames {
    type Item<'a> = &'a YukariControlIntent;
    type Summary<I> = YukariControlSummary;
}

impl SendIntentPart for Part {
    type SendIntents = Sum1<YukariControlIntent>;
    type FrameSources = List![YukariControlFrames];

    fn intent_item(intent: &Self::SendIntents) -> FrameSourceItemsOf<'_, Self> {
        match intent {
            Sum1::V0(control) => Sum1::V0(control),
            Sum1::Next(never) => match *never {},
        }
    }
}

impl<K: PacketKind> FrameSourcePart<K> for Part {
    fn item(intent: &Self::SendIntents) -> Option<FrameSourceItemsOf<'_, Self>> {
        (K::KIND == PlannedPacketKind::OneRtt).then(|| Self::intent_item(intent))
    }
}

/// Driver-content contribution reading pending Yukari control frames for
/// link-path planners.
pub struct GatherYukariControl<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<DriverContents> for GatherYukariControl<T, P>
where
    T: Choices,
{
    type Needs = Ref<YukariStateOf<T>>;
}

fn gather_into<I, Local, J, Idx>(
    state: &crate::driver_state::YukariState<I, Local>,
    out: &mut DriverContent<J>,
) where
    J: Alternative<Sum1<YukariControlIntent>, Idx>,
{
    for intent in state.peek_pending_intents() {
        out.intents.push(J::inject(Sum1::V0(intent)));
    }
}

impl<T, P, J> EachRun<DriverContents, DriverContent<J>> for GatherYukariControl<T, P>
where
    T: Choices,
    P: PartPosition<Part> + SendIntentsOf<SendIntents = J>,
    J: Alternative<Sum1<YukariControlIntent>, <P as PartPosition<Part>>::Index>,
{
    fn each_run<I: Pos>(state: View<'_, Self::Needs, I>, out: &mut DriverContent<J>) {
        gather_into::<_, _, J, <P as PartPosition<Part>>::Index>(state, out);
    }
}

impl<T, P, J> GatherWriterContent<&'_ mut YukariStateOf<T>, GatherPaths<'_, T, P>, J>
    for GatherYukariControl<T, P>
where
    T: Choices,
    P: sakuya_connection::share::LogicalPathKeys
        + PartPosition<Part>
        + SendIntentsOf<SendIntents = J>,
    J: Alternative<Sum1<YukariControlIntent>, <P as PartPosition<Part>>::Index>,
{
    fn gather_writer_content(
        slot: &&mut YukariStateOf<T>,
        _: &GatherPaths<'_, T, P>,
        out: &mut DriverContent<J>,
    ) {
        gather_into::<_, _, J, <P as PartPosition<Part>>::Index>(slot, out);
    }
}

/// Frame writer contribution encoding pending Yukari control frames into
/// 1-RTT packets.
pub struct WriteYukariControl<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> BranchOwner for WriteYukariControl<T, P> {
    type Part = Part;
}

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<FrameWriters> for WriteYukariControl<T, P>
where
    T: Choices,
{
    type Needs = Mut<YukariStateOf<T>>;
}

type PartIndex<P> = <P as PartPosition<Part>>::Index;

struct YukariControlSource<'a, I, Local> {
    state: &'a mut crate::driver_state::YukariState<I, Local>,
}

fn supply_publish_frame<Local, W, Position, Idx>(
    publish_table: &mut crate::publish_table::PublishTable<Local>,
    expected: OutboundCandidateFrame,
    packet: &mut OpenPacket<W, InFlightClass, Position>,
    summary: YukariControlSummary,
) where
    W: PacketWriting,
    SummaryOf<W>: InjectSummary<YukariControlSummary, Idx>,
    Position: PacketPosition,
{
    let (encoded_len, index, generation) = match expected {
        OutboundCandidateFrame::Candidate(frame) => (
            frame.encoded_len(),
            frame.index().get(),
            frame.generation().get(),
        ),
        OutboundCandidateFrame::Withdraw(frame) => (
            frame.encoded_len(),
            frame.index().get(),
            frame.generation().get(),
        ),
    };
    if !publish_table.has_pending_frame(expected) || encoded_len > packet.remaining() {
        return;
    }
    let summary = <SummaryOf<W>>::inject_summary(summary);
    let wrote = match expected {
        OutboundCandidateFrame::Candidate(frame) => packet.write_frame(frame, summary).is_ok(),
        OutboundCandidateFrame::Withdraw(frame) => packet.write_frame(frame, summary).is_ok(),
    };
    if wrote {
        let marked = publish_table.mark_frame_in_flight(index, generation);
        debug_assert!(
            marked,
            "prechecked pending publish frame must mark in flight"
        );
    }
}

impl<I, Local> FrameSource for YukariControlSource<'_, I, Local> {
    type Summary = YukariControlSummary;
    type Class = InFlightClass;
    type Item<'a> = &'a YukariControlIntent;

    fn supply<W, Position, Idx>(
        &mut self,
        item: &YukariControlIntent,
        mut packet: OpenPacket<W, InFlightClass, Position>,
    ) -> Supplied<W, InFlightClass, Position>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<Self::Summary, Idx>,
        Position: PacketPosition,
    {
        let raw_summary = item.summary();
        let summary = || <SummaryOf<W>>::inject_summary(raw_summary);
        match *item {
            YukariControlIntent::CandidateAddress(expected) => {
                if let Some(entity) = self.state.entity_mut() {
                    supply_publish_frame(
                        &mut entity.publish_table,
                        OutboundCandidateFrame::Candidate(expected),
                        &mut packet,
                        raw_summary,
                    );
                }
            }
            YukariControlIntent::WithdrawCandidateAddress(expected) => {
                if let Some(entity) = self.state.entity_mut() {
                    supply_publish_frame(
                        &mut entity.publish_table,
                        OutboundCandidateFrame::Withdraw(expected),
                        &mut packet,
                        raw_summary,
                    );
                }
            }
            YukariControlIntent::RequestPairing(expected) => {
                if let Some(entity) = self.state.entity_mut()
                    && entity.request_pairing.peek_pending_frame() == Some(expected)
                    && expected.encoded_len() <= packet.remaining()
                    && packet.write_frame(expected, summary()).is_ok()
                {
                    let taken = entity.request_pairing.take_pending_frame();
                    debug_assert_eq!(taken, Some(expected));
                }
            }
            YukariControlIntent::PairPath(expected) => {
                if let Some(client) = self.state.client_mut()
                    && client.pairing.has_pending_frame(expected)
                    && expected.encoded_len() <= packet.remaining()
                    && packet.write_frame(expected, summary()).is_ok()
                {
                    let marked = client
                        .pairing
                        .mark_frame_in_flight(expected.path_id().get());
                    debug_assert!(marked, "prechecked pending PAIR_PATH must mark in flight");
                }
            }
        }
        Supplied::Open(packet)
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, summary: Self::Summary) {
        self.state.on_control_delivered(summary);
    }

    fn lost(&mut self, _: PacketNumberSpaceKind, summary: &Self::Summary) {
        self.state.on_control_lost(*summary);
    }

    fn unfulfilled(&mut self, _: Self::Item<'_>, _: Unfulfilled) {}
}

// Keep the original control slot, packet position and summary recording.
impl<'loan, 'slot, 'packet, T, P, A, D, W, Position, Pub, Paths, K>
    WriteWith<
        Application<A, D>,
        ExtensionWriterLoan<'loan, Pub, &'slot mut YukariStateOf<T>, Paths, K>,
        FrameSourceItemsOf<'_, Part>,
        PacketForFrameSource<'packet, W, Position>,
        Supplied<W, ClassOfSource, Position>,
    > for WriteYukariControl<T, P>
where
    T: Choices,
    P: PartPosition<Part> + 'static,
    W: PacketWriting,
    SummaryOf<W>: InjectSummary<YukariControlSummary, (PartIndex<P>, In<0>)>,
    Position: PacketPosition,
{
    fn write_with(
        loan: &mut ExtensionWriterLoan<'loan, Pub, &'slot mut YukariStateOf<T>, Paths, K>,
        _: &mut Application<A, D>,
        item: FrameSourceItemsOf<'_, Part>,
        packet: PacketForFrameSource<'packet, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position> {
        Self::run(loan, item, packet)
    }
}

impl<'loan, 'slot, T, P, W, Position, Pub, Paths, K>
    DispatchBranch<
        ExtensionWriterLoan<'loan, Pub, &'slot mut YukariStateOf<T>, Paths, K>,
        FrameSourceItemsOf<'_, Part>,
        PacketForFrameSource<'_, W, Position>,
        Supplied<W, ClassOfSource, Position>,
    > for WriteYukariControl<T, P>
where
    T: Choices,
    P: PartPosition<Part> + 'static,
    W: PacketWriting,
    SummaryOf<W>: InjectSummary<YukariControlSummary, (PartIndex<P>, In<0>)>,
    Position: PacketPosition,
{
    fn run(
        loan: &mut ExtensionWriterLoan<'loan, Pub, &'slot mut YukariStateOf<T>, Paths, K>,
        item: FrameSourceItemsOf<'_, Part>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position> {
        match item {
            Sum1::V0(intent) => packet.supply::<_, (PartIndex<P>, In<0>)>(
                &mut YukariControlSource { state: *loan.slot },
                intent,
            ),
            Sum1::Next(never) => match never {},
        }
    }
}
