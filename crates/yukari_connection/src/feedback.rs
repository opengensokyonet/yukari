//! Delivery and loss feedback settlement for outbound Yukari control frames.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{Capability, Contribute, DispatchRun},
    need::{At, Defer, Mut, Pos, View},
    nitori_hetero::{List, list_pat},
};
use sakuya_connection::{
    clock::InstantOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback, SummaryFeedback},
    part::PartPosition,
    v1::{
        Choices, close_request::DatagramAcceptance, driver_declarations::AdditionalRetainedFeedback,
    },
};
use sakuya_wire::parts::{Alternative, Sum1};

use crate::{
    Part,
    driver_state::YukariStateOf,
    sending::{YukariControlPending, YukariControlSummary},
};

/// Feedback contribution settling delivered and lost Yukari control frames.
pub struct ReturnYukariControl<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<FrameFeedback> for ReturnYukariControl<T, P>
where
    T: Choices,
{
    type Needs = List![
        Mut<YukariStateOf<T>>,
        At<DatagramAcceptance, Defer<YukariControlPending>>,
    ];
}

impl<T, P, A> DispatchRun<FrameFeedback, SummaryFeedback<'_, Sum1<YukariControlSummary>>, A, ()>
    for ReturnYukariControl<T, P>
where
    T: Choices,
{
    fn dispatch_run<I: Pos>(
        list_pat![state, pending]: View<'_, Self::Needs, I>,
        feedback: SummaryFeedback<'_, Sum1<YukariControlSummary>>,
        _: A,
    ) {
        match feedback {
            SummaryFeedback::Delivered(summary) => {
                state.on_control_delivered(summary.extract());
            }
            SummaryFeedback::Lost(Sum1::V0(summary)) => {
                if state.on_control_lost(*summary) {
                    pending.defer();
                }
            }
            SummaryFeedback::Lost(Sum1::Next(never)) => match *never {},
        }
    }
}

/// Retained-journal loss feedback capability for Yukari control frames.
pub struct RetainedYukariControl<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P: 'static> Capability for RetainedYukariControl<T, P>
where
    T: Choices,
{
    type Needs = List![
        Mut<YukariStateOf<T>>,
        At<DatagramAcceptance, Defer<YukariControlPending>>,
    ];
    type Object<'a, I: Pos> = View<'a, Self::Needs, I>;

    fn assemble<'a, I: Pos>(fields: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        fields
    }
}

impl<T, P> AdditionalRetainedFeedback<T, P> for RetainedYukariControl<T, P>
where
    T: Choices,
    P: PartPosition<Part>
        + FeedbackSummariesOf<
            FeedbackSummaries<InstantOf<T>>: Alternative<
                Sum1<YukariControlSummary>,
                <P as PartPosition<Part>>::Index,
            >,
        > + 'static,
{
    fn report<I: Pos>(
        list_pat![state, pending]: &mut Self::Object<'_, I>,
        summary: &FeedbackSummaryOf<T, P>,
    ) {
        let Some(Sum1::V0(summary)) =
            Alternative::<_, <P as PartPosition<Part>>::Index>::get(summary)
        else {
            return;
        };
        if state.on_control_lost(*summary) {
            pending.defer();
        }
    }
}
