use super::super::{Handle, endpoint::*, only};
use super::*;
use nitori_driver::need::{Cap, Ref, Under};
use nitori_hetero::list::list;
use sakuya_connection::{
    clock::LinkIdOf,
    role::ActiveLinkPath,
    v1::{
        application_handles::{atomic_caps::PingPathCap, entry::ConnectionLoan},
        close_request::DatagramAcceptance,
        migration::rules::LinkPathMigrationOf,
    },
};
use sakuya_connection_multipath::application::{
    PathValidated, PathValidationError, ReadPathStatuses,
};
use std::{
    cell::RefCell,
    collections::BTreeSet,
    pin::pin,
    task::{Context, Poll, Waker},
};
use yukari_connection::{
    capabilities::{ObserverChanged, YukariClientCap, YukariEntityCap},
    publish_table::OutboundCandidateFrame,
};

#[derive(Default)]
struct Sample {
    slots: BTreeMap<VarInt, Candidate>,
    pairs: BTreeSet<PathId>,
    retained: Vec<PairedPath<std::time::Instant>>,
    active: BTreeSet<PathId>,
    ack: Option<std::time::Instant>,
}

// Both compositions use the same link and migration keys. Keep loans
// separate and short, with no output or application calls inside them.
macro_rules! relay {
    ($handle:ident, $choices:ty, $sample:ident, $forwarder:ident, $ping:ident) => {{
        let relay = $handle.lend_connection::<Under<DatagramAcceptance, Ref<ActiveLinkPath<LinkIdOf<$choices>>>>, (), _>(|loan| {
            let ConnectionLoan::Live(links) = loan else { return None };
            let mut relay = None;
            for (&path, active) in links.iter() {
                if let Some(link) = active.link() {
                    if path != PathId::ZERO {
                        $sample.active.insert(path);
                    } else if only(link.peer) == $forwarder {
                        relay = Some(link.clone());
                    }
                }
            }
            relay
        });
        if let Some(link) = relay {
            $sample.ack = $handle.lend_connection::<Under<DatagramAcceptance, Ref<LinkPathMigrationOf<$choices>>>, (), _>(|loan| {
                let ConnectionLoan::Live(links) = loan else { return None };
                links.get(&list![PathId::ZERO, link])?.last_new_ack_at()
            });
            if $ping {
                $handle.lend_connection::<Cap<PingPathCap<$choices, Parts>>, (), _>(|loan| {
                    if let ConnectionLoan::Live(mut guard) = loan { guard.ping(PathId::ZERO); }
                });
            }
        }
    }};
}

pub(in crate::field) async fn client(
    handle: &Handle<ClientComposition>,
    record: &RefCell<Record>,
    forwarder: SocketAddr,
    duration: Duration,
) -> Result<()> {
    observe(handle, record, duration, true, |ping| {
        let mut sample = Sample::default();
        let changed = handle.lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(
            |loan| {
                let ConnectionLoan::Live(mut guard) = loan else {
                    return None;
                };
                if let Some(table) = guard.candidates() {
                    // The local client advertises four slots, independent of peer input.
                    for index in 0..table.limit().get().get() {
                        if let Ok(index) = VarInt::new(index)
                            && let Some(slot) = table.slot(index)
                        {
                            sample.slots.insert(
                                index,
                                Candidate {
                                    generation: slot.last_generation,
                                    address: slot.entry.map(|e| e.address),
                                    evidence: Evidence::Received,
                                    withdrawn: None,
                                },
                            );
                        }
                    }
                }
                sample.retained = guard.client_paths();
                sample
                    .pairs
                    .extend(sample.retained.iter().map(PairedPath::path_id));
                Some(guard.observer_changed())
            },
        )?;
        relay!(handle, ClientChoices, sample, forwarder, ping);
        Some((sample, changed))
    })
    .await
}

pub(in crate::field) async fn entity(
    handle: &Handle<EntityComposition>,
    record: &RefCell<Record>,
    forwarder: SocketAddr,
    duration: Duration,
) -> Result<()> {
    observe(handle, record, duration, false, |ping| {
        let mut sample = Sample::default();
        let changed = handle.lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(
            |loan| {
                let ConnectionLoan::Live(mut guard) = loan else {
                    return None;
                };
                if let Some(table) = guard.publish_table() {
                    for frame in table.current_frames() {
                        let (index, generation, address) = match frame {
                            OutboundCandidateFrame::Candidate(f) => {
                                (f.index().get(), f.generation().get(), Some(f.address()))
                            }
                            OutboundCandidateFrame::Withdraw(f) => {
                                (f.index().get(), f.generation().get(), None)
                            }
                        };
                        let evidence = if table.packet_written(index, generation) {
                            Evidence::Written
                        } else {
                            Evidence::Table
                        };
                        sample.slots.insert(
                            index,
                            Candidate {
                                generation,
                                address,
                                evidence,
                                withdrawn: table.withdrawn_candidate(index),
                            },
                        );
                    }
                }
                sample.pairs.extend(guard.received_pair_ids());
                sample
                    .retained
                    .extend(sample.pairs.iter().filter_map(|&id| guard.probe_path(id)));
                Some(guard.observer_changed())
            },
        )?;
        relay!(handle, ServerChoices, sample, forwarder, ping);
        Some((sample, changed))
    })
    .await
}

fn validation(
    handle: &impl PathValidated,
    path: PathId,
) -> std::result::Result<bool, &'static str> {
    match pin!(handle.path_validated(path))
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Pending => Ok(false),
        Poll::Ready(Ok(())) => Ok(true),
        Poll::Ready(Err(error)) => Err(match error {
            PathValidationError::AddressNotValidated => "address_not_validated",
            PathValidationError::MinimumUnsupported => "minimum_unsupported",
            PathValidationError::PathAbandoned => "abandoned",
            PathValidationError::ConnectionClosed { .. } => "connection_closed",
        }),
    }
}

async fn observe(
    handle: &(impl PathValidated + ReadPathStatuses),
    record: &RefCell<Record>,
    duration: Duration,
    submitted: bool,
    mut read: impl FnMut(bool) -> Option<(Sample, ObserverChanged)>,
) -> Result<()> {
    let connected = Instant::now();
    loop {
        let ping =
            record.borrow().relay.ping.is_none_or(|last| {
                connected.elapsed().saturating_sub(last) >= Duration::from_secs(1)
            });
        // The outer wait owns the typed close reason when the tree ends.
        let Some((sample, changed)) = read(ping) else {
            return std::future::pending().await;
        };
        {
            let mut record = record.borrow_mut();
            if ping {
                record.relay.ping = Some(connected.elapsed());
            }
            record.sample(handle, sample, submitted)?;
        }
        if connected.elapsed() >= duration {
            return Ok(());
        }
        let delay = Duration::from_millis(50).min(duration.saturating_sub(connected.elapsed()));
        tokio::select! {
            _ = changed => {},
            _ = tokio::time::sleep(delay) => {},
        }
    }
}

impl Record {
    fn sample(
        &mut self,
        handle: &(impl PathValidated + ReadPathStatuses),
        sample: Sample,
        submitted: bool,
    ) -> Result<()> {
        let now = self.start.elapsed();
        self.candidates(sample.slots);
        // Four simultaneous paths plus held IDs awaiting retirement. Refuse
        // an oversized sample instead of retaining historical IDs or truncating.
        if sample.active.union(&sample.pairs).count() > 64 {
            return Err(TrialError::PathLimit);
        }
        for &id in &sample.pairs {
            self.pairing(id, submitted, now);
        }
        for path in sample.retained {
            let id = path.path_id();
            self.paths.entry(id).or_default().retained = Some(path);
        }
        // Merge the old and new handles before replay. Both sets are
        // bounded by 64. Only the current set survives this sample.
        let mut live = BTreeSet::new();
        let mut observations = Vec::new();
        for &id in sample.active.union(&sample.pairs) {
            let held = handle.path_statuses(id).is_ok();
            // A received PAIR_PATH can precede preparation. An absent
            // path has the same wait error as abandonment.
            if !held && !sample.active.contains(&id) {
                continue;
            }
            match validation(handle, id) {
                Ok(true) if held && sample.active.contains(&id) => {
                    live.insert(id);
                }
                // A held path can have completed validation without an
                // active link. Preserve that fact without treating it as live.
                Ok(true) if held => observations.push((id, Ok(()))),
                Err(reason) if reason != "connection_closed" => {
                    observations.push((id, Err(reason)))
                }
                _ => {}
            }
        }
        self.relay.held = Some(handle.path_statuses(PathId::ZERO).is_ok());
        self.relay.validated = Some(validation(handle, PathId::ZERO) == Ok(true));
        let ack = sample
            .ack
            .map(|at| at.saturating_duration_since(self.start.into_std()));
        self.replay_sample(now, ack, self.retained_snapshots(), &live);
        self.paths
            .retain(|id, _| sample.active.contains(id) || sample.pairs.contains(id));
        for (id, observation) in observations {
            let path = self.paths.entry(id).or_default();
            if path.ended || path.failure.is_some() {
                continue;
            }
            match observation {
                Ok(()) => self.validation(id, now),
                Err(reason) => self.failed(id, reason, now),
            }
        }
        Ok(())
    }
}
