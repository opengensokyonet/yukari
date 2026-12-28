//! Recover the ordering of facts coalesced between samples.
use super::*;
use std::collections::BTreeSet;
use yukari_connection::capabilities::PairedPathSnapshot;

type Snapshot = PairedPathSnapshot<std::time::Instant>;

enum Fact {
    Validated(PathId),
    RelayAck,
    Abandoned(PathId, &'static str),
    Retired(PathId),
}

impl Fact {
    // With equal timestamps the ACK cannot prove it preceded a validation
    // or followed a loss. Count both paths as present at a handover.
    fn order(&self) -> u8 {
        match self {
            Self::Validated(_) => 0,
            Self::RelayAck => 1,
            Self::Abandoned(..) | Self::Retired(_) => 2,
        }
    }
}

struct ReplayOutcome {
    lost_direct: Option<Duration>,
    uncertain_loss: bool,
    fallback: Option<Duration>,
}

impl ReplayOutcome {
    fn new(relay: &Relay) -> Self {
        Self {
            lost_direct: relay.lost_direct,
            uncertain_loss: relay.uncertain_loss,
            fallback: None,
        }
    }

    fn confirms_fallback(&self, relay: &Relay, at: Duration) -> bool {
        relay.confirms_fallback_for(at, self.lost_direct, self.uncertain_loss)
    }
}

impl Record {
    pub(super) fn retained_snapshots(&self) -> Vec<(PathId, Snapshot)> {
        self.paths
            .iter()
            .filter_map(|(&id, path)| Some((id, path.retained.as_ref()?.snapshot())))
            .collect()
    }

    // On shutdown there is no new reading of the active forwarder link.
    pub(in crate::field) fn snapshots(&mut self) {
        let outcome = self.replay(self.retained_snapshots(), None);
        self.commit_loss(&outcome, false);
    }

    // Defer committing any newly observed direct loss or fallback until the
    // current sample has checked passive paths, which may lack retained clocks.
    fn replay(
        &mut self,
        snapshots: impl IntoIterator<Item = (PathId, Snapshot)>,
        ack: Option<Duration>,
    ) -> ReplayOutcome {
        let start = self.start.into_std();
        let elapsed = |instant: std::time::Instant| instant.saturating_duration_since(start);
        let mut facts = Vec::new();
        for (id, snapshot) in snapshots {
            if let Some(at) = snapshot.validated_at {
                facts.push((elapsed(at), Fact::Validated(id)));
            }
            if let Some(abandoned) = snapshot.abandoned {
                let (at, reason) = match abandoned {
                    PathAbandonment::Peer { at, .. } => (at, "peer_abandoned"),
                    PathAbandonment::Local { at, .. } => (at, "local_abandoned"),
                    PathAbandonment::ValidationFailed { at, .. } => (at, "validation_failed"),
                    PathAbandonment::CandidatesExhausted { at } => (at, "candidates_exhausted"),
                };
                facts.push((elapsed(at), Fact::Abandoned(id, reason)));
            }
            if let Some(PairedPathEnd::Retired { at }) = snapshot.end {
                facts.push((elapsed(at), Fact::Retired(id)));
            }
        }
        if let Some(at) = ack {
            facts.push((at, Fact::RelayAck));
        }
        facts.sort_by_key(|(at, fact)| (*at, fact.order()));
        let mut outcome = ReplayOutcome::new(&self.relay);
        for (at, fact) in facts {
            match fact {
                Fact::RelayAck => {
                    if !self.direct() && outcome.confirms_fallback(&self.relay, at) {
                        outcome.fallback = Some(at);
                    }
                }
                Fact::Validated(id) => {
                    let path = self.paths.entry(id).or_default();
                    if path.ended {
                        continue;
                    }
                    if path.validated.is_none() && path.failure.is_none() {
                        path.active = true;
                    }
                    self.validation(id, at);
                }
                Fact::Abandoned(id, reason) => {
                    let path = self.paths.entry(id).or_default();
                    if path.ended {
                        continue;
                    }
                    let was_active = path.active;
                    self.failed(id, reason, at);
                    self.note_loss(was_active, at, &mut outcome);
                }
                Fact::Retired(id) => {
                    let path = self.paths.entry(id).or_default();
                    if path.ended {
                        continue;
                    }
                    let was_active = path.active;
                    path.active = false;
                    path.ended = true;
                    path.retained = None;
                    if path.validated.is_none() {
                        self.failed(id, "retired", at);
                    }
                    self.retired = Some(id);
                    event!(
                        self,
                        "event=retired path={id} elapsed_ms={}",
                        at.as_millis()
                    );
                    self.note_loss(was_active, at, &mut outcome);
                }
            }
        }
        outcome
    }

    fn note_loss(&self, was_active: bool, at: Duration, outcome: &mut ReplayOutcome) {
        if !was_active {
            return;
        }
        if self.direct() {
            // If every remaining path was validated on this very tick,
            // we cannot tell whether there was a gap during the handover.
            if !self
                .paths
                .values()
                .any(|p| p.active && p.validated.is_some_and(|since| since < at))
            {
                outcome.uncertain_loss = true;
            }
        } else if outcome.lost_direct.is_none_or(|old| at > old) {
            outcome.lost_direct = Some(at);
            outcome.uncertain_loss = false;
        }
    }

    fn commit_loss(&mut self, outcome: &ReplayOutcome, unclocked: bool) {
        let new_loss = outcome
            .lost_direct
            .filter(|&at| self.relay.lost_direct.is_none_or(|old| at > old));
        if unclocked {
            // An unclocked passive path could already have been validated
            // before the apparent loss; mark uncertainty without committing
            // an unproven direct-loss timestamp.
            if new_loss.is_some() || outcome.uncertain_loss {
                self.relay.uncertain_loss = true;
            }
            return;
        }
        if let Some(at) = new_loss {
            self.relay.lost_direct = Some(at);
            self.relay.uncertain_loss = false;
            event!(self, "event=direct_lost elapsed_ms={}", at.as_millis());
        } else if outcome.uncertain_loss {
            self.relay.uncertain_loss = true;
        }
    }

    pub(super) fn replay_sample(
        &mut self,
        now: Duration,
        ack: Option<Duration>,
        snapshots: impl IntoIterator<Item = (PathId, Snapshot)>,
        live: &BTreeSet<PathId>,
    ) {
        let continuous = live
            .iter()
            .any(|id| self.paths.get(id).is_some_and(|path| path.active));
        let ack = self.relay.update(now, self.handshake.unwrap_or(now), ack);
        let outcome = self.replay(snapshots, ack);

        // A passive path can appear or disappear without a timestamp.
        // Reconcile the live set only after replay, never backdate a
        // sampled validation to prove an earlier gap.
        let mut unclocked = false;
        let mut disappeared = false;
        for (&id, path) in &mut self.paths {
            if path.active && !live.contains(&id) {
                path.active = false;
                disappeared = true;
            }
        }
        for &id in live {
            let path = self.paths.entry(id).or_default();
            if !path.active && !path.ended && path.failure.is_none() {
                unclocked = true;
                path.active = true;
                self.validation(id, now);
            }
        }
        self.commit_loss(&outcome, unclocked);
        if disappeared && !continuous {
            self.relay.uncertain_loss = true;
        }
        if !unclocked
            && !disappeared
            && let Some(at) = outcome.fallback
        {
            self.relay.fallback = Some(at);
            event!(self, "event=relay_fallback elapsed_ms={}", at.as_millis());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(
        start: Instant,
        validated: u64,
        lost: Option<u64>,
    ) -> PairedPathSnapshot<std::time::Instant> {
        let at = |t| start.into_std() + Duration::from_secs(t);
        PairedPathSnapshot {
            validated_at: Some(at(validated)),
            abandoned: lost.map(|t| PathAbandonment::Local {
                at: at(t),
                error: sakuya_wire_v1::transport_error::TransportErrorCode::NO_ERROR,
            }),
            end: None,
        }
    }

    // A was validated at 20 ms and lost at 100 ms. B is live at the
    // 130 ms sample. Its retained validation, when present, was at 120 ms.
    fn handover_with_log(
        ack_ms: u64,
        recovery: Recovery,
        relay_validated: bool,
    ) -> (Record, String) {
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let log = Capture::default();
        let mut record = Record::new();
        record.events = Events::new(log.clone());
        let ms = Duration::from_millis;
        record.handshake = Some(ms(10));
        record.relay.held = Some(true);
        record.relay.validated = Some(relay_validated);
        let start = record.start.into_std();
        let validated = |at| Snapshot {
            validated_at: Some(start + ms(at)),
            abandoned: None,
            end: None,
        };
        let a = PathId::new(1);
        let b = PathId::new(2);
        let c = PathId::new(3);
        let mut paths = vec![(a, validated(20))];
        let mut live = BTreeSet::from([a]);
        if matches!(recovery, Recovery::Overlapping) {
            paths.push((c, validated(30)));
            live.insert(c);
        }
        record.replay_sample(ms(80), None, paths.iter().copied(), &live);
        assert!(record.direct());

        paths[0].1.abandoned = Some(PathAbandonment::Local {
            at: start + ms(100),
            error: sakuya_wire_v1::transport_error::TransportErrorCode::NO_ERROR,
        });
        live.remove(&a);
        live.insert(b);
        match recovery {
            Recovery::Passive => {}
            Recovery::Simultaneous => paths.push((b, validated(100))),
            Recovery::Timed | Recovery::Overlapping => paths.push((b, validated(120))),
        }
        record.replay_sample(ms(130), Some(ms(ack_ms)), paths, &live);
        assert!(record.direct());
        assert_eq!(record.relay.ack, Some(ms(ack_ms)));
        let captured = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        (record, captured)
    }

    fn handover(ack_ms: u64, recovery: Recovery, relay_validated: bool) -> Record {
        handover_with_log(ack_ms, recovery, relay_validated).0
    }

    enum Recovery {
        Timed,
        Overlapping,
        Passive,
        Simultaneous,
    }

    #[test]
    fn ack_between_loss_and_recovery_proves_historical_fallback() {
        let record = handover(110, Recovery::Timed, true);
        assert_eq!(record.relay.lost_direct, Some(Duration::from_millis(100)));
        assert_eq!(record.relay.fallback, Some(Duration::from_millis(110)));
        let line = record.result(None);
        assert!(
            line.contains("punch=validated") && line.contains("fallback=true fallback_ms=110 "),
            "{line}"
        );
    }

    #[test]
    fn ack_before_loss_does_not_prove_fallback() {
        let record = handover(90, Recovery::Timed, true);
        assert_eq!(record.relay.fallback(), "unknown");
    }

    #[test]
    fn ack_after_recovery_does_not_prove_fallback() {
        let record = handover(125, Recovery::Timed, true);
        assert_eq!(record.relay.fallback(), "unknown");
    }

    #[test]
    fn ack_while_another_direct_path_survives_is_not_a_fallback() {
        let record = handover(110, Recovery::Overlapping, true);
        assert_eq!(record.relay.lost_direct, None);
        assert_eq!(record.relay.fallback(), "false");
    }

    #[test]
    fn ambiguous_order_or_unverified_relay_does_not_prove_fallback() {
        for at in [100, 120] {
            assert_eq!(
                handover(at, Recovery::Timed, true).relay.fallback(),
                "unknown"
            );
        }
        assert_eq!(
            handover(100, Recovery::Simultaneous, true).relay.fallback(),
            "unknown"
        );
        let (passive, passive_log) = handover_with_log(110, Recovery::Passive, true);
        assert_eq!(passive.relay.lost_direct, None);
        assert_eq!(passive.relay.fallback(), "unknown");
        assert!(
            !passive_log.contains("event=direct_lost")
                && !passive_log.contains("event=relay_fallback"),
            "{passive_log}"
        );
        let passive_result = passive.result(None);
        assert!(
            passive_result.contains("lost_direct_ms=unknown")
                && passive_result.contains("fallback=unknown"),
            "{passive_result}"
        );
        assert_eq!(
            handover(110, Recovery::Timed, false).relay.fallback(),
            "unknown"
        );
    }

    #[test]
    fn coalesced_loss_requires_a_later_relay_ack() {
        let mut record = Record::new();
        record.handshake = Some(Duration::ZERO);
        record.relay.held = Some(true);
        record.relay.validated = Some(true);
        let t = Duration::from_secs;
        record.replay_sample(
            t(6),
            Some(t(4)),
            [(PathId::new(1), facts(record.start, 2, Some(5)))],
            &BTreeSet::new(),
        );
        assert_eq!(record.relay.lost_direct, Some(t(5)));
        assert_eq!(record.relay.fallback(), "unknown");
        record.replay_sample(t(7), Some(t(7)), [], &BTreeSet::new());
        assert_eq!(record.relay.fallback, Some(t(7)));
    }

    #[test]
    fn earlier_validation_wins_and_an_overlapping_path_prevents_loss() {
        let mut record = Record::new();
        let t = Duration::from_secs;
        record.handshake = Some(t(1));
        let first = PathId::new(1);
        let second = PathId::new(9);
        record.pairing(first, true, t(2));
        record.pairing(second, true, t(3));
        let start = record.start;
        record.replay_sample(
            t(8),
            None,
            [
                (first, facts(start, 6, Some(7))),
                (second, facts(start, 5, None)),
            ],
            &BTreeSet::from([second]),
        );
        assert!(record.result(None).contains(
            "validated_path=9 punch_ms=5000 punch_after_handshake_ms=4000 punch_after_pair_ms=2000"
        ));
        assert_eq!(record.relay.lost_direct, None);
        let mut retired = facts(start, 5, None);
        retired.end = Some(PairedPathEnd::Retired {
            at: start.into_std() + t(9),
        });
        record.replay_sample(t(10), None, [(second, retired)], &BTreeSet::new());
        assert_eq!(record.relay.lost_direct, Some(t(9)));
    }
}
