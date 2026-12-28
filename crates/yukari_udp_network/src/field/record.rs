//! A trial owns its observations across all setup and transport waits.
use super::{Result, TrialError, output::Events};
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::path_id::PathId;
use std::{collections::BTreeMap, net::SocketAddr, time::Duration};
use tokio::time::Instant;
use yukari_connection::capabilities::{PairedPath, PairedPathEnd, PathAbandonment};

mod sample;
mod timeline;
pub(super) use sample::{client, entity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stage {
    Binding,
    ProviderLink,
    ProviderHandshake,
    Observation,
    ForwarderLink,
    Admission,
    Handshake,
    Traversal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Evidence {
    Table,
    Written,
    Received,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Candidate {
    generation: VarInt,
    address: Option<SocketAddr>,
    evidence: Evidence,
    withdrawn: Option<yukari_connection::publish_table::WithdrawnCandidate>,
}

#[derive(Debug, Default)]
struct Path {
    pair: Option<Duration>,
    validated: Option<Duration>,
    failure: Option<&'static str>,
    retained: Option<PairedPath<std::time::Instant>>,
    ended: bool,
    active: bool,
}

#[derive(Debug, Clone, Copy)]
struct Event {
    id: PathId,
    at: Duration,
}

#[derive(Debug, Default)]
struct Relay {
    held: Option<bool>,
    validated: Option<bool>,
    ack: Option<Duration>,
    ping: Option<Duration>,
    lost_direct: Option<Duration>,
    uncertain_loss: bool,
    fallback: Option<Duration>,
    recent: bool,
}

impl Relay {
    // Refresh present availability independently of historical fallback.
    // Replay only new evidence on the active forwarder link.
    fn update(
        &mut self,
        now: Duration,
        handshake: Duration,
        ack: Option<Duration>,
    ) -> Option<Duration> {
        let previous = self.ack;
        self.ack = ack.filter(|&at| at > handshake && at <= now);
        self.recent = self
            .ack
            .is_some_and(|at| now - at <= Duration::from_secs(3));
        self.ack
            .filter(|&at| self.available() && previous.is_none_or(|old| at > old))
    }

    fn confirms_fallback_for(
        &self,
        at: Duration,
        lost_direct: Option<Duration>,
        uncertain_loss: bool,
    ) -> bool {
        !uncertain_loss && lost_direct.is_some_and(|lost| lost < at) && self.fallback < lost_direct
    }

    #[cfg(test)]
    fn confirms_fallback(&self, at: Duration) -> bool {
        self.confirms_fallback_for(at, self.lost_direct, self.uncertain_loss)
    }

    fn available(&self) -> bool {
        self.recent && self.held == Some(true) && self.validated == Some(true)
    }
    fn fallback(&self) -> &'static str {
        if self.fallback.is_some() {
            "true"
        } else if self.lost_direct.is_some() || self.uncertain_loss || self.held.is_none() {
            "unknown"
        } else {
            "false"
        }
    }
}

#[derive(Debug)]
pub(crate) struct Record {
    start: Instant,
    pub(super) events: Events,
    pub(super) peer_completed: bool,
    pub(super) stage: Stage,
    pub(super) local: Option<SocketAddr>,
    pub(super) external: Option<SocketAddr>,
    pub(super) last_observed: Option<SocketAddr>,
    pub(super) provider_handshake: Option<Duration>,
    pub(super) handshake: Option<Duration>,
    slots: BTreeMap<VarInt, Candidate>,
    pub(super) candidates: Vec<SocketAddr>,
    paths: BTreeMap<PathId, Path>,
    submitted: Option<Event>,
    received: Option<Event>,
    validated: Option<Event>,
    paired_to_validation: Option<Duration>,
    failure: Option<(PathId, &'static str)>,
    retired: Option<PathId>,
    relay: Relay,
}

fn value<T: std::fmt::Display>(item: Option<T>) -> String {
    item.map_or_else(|| "unknown".to_owned(), |v| v.to_string())
}
fn ms(at: Option<Duration>) -> String {
    value(at.map(|d| d.as_millis()))
}

impl Record {
    #[cfg(not(test))]
    pub(crate) fn bound(&mut self, local: SocketAddr) {
        self.local = Some(local);
    }

    pub(super) fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }

    pub(crate) fn new() -> Self {
        Self {
            start: Instant::now(),
            events: Events::new(std::io::stdout()),
            peer_completed: false,
            stage: Stage::Binding,
            local: None,
            external: None,
            last_observed: None,
            provider_handshake: None,
            handshake: None,
            slots: BTreeMap::new(),
            candidates: Vec::new(),
            paths: BTreeMap::new(),
            submitted: None,
            received: None,
            validated: None,
            paired_to_validation: None,
            failure: None,
            retired: None,
            relay: Relay::default(),
        }
    }

    #[cfg(test)]
    pub(super) fn relay_available(&self) -> bool {
        self.relay.available()
    }

    #[cfg(test)]
    pub(super) fn fell_back(&self) -> bool {
        self.relay.fallback.is_some()
    }

    #[cfg(test)]
    pub(super) fn repunched(&self) -> bool {
        self.paths.iter().any(|(&id, p)| {
            p.validated.is_some()
                && p.failure.is_none()
                && self.validated.is_some_and(|first| first.id != id)
        })
    }

    pub(super) fn direct(&self) -> bool {
        self.paths.values().any(|path| path.active)
    }

    pub(super) fn connected(&mut self) {
        self.handshake = Some(self.start.elapsed());
        self.stage = Stage::Traversal;
        event!(self, "event=connected elapsed_ms={}", ms(self.handshake));
    }

    fn candidates(&mut self, slots: BTreeMap<VarInt, Candidate>) {
        for (&index, &candidate) in &slots {
            let previous = self.slots.get(&index);
            if previous == Some(&candidate) {
                continue;
            }
            if let Some(old) = candidate.withdrawn
                && previous.is_none_or(|slot| slot.withdrawn != Some(old))
            {
                event!(
                    self,
                    "event=withdrawn_candidate slot={index} generation={} address={} packet_written={} withdrawal_generation={} elapsed_ms={}",
                    old.generation,
                    old.address,
                    old.packet_written,
                    candidate.generation,
                    self.elapsed().as_millis()
                );
            }
            let address = candidate
                .address
                .or_else(|| candidate.withdrawn.map(|old| old.address));
            event!(
                self,
                "event=candidate evidence={:?} slot={index} generation={} address={} withdrawn={} udp_sent=unknown elapsed_ms={}",
                candidate.evidence,
                candidate.generation,
                value(address),
                candidate.address.is_none(),
                self.start.elapsed().as_millis()
            );
        }
        self.candidates = slots.values().filter_map(|c| c.address).collect();
        self.slots = slots;
    }

    fn pairing(&mut self, id: PathId, submitted: bool, at: Duration) {
        let path = self.paths.entry(id).or_default();
        if path.pair.is_some() {
            return;
        }
        path.pair = Some(at);
        let event = Event { id, at };
        let direction = if submitted {
            self.submitted.get_or_insert(event);
            "submitted"
        } else {
            self.received.get_or_insert(event);
            "received"
        };
        event!(
            self,
            "event=pairing direction={direction} path={id} elapsed_ms={} handshake_ms={}",
            at.as_millis(),
            ms(self.since_handshake(at))
        );
    }
    fn since_handshake(&self, at: Duration) -> Option<Duration> {
        at.checked_sub(self.handshake?)
    }
    fn validation(&mut self, id: PathId, at: Duration) {
        let path = self.paths.entry(id).or_default();
        if path.validated.is_some_and(|previous| previous <= at) {
            return;
        }
        path.validated = Some(at);
        // A single sample containing both facts cannot establish order.
        let after_pair = path.pair.filter(|&pair| pair < at).map(|pair| at - pair);
        if self.validated.is_none_or(|first| at < first.at) {
            self.validated = Some(Event { id, at });
            self.paired_to_validation = after_pair;
        }
        event!(
            self,
            "event=validated path={id} elapsed_ms={} handshake_ms={} pair_ms={}",
            at.as_millis(),
            ms(self.since_handshake(at)),
            ms(after_pair)
        );
    }

    fn failed(&mut self, id: PathId, reason: &'static str, at: Duration) {
        let path = self.paths.entry(id).or_default();
        if path.failure.is_none() {
            path.failure = Some(reason);
            path.active = false;
            self.failure = Some((id, reason));
            event!(
                self,
                "event=path_failed path={id} reason={reason} elapsed_ms={}",
                at.as_millis()
            );
        }
    }

    pub(crate) fn write_result(
        &self,
        writer: &mut impl std::io::Write,
        error: Option<&str>,
    ) -> std::io::Result<()> {
        super::output::line(writer, format_args!("{}", self.result(error)))
    }

    pub(super) fn result(&self, error: Option<&str>) -> String {
        let pair = self.submitted.or(self.received);
        let pairing = if self.submitted.is_some() {
            "submitted"
        } else if self.received.is_some() {
            "received"
        } else {
            "unknown"
        };
        let punch = if self.direct() {
            "validated"
        } else if self.validated.is_some() {
            "lost"
        } else if self.failure.is_some() {
            "failed"
        } else if error.is_some() {
            "unknown"
        } else {
            "timeout"
        };
        let direct_paths = self
            .paths
            .iter()
            .filter(|(_, path)| path.active)
            .map(|(id, _)| id.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let candidates = self
            .candidates
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let slots = self
            .slots
            .iter()
            .map(|(i, c)| {
                format!(
                    "{i}/{}/{}/{:?}",
                    c.generation,
                    c.address.map_or_else(
                        || c.withdrawn.map_or_else(
                            || "withdrawn".to_owned(),
                            |old| format!(
                                "withdrawn({},{},{})",
                                old.address, old.generation, old.packet_written
                            )
                        ),
                        |a| a.to_string()
                    ),
                    c.evidence
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "event=result status={} stage={:?} reason={} local={} external={} last_observed={} provider_ms={} connected_ms={} candidates=[{candidates}] slots=[{slots}] pairing={pairing} submitted={} received={} pairing_ms={} pairing_after_handshake_ms={} punch={punch} validated_path={} punch_ms={} punch_after_handshake_ms={} punch_after_pair_ms={} direct_paths=[{direct_paths}] failed_path={} path_failure={} retired_path={} relay_held={} relay_validated={} relay_ack_ms={} lost_direct_ms={} relay_recent={} relay={} fallback={} fallback_ms={} completion={} elapsed_ms={}",
            if error.is_some() { "error" } else { "ok" },
            self.stage,
            error.unwrap_or("none"),
            value(self.local),
            value(self.external),
            value(self.last_observed),
            ms(self.provider_handshake),
            ms(self.handshake),
            value(self.submitted.map(|e| e.id)),
            value(self.received.map(|e| e.id)),
            ms(pair.map(|e| e.at)),
            ms(pair.and_then(|e| self.since_handshake(e.at))),
            value(self.validated.map(|e| e.id)),
            ms(self.validated.map(|e| e.at)),
            ms(self.validated.and_then(|e| self.since_handshake(e.at))),
            ms(self.paired_to_validation),
            value(self.failure.map(|f| f.0)),
            value(self.failure.map(|f| f.1)),
            value(self.retired),
            value(self.relay.held),
            value(self.relay.validated),
            ms(self.relay.ack),
            ms(self.relay.lost_direct),
            self.relay.recent,
            if self.relay.available() {
                "true"
            } else {
                "unknown"
            },
            self.relay.fallback(),
            ms(self.relay.fallback),
            if error.is_some() {
                "none"
            } else if self.peer_completed {
                "peer"
            } else {
                "window"
            },
            self.start.elapsed().as_millis()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broken_pipe_only_at_final_record_is_returned_to_the_caller() {
        let mut record = Record::new();
        record.connected();
        record.events.check().unwrap();
        let (reader, mut writer) = std::io::pipe().unwrap();
        drop(reader);
        let error = record.write_result(&mut writer, None).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        let mut diagnostic = Vec::new();
        record
            .write_result(&mut diagnostic, Some("output"))
            .unwrap();
        assert!(
            String::from_utf8(diagnostic)
                .unwrap()
                .contains("status=error stage=Traversal reason=output")
        );
    }

    #[test]
    fn passive_validation_never_implies_a_pair() {
        let mut record = Record::new();
        record.handshake = Some(Duration::from_secs(100));
        let id = PathId::new(47);
        record.validation(id, Duration::from_secs(101));
        assert!(
            record
                .result(None)
                .contains("submitted=unknown received=unknown")
        );
        record.pairing(id, false, Duration::from_secs(103));
        let line = record.result(None);
        assert!(
            line.contains("received=47 pairing_ms=103000 pairing_after_handshake_ms=3000"),
            "{line}"
        );
        assert!(
            line.contains("punch_after_handshake_ms=1000 punch_after_pair_ms=unknown"),
            "{line}"
        );
    }

    #[test]
    fn validation_uses_the_pair_that_succeeded() {
        let mut record = Record::new();
        record.handshake = Some(Duration::from_secs(2));
        record.pairing(PathId::new(1), true, Duration::from_secs(3));
        record.failed(
            PathId::new(1),
            "address_not_validated",
            Duration::from_secs(4),
        );
        assert!(record.result(None).contains("punch=failed"));
        record.pairing(PathId::new(23), true, Duration::from_secs(6));
        record.validation(PathId::new(23), Duration::from_secs(7));
        let line = record.result(None);
        assert!(line.contains("validated_path=23 punch_ms=7000 punch_after_handshake_ms=5000 punch_after_pair_ms=1000"), "{line}");
        assert!(line.contains("failed_path=1 path_failure=address_not_validated"));
    }

    #[test]
    fn fallback_needs_progress_after_loss() {
        let mut relay = Relay {
            lost_direct: Some(Duration::from_secs(3)),
            held: Some(true),
            validated: Some(true),
            ..Relay::default()
        };
        let t = Duration::from_secs;
        let early = relay.update(t(3), t(1), Some(t(2))).unwrap();
        assert!(!relay.confirms_fallback(early));
        assert_eq!(relay.fallback(), "unknown");
        assert_eq!(relay.update(t(7), t(1), Some(t(2))), None);
        assert!(!relay.available());
        let later = relay.update(t(8), t(1), Some(t(8))).unwrap();
        assert!(relay.confirms_fallback(later));
        relay.fallback = Some(later);
        assert_eq!(relay.update(t(9), t(1), Some(t(8))), None);
        assert_eq!(relay.update(t(13), t(1), Some(t(8))), None);
        assert!(!relay.available());
        assert_eq!(relay.fallback(), "true");
    }
}

#[cfg(test)]
mod withdrawals {
    use super::*;
    use std::{cell::RefCell, io, rc::Rc};

    struct Capture(Rc<RefCell<Vec<u8>>>);

    impl io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn skipped_replacement_does_not_attribute_the_withdrawal_to_the_last_sample() {
        let mut record = Record::new();
        let bytes = Rc::new(RefCell::new(Vec::new()));
        record.events = Events::new(Capture(bytes.clone()));
        let received = |generation, address| {
            BTreeMap::from([(
                VarInt::ZERO,
                Candidate {
                    generation: VarInt::from_u32(generation),
                    address,
                    evidence: Evidence::Received,
                    withdrawn: None,
                },
            )])
        };
        let a = received(1, Some("192.0.2.1:443".parse().unwrap()));
        let b = received(2, Some("192.0.2.2:443".parse().unwrap()));
        let withdrawn = received(3, None);
        // The receiver saw all three states, but the sampler missed B.
        for (n, slots) in [a, b, withdrawn].into_iter().enumerate() {
            if n != 1 {
                record.candidates(slots);
            }
        }
        let events = String::from_utf8(bytes.take()).unwrap();
        let last = events.lines().last().unwrap();
        assert!(
            last.contains("generation=3 address=unknown withdrawn=true"),
            "{last}"
        );
        assert!(!last.contains("192.0.2.1"));
    }
}
