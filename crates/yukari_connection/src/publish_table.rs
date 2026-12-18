//! Entity-side candidate publish table and per-slot latest-generation
//! retransmission tracking.

use core::net::SocketAddr;
use std::collections::{BTreeMap, BTreeSet};

use sakuya_var_int::{VarInt, VarIntField};
use snafu::{ResultExt, Snafu};
use yukari_address::published::CandidateKind;
use yukari_wire::frame::candidate_address::CandidateAddressFrame;
use yukari_wire::frame::withdraw_candidate_address::WithdrawCandidateAddressFrame;
use yukari_wire::reachability::Reachability;
use yukari_wire::transport_parameter::MaxCandidateAddresses;

use crate::candidate_table::SlotIndexOutOfRangeError;

/// Maps [`CandidateKind`] from `yukari_address` to wire [`Reachability`].
pub const fn reachability_from_candidate_kind(kind: CandidateKind) -> Reachability {
    match kind {
        CandidateKind::Relay => Reachability::Relay,
        CandidateKind::Open => Reachability::Open,
        CandidateKind::Punch => Reachability::Punch,
    }
}

/// An entity candidate address along with optional local socket metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedCandidate<Local = SocketAddr> {
    /// Advertised candidate socket address.
    pub address: SocketAddr,
    /// Local socket endpoint associated with this candidate, used for active
    /// probing on `Punch` candidates when present.
    pub local: Option<Local>,
    /// Reachability class advertised to the client.
    pub reachability: Reachability,
}

/// Outbound Yukari candidate management frame produced by [`PublishTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutboundCandidateFrame {
    /// Advertises or updates a candidate slot (`CANDIDATE_ADDRESS`).
    Candidate(CandidateAddressFrame),
    /// Withdraws a candidate slot (`WITHDRAW_CANDIDATE_ADDRESS`).
    Withdraw(WithdrawCandidateAddressFrame),
}

/// Failures when mutating a [`PublishTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(publish_slot_error), visibility(pub(crate)))]
pub enum PublishSlotError {
    /// Slot index exceeded the peer's `max_candidate_addresses` limit.
    #[snafu(display("publish slot index is out of range"))]
    IndexOutOfRange {
        /// Underlying slot index bounds error.
        source: SlotIndexOutOfRangeError,
    },
    /// Monotonic generation counter reached `VarInt::MAX`.
    #[snafu(display("publish table generation counter exhausted"))]
    GenerationExhausted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotTransmission {
    Synced,
    PendingSend,
    InFlight { generation: VarInt },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PublishedSlot<Local> {
    generation: VarInt,
    candidate: Option<PublishedCandidate<Local>>,
    transmission: SlotTransmission,
}

/// Entity-side sparse table tracking published candidate slots and per-slot
/// latest-generation transmission state.
///
/// Only the newest generation per slot is ever queued or retransmitted; loss of
/// a superseded generation is ignored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishTable<Local = SocketAddr> {
    peer_limit: MaxCandidateAddresses,
    next_generation: u64,
    slots: BTreeMap<u64, PublishedSlot<Local>>,
}

impl<Local> PublishTable<Local> {
    /// Creates an empty publish table bounded by the peer's `peer_limit`.
    pub fn new(peer_limit: MaxCandidateAddresses) -> Self {
        Self {
            peer_limit,
            next_generation: 1,
            slots: BTreeMap::new(),
        }
    }

    #[cfg(test)]
    fn set_next_generation_for_test(&mut self, next: u64) {
        self.next_generation = next;
    }

    /// Returns the peer's advertised candidate slot limit.
    pub const fn peer_limit(&self) -> MaxCandidateAddresses {
        self.peer_limit
    }

    fn check_index(&self, index: VarInt) -> Result<u64, PublishSlotError> {
        SlotIndexOutOfRangeError::check_index(index, self.peer_limit)
            .context(publish_slot_error::IndexOutOfRangeSnafu)
    }

    fn ensure_generations_available(&self, count: usize) -> Result<(), PublishSlotError> {
        if count == 0 {
            return Ok(());
        }
        let count_u64 = u64::try_from(count).map_err(|_| PublishSlotError::GenerationExhausted)?;
        let last_gen = self
            .next_generation
            .checked_add(count_u64 - 1)
            .ok_or(PublishSlotError::GenerationExhausted)?;
        VarInt::new(last_gen).map_err(|_| PublishSlotError::GenerationExhausted)?;
        Ok(())
    }

    fn allocate_generation(&mut self) -> Result<VarInt, PublishSlotError> {
        let generation =
            VarInt::new(self.next_generation).map_err(|_| PublishSlotError::GenerationExhausted)?;
        self.next_generation = self.next_generation.saturating_add(1);
        Ok(generation)
    }

    /// Sets slot `index` to `candidate`.
    ///
    /// If the slot already holds the same wire `(address, reachability)`, only
    /// local metadata is updated without allocating a new generation or queuing
    /// a frame. Otherwise a new generation is allocated and the slot transitions
    /// to pending send, superseding any in-flight older generation.
    ///
    /// # Errors
    ///
    /// Returns [`PublishSlotError`] if `index >= peer_limit` or the generation
    /// counter is exhausted.
    pub fn set_slot(
        &mut self,
        index: VarInt,
        candidate: PublishedCandidate<Local>,
    ) -> Result<(), PublishSlotError> {
        let idx = self.check_index(index)?;
        if let Some(existing) = self.slots.get_mut(&idx)
            && let Some(prev) = &existing.candidate
            && prev.address == candidate.address
            && prev.reachability == candidate.reachability
        {
            existing.candidate = Some(candidate);
            return Ok(());
        }
        let generation = self.allocate_generation()?;
        self.slots.insert(
            idx,
            PublishedSlot {
                generation,
                candidate: Some(candidate),
                transmission: SlotTransmission::PendingSend,
            },
        );
        Ok(())
    }

    /// Withdraws slot `index`.
    ///
    /// If the slot is already empty, no generation is allocated and no frame is
    /// queued.
    ///
    /// # Errors
    ///
    /// Returns [`PublishSlotError`] if `index >= peer_limit` or the generation
    /// counter is exhausted.
    pub fn withdraw_slot(&mut self, index: VarInt) -> Result<(), PublishSlotError> {
        let idx = self.check_index(index)?;
        let Some(existing) = self.slots.get(&idx) else {
            return Ok(());
        };
        if existing.candidate.is_none() {
            return Ok(());
        }
        let generation = self.allocate_generation()?;
        self.slots.insert(
            idx,
            PublishedSlot {
                generation,
                candidate: None,
                transmission: SlotTransmission::PendingSend,
            },
        );
        Ok(())
    }

    /// Synchronizes the publish table toward `desired` by computing a minimal
    /// diff.
    ///
    /// - Existing active addresses that remain in `desired` keep their slots.
    /// - If deduplicated `desired` exceeds `peer_limit`, entries are truncated
    ///   keeping `Relay` > `Open` > `Punch` priority (preferring already
    ///   published entries on ties).
    /// - Disappeared addresses are explicitly withdrawn.
    /// - New addresses reuse empty slots before claiming higher slot indices.
    ///
    /// # Errors
    ///
    /// Returns [`PublishSlotError::GenerationExhausted`] if the monotonic
    /// generation counter reaches `VarInt::MAX`.
    pub fn sync_desired(
        &mut self,
        desired: &[PublishedCandidate<Local>],
    ) -> Result<(), PublishSlotError>
    where
        Local: Clone + PartialEq,
    {
        // Deduplicate by SocketAddr keeping best Reachability (Relay < Open < Punch).
        let mut deduped: Vec<PublishedCandidate<Local>> = Vec::new();
        let mut addr_index: BTreeMap<SocketAddr, usize> = BTreeMap::new();
        for item in desired {
            if let Some(&pos) = addr_index.get(&item.address) {
                if item.reachability < deduped[pos].reachability {
                    deduped[pos] = item.clone();
                }
            } else {
                addr_index.insert(item.address, deduped.len());
                deduped.push(item.clone());
            }
        }

        let limit = usize::try_from(self.peer_limit.get().get()).unwrap_or(usize::MAX);
        if deduped.len() > limit {
            let currently_published: BTreeSet<SocketAddr> = self
                .slots
                .values()
                .filter_map(|slot| slot.candidate.as_ref().map(|c| c.address))
                .collect();
            let mut indexed: Vec<(usize, PublishedCandidate<Local>)> =
                deduped.into_iter().enumerate().collect();
            indexed.sort_by_key(|(order, item)| {
                (
                    item.reachability,
                    !currently_published.contains(&item.address),
                    *order,
                )
            });
            indexed.truncate(limit);
            deduped = indexed.into_iter().map(|(_, item)| item).collect();
        }

        let mut desired_by_addr: BTreeMap<SocketAddr, PublishedCandidate<Local>> = BTreeMap::new();
        for item in deduped {
            desired_by_addr.insert(item.address, item);
        }

        // First pass: keep unchanged addresses in their existing slots; collect
        // slots to update and slots to withdraw.
        let existing_indices: Vec<u64> = self.slots.keys().copied().collect();
        let mut to_update: Vec<(u64, PublishedCandidate<Local>)> = Vec::new();
        let mut to_withdraw: Vec<u64> = Vec::new();

        for idx in existing_indices {
            let Some(current) = self.slots.get(&idx).and_then(|s| s.candidate.as_ref()) else {
                continue;
            };
            if let Some(target_item) = desired_by_addr.remove(&current.address) {
                if current != &target_item {
                    to_update.push((idx, target_item));
                }
            } else {
                to_withdraw.push(idx);
            }
        }

        let new_candidates: Vec<PublishedCandidate<Local>> =
            desired_by_addr.into_values().collect();
        let gens_for_updates = to_update
            .iter()
            .filter(|(idx, target)| {
                self.slots
                    .get(idx)
                    .and_then(|s| s.candidate.as_ref())
                    .is_some_and(|cur| cur.reachability != target.reachability)
            })
            .count();
        let needed_gens =
            gens_for_updates.saturating_add(to_withdraw.len().max(new_candidates.len()));
        self.ensure_generations_available(needed_gens)?;

        for (idx, candidate) in to_update {
            // invariant: `idx` came from an existing slot checked against `peer_limit <= VarInt::MAX`.
            let index = VarInt::new(idx).expect("existing slot index fits VarInt");
            self.set_slot(index, candidate)?;
        }

        // Pair withdrawn slots directly with new candidates (1 generation per slot),
        // then withdraw leftover slots, then place leftover new candidates into
        // empty slots or lowest unused indices.
        let paired = to_withdraw.len().min(new_candidates.len());
        let mut withdraw_iter = to_withdraw.into_iter();
        let mut new_iter = new_candidates.into_iter();

        for (idx, candidate) in (&mut withdraw_iter).take(paired).zip(&mut new_iter) {
            // invariant: `idx` came from an existing slot checked against `peer_limit <= VarInt::MAX`.
            let index = VarInt::new(idx).expect("existing slot index fits VarInt");
            self.set_slot(index, candidate)?;
        }

        for idx in withdraw_iter {
            // invariant: `idx` came from an existing slot checked against `peer_limit <= VarInt::MAX`.
            let index = VarInt::new(idx).expect("existing slot index fits VarInt");
            self.withdraw_slot(index)?;
        }

        let empty_slots: Vec<u64> = self
            .slots
            .iter()
            .filter_map(|(&idx, slot)| slot.candidate.is_none().then_some(idx))
            .collect();
        let mut empty_iter = empty_slots.into_iter();
        let mut next_unused: u64 = 0;

        for candidate in new_iter {
            let target_idx = if let Some(reused) = empty_iter.next() {
                reused
            } else {
                while self.slots.contains_key(&next_unused) {
                    next_unused = next_unused.saturating_add(1);
                }
                let allocated = next_unused;
                next_unused = next_unused.saturating_add(1);
                allocated
            };
            // invariant: deduplicated `desired` was truncated to `peer_limit <= VarInt::MAX`,
            // so `target_idx < peer_limit <= VarInt::MAX`.
            let index = VarInt::new(target_idx).expect("allocated slot index fits VarInt");
            self.set_slot(index, candidate)?;
        }

        Ok(())
    }

    fn build_pending_frame(
        idx: u64,
        slot: &PublishedSlot<Local>,
    ) -> Option<OutboundCandidateFrame> {
        // invariant: `idx` was checked against `peer_limit` (`<= VarInt::MAX`).
        let index_var = VarInt::new(idx).ok()?;
        let index_field = VarIntField::shortest(index_var);
        let gen_field = VarIntField::shortest(slot.generation);
        Some(match &slot.candidate {
            Some(candidate) => OutboundCandidateFrame::Candidate(CandidateAddressFrame::new(
                candidate.reachability,
                index_field,
                gen_field,
                candidate.address,
            )),
            None => OutboundCandidateFrame::Withdraw(WithdrawCandidateAddressFrame::new(
                index_field,
                gen_field,
            )),
        })
    }

    /// Peeks at the lowest-index pending candidate or withdraw frame without
    /// advancing its state to in flight.
    pub fn peek_pending_frame(&self) -> Option<OutboundCandidateFrame> {
        let (&idx, slot) = self
            .slots
            .iter()
            .find(|(_, slot)| slot.transmission == SlotTransmission::PendingSend)?;
        Self::build_pending_frame(idx, slot)
    }

    /// Takes the lowest-index pending candidate or withdraw frame and marks
    /// that slot in flight at its current generation.
    pub fn take_pending_frame(&mut self) -> Option<OutboundCandidateFrame> {
        let (&idx, slot) = self
            .slots
            .iter_mut()
            .find(|(_, slot)| slot.transmission == SlotTransmission::PendingSend)?;
        let frame = Self::build_pending_frame(idx, slot)?;
        slot.transmission = SlotTransmission::InFlight {
            generation: slot.generation,
        };
        Some(frame)
    }

    /// Marks `(index, generation)` acknowledged if it is still the active
    /// in-flight generation for that slot. Stale ACKs are ignored.
    pub fn on_frame_acked(&mut self, index: VarInt, generation: VarInt) {
        let Some(slot) = self.slots.get_mut(&index.get()) else {
            return;
        };
        if matches!(
            slot.transmission,
            SlotTransmission::InFlight { generation: g } if g == generation && slot.generation == generation
        ) {
            slot.transmission = SlotTransmission::Synced;
        }
    }

    /// Re-queues `(index, generation)` for transmission only if it is still the
    /// active in-flight generation for that slot. Superseded generations are
    /// never retransmitted.
    pub fn on_frame_lost(&mut self, index: VarInt, generation: VarInt) {
        let Some(slot) = self.slots.get_mut(&index.get()) else {
            return;
        };
        if matches!(
            slot.transmission,
            SlotTransmission::InFlight { generation: g } if g == generation && slot.generation == generation
        ) {
            slot.transmission = SlotTransmission::PendingSend;
        }
    }

    /// Looks up an active (non-withdrawn) published candidate matching `address`.
    ///
    /// If multiple slots currently advertise `address`, returns the entry with
    /// the best reachability (`Relay < Open < Punch`).
    pub fn lookup_current(&self, address: SocketAddr) -> Option<&PublishedCandidate<Local>> {
        let mut best: Option<&PublishedCandidate<Local>> = None;
        for slot in self.slots.values() {
            let Some(candidate) = slot.candidate.as_ref() else {
                continue;
            };
            if candidate.address == address {
                match best {
                    None => best = Some(candidate),
                    Some(prev) if candidate.reachability < prev.reachability => {
                        best = Some(candidate);
                    }
                    Some(_) => {}
                }
            }
        }
        best
    }

    /// Returns `true` if at least one slot has an unsent frame pending.
    pub fn has_pending_frames(&self) -> bool {
        self.slots
            .values()
            .any(|slot| slot.transmission == SlotTransmission::PendingSend)
    }

    /// Number of currently active (non-withdrawn) slots.
    pub fn active_count(&self) -> usize {
        self.slots
            .values()
            .filter(|slot| slot.candidate.is_some())
            .count()
    }
}

#[cfg(test)]
mod tests {
    use core::net::SocketAddr;

    use super::{
        OutboundCandidateFrame, PublishSlotError, PublishTable, PublishedCandidate,
        reachability_from_candidate_kind,
    };
    use crate::candidate_table::SlotIndexOutOfRangeError;
    use sakuya_var_int::VarInt;
    use yukari_address::published::CandidateKind;
    use yukari_wire::reachability::Reachability;
    use yukari_wire::transport_parameter::MaxCandidateAddresses;

    fn limit(n: u64) -> MaxCandidateAddresses {
        MaxCandidateAddresses::new(VarInt::new(n).unwrap()).unwrap()
    }

    fn cand(addr: &str, reachability: Reachability, local: Option<&str>) -> PublishedCandidate {
        PublishedCandidate {
            address: addr.parse().unwrap(),
            local: local.map(|s| s.parse().unwrap()),
            reachability,
        }
    }

    #[test]
    fn candidate_kind_conversion_matches() {
        assert_eq!(
            reachability_from_candidate_kind(CandidateKind::Relay),
            Reachability::Relay
        );
        assert_eq!(
            reachability_from_candidate_kind(CandidateKind::Open),
            Reachability::Open
        );
        assert_eq!(
            reachability_from_candidate_kind(CandidateKind::Punch),
            Reachability::Punch
        );
    }

    #[test]
    fn sparse_max_limit_and_bounds_check() {
        let mut small = PublishTable::<SocketAddr>::new(limit(2));
        assert_eq!(
            small.set_slot(
                VarInt::from(2u8),
                cand("1.1.1.1:443", Reachability::Open, None)
            ),
            Err(PublishSlotError::IndexOutOfRange {
                source: SlotIndexOutOfRangeError::new(VarInt::from(2u8), limit(2)).unwrap(),
            })
        );
        assert_eq!(
            small.withdraw_slot(VarInt::from(2u8)),
            Err(PublishSlotError::IndexOutOfRange {
                source: SlotIndexOutOfRangeError::new(VarInt::from(2u8), limit(2)).unwrap(),
            })
        );
        assert!(SlotIndexOutOfRangeError::new(VarInt::from(1u8), limit(2)).is_none());

        let mut huge =
            PublishTable::<SocketAddr>::new(MaxCandidateAddresses::new(VarInt::MAX).unwrap());
        let high = VarInt::new(VarInt::MAX.get() - 1).unwrap();
        huge.set_slot(high, cand("1.1.1.1:443", Reachability::Open, None))
            .unwrap();
        assert_eq!(huge.active_count(), 1);
        assert!(
            huge.lookup_current("1.1.1.1:443".parse().unwrap())
                .is_some()
        );
    }

    #[test]
    fn only_latest_generation_is_retransmitted_and_acked() {
        let mut table = PublishTable::<SocketAddr>::new(limit(4));
        table
            .set_slot(
                VarInt::ZERO,
                cand(
                    "93.184.216.34:443",
                    Reachability::Punch,
                    Some("10.0.0.1:5000"),
                ),
            )
            .unwrap();

        let peeked = table.peek_pending_frame().unwrap();
        let first = match table.take_pending_frame().unwrap() {
            OutboundCandidateFrame::Candidate(f) => f,
            OutboundCandidateFrame::Withdraw(_) => panic!("expected candidate frame"),
        };
        assert_eq!(peeked, OutboundCandidateFrame::Candidate(first));
        assert_eq!(table.peek_pending_frame(), None);
        assert_eq!(first.generation().get(), VarInt::from(1u8));
        assert!(!table.has_pending_frames());

        // Supersede slot 0 while generation 1 is in flight.
        table
            .set_slot(
                VarInt::ZERO,
                cand("93.184.216.35:443", Reachability::Open, None),
            )
            .unwrap();
        assert!(table.has_pending_frames());

        // Old generation 1 loss or ACK must NOT touch generation 2 pending state.
        table.on_frame_lost(VarInt::ZERO, VarInt::from(1u8));
        table.on_frame_acked(VarInt::ZERO, VarInt::from(1u8));
        let second = match table.take_pending_frame().unwrap() {
            OutboundCandidateFrame::Candidate(f) => f,
            OutboundCandidateFrame::Withdraw(_) => panic!("expected candidate frame"),
        };
        assert_eq!(second.generation().get(), VarInt::from(2u8));
        assert_eq!(
            second.address(),
            "93.184.216.35:443".parse::<SocketAddr>().unwrap()
        );

        // Stale ACK for gen 1 while gen 2 is in flight must not clear gen 2.
        table.on_frame_acked(VarInt::ZERO, VarInt::from(1u8));
        table.on_frame_lost(VarInt::ZERO, VarInt::from(2u8));
        assert!(table.has_pending_frames());
        let resent = match table.take_pending_frame().unwrap() {
            OutboundCandidateFrame::Candidate(f) => f,
            OutboundCandidateFrame::Withdraw(_) => panic!("expected candidate frame"),
        };
        assert_eq!(resent.generation().get(), VarInt::from(2u8));

        // Withdraw supersedes in-flight gen 2; loss of gen 2 does not resend gen 2.
        table.withdraw_slot(VarInt::ZERO).unwrap();
        table.on_frame_lost(VarInt::ZERO, VarInt::from(2u8));
        let withdraw = match table.take_pending_frame().unwrap() {
            OutboundCandidateFrame::Withdraw(w) => w,
            OutboundCandidateFrame::Candidate(_) => panic!("expected withdraw frame"),
        };
        assert_eq!(withdraw.generation().get(), VarInt::from(3u8));
        table.on_frame_acked(VarInt::ZERO, VarInt::from(3u8));
        assert!(!table.has_pending_frames());
        assert_eq!(table.active_count(), 0);
        assert!(
            table
                .lookup_current("93.184.216.35:443".parse().unwrap())
                .is_none()
        );
    }

    #[test]
    fn sync_desired_preserves_slots_reuses_empty_and_truncates_by_priority() {
        let mut table = PublishTable::<SocketAddr>::new(limit(2));
        let relay = cand("1.1.1.1:443", Reachability::Relay, None);
        let open = cand("8.8.8.8:443", Reachability::Open, None);
        let punch = cand("9.9.9.9:5000", Reachability::Punch, Some("10.0.0.1:5000"));

        // Truncate 3 desired down to 2, keeping Relay and Open over Punch.
        table
            .sync_desired(&[punch.clone(), open.clone(), relay.clone()])
            .unwrap();
        assert_eq!(table.active_count(), 2);
        assert!(table.lookup_current(relay.address).is_some());
        assert!(table.lookup_current(open.address).is_some());
        assert!(table.lookup_current(punch.address).is_none());

        // Drain and ACK initial frames.
        while let Some(frame) = table.take_pending_frame() {
            match frame {
                OutboundCandidateFrame::Candidate(f) => {
                    table.on_frame_acked(f.index().get(), f.generation().get());
                }
                OutboundCandidateFrame::Withdraw(w) => {
                    table.on_frame_acked(w.index().get(), w.generation().get());
                }
            }
        }
        assert!(!table.has_pending_frames());

        // Identify which slot held `open` vs `relay`.
        let open_is_slot0 = table.lookup_current(open.address).is_some();
        assert!(open_is_slot0);

        // Remove `open`, keep `relay`, add `punch`: `relay` stays untouched in its
        // slot, `open`'s slot is overwritten/reused after withdrawal.
        table.sync_desired(&[relay.clone(), punch.clone()]).unwrap();
        assert_eq!(table.active_count(), 2);
        assert!(table.lookup_current(relay.address).is_some());
        assert!(table.lookup_current(punch.address).is_some());
        assert!(table.lookup_current(open.address).is_none());

        // Only the changed slot should produce pending frames; `relay`'s slot was untouched.
        // Because withdrawn `open` was paired directly with `punch`, the slot's
        // generation incremented only once (gen 1 = relay, gen 2 = open, gen 3 = punch).
        let mut pending = Vec::new();
        while let Some(frame) = table.take_pending_frame() {
            pending.push(frame);
        }
        assert_eq!(pending.len(), 1);
        match pending[0] {
            OutboundCandidateFrame::Candidate(f) => {
                assert_eq!(f.address(), punch.address);
                assert_eq!(f.generation().get(), VarInt::from(3u8));
            }
            OutboundCandidateFrame::Withdraw(_) => panic!("expected slot reuse candidate"),
        }
    }

    #[test]
    fn sync_desired_explicitly_withdraws_disappeared_addresses() {
        let mut table = PublishTable::<SocketAddr>::new(limit(4));
        let a = cand("1.1.1.1:443", Reachability::Open, None);
        let b = cand("8.8.8.8:443", Reachability::Punch, None);
        table.sync_desired(&[a.clone(), b]).unwrap();
        while table.take_pending_frame().is_some() {}

        table.sync_desired(core::slice::from_ref(&a)).unwrap();
        assert_eq!(table.active_count(), 1);
        let frame = table.take_pending_frame().unwrap();
        assert!(matches!(frame, OutboundCandidateFrame::Withdraw(_)));
        assert!(!table.has_pending_frames());

        // Reusing an explicitly emptied slot before claiming a higher unused index.
        table
            .sync_desired(&[a, cand("9.9.9.9:5000", Reachability::Punch, None)])
            .unwrap();
        let frame = table.take_pending_frame().unwrap();
        match frame {
            OutboundCandidateFrame::Candidate(f) => {
                assert_eq!(f.index().get(), VarInt::from(1u8));
            }
            OutboundCandidateFrame::Withdraw(_) => panic!("expected candidate frame"),
        }
    }

    #[test]
    fn generation_exhausted_returns_error_and_sync_desired_is_atomic() {
        let mut table = PublishTable::<SocketAddr>::new(limit(4));
        let a = cand("1.1.1.1:443", Reachability::Open, None);
        let b = cand("8.8.8.8:443", Reachability::Open, None);
        table.sync_desired(&[a.clone(), b.clone()]).unwrap();
        while table.take_pending_frame().is_some() {}

        // With 1 generation remaining (VarInt::MAX), syncing 2 changes must fail
        // upfront without leaving a half-updated table.
        table.set_next_generation_for_test(VarInt::MAX.get());
        let c = cand("9.9.9.9:5000", Reachability::Punch, None);
        let d = cand("4.4.4.4:5000", Reachability::Punch, None);
        assert_eq!(
            table.sync_desired(&[c, d]),
            Err(PublishSlotError::GenerationExhausted)
        );
        assert_eq!(table.active_count(), 2);
        assert!(table.lookup_current(a.address).is_some());
        assert!(table.lookup_current(b.address).is_some());
        assert!(!table.has_pending_frames());

        table.set_next_generation_for_test(VarInt::MAX.get().saturating_add(1));
        assert_eq!(
            table.set_slot(VarInt::ZERO, cand("2.2.2.2:443", Reachability::Open, None)),
            Err(PublishSlotError::GenerationExhausted)
        );
    }
}
