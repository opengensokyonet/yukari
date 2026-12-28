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

/// The wire carries neither IPv6 flow information nor a local scope ID.
pub(crate) fn wire_address(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip(), address.port())
}

/// Maps [`CandidateKind`] from `yukari_address` to wire [`Reachability`].
pub const fn reachability_from_candidate_kind(kind: CandidateKind) -> Reachability {
    match kind {
        CandidateKind::Relay => Reachability::Relay,
        CandidateKind::Open => Reachability::Open,
        CandidateKind::Punch => Reachability::Punch,
    }
}

/// An entity candidate address and its advertised reachability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedCandidate {
    /// Advertised candidate socket address.
    pub address: SocketAddr,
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
enum SlotContent {
    Published(PublishedCandidate),
    Withdrawn(WithdrawnCandidate),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PublishedSlot {
    content: SlotContent,
    generation: VarInt,
    transmission: SlotTransmission,
    packet_written: bool,
}

impl PublishedSlot {
    fn candidate(&self) -> Option<&PublishedCandidate> {
        match &self.content {
            SlotContent::Published(candidate) => Some(candidate),
            SlotContent::Withdrawn(_) => None,
        }
    }
}

/// The candidate immediately preceding a withdrawal in one slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WithdrawnCandidate {
    /// The former candidate address.
    pub address: SocketAddr,
    /// Generation of the advertisement, before the withdrawal.
    pub generation: VarInt,
    /// Whether the frame source wrote the advertisement into a packet.
    pub packet_written: bool,
}

/// Entity-side sparse table tracking published candidate slots and per-slot
/// latest-generation transmission state.
///
/// Only the newest generation per slot is ever queued or retransmitted; loss of
/// a superseded generation is ignored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishTable {
    peer_limit: MaxCandidateAddresses,
    next_generation: u64,
    slots: BTreeMap<u64, PublishedSlot>,
}

struct PublishDiff {
    updates: Vec<(VarInt, PublishedCandidate)>,
    withdrawals: Vec<VarInt>,
    empty: Vec<VarInt>,
    additions: BTreeMap<SocketAddr, PublishedCandidate>,
}

impl PublishTable {
    /// Creates an empty publish table bounded by the peer's `peer_limit`.
    pub fn new(peer_limit: MaxCandidateAddresses) -> Self {
        Self {
            peer_limit,
            next_generation: 1,
            slots: BTreeMap::new(),
        }
    }

    /// Changes only when the published content changes, including withdrawal.
    pub(crate) fn revision(&self) -> u64 {
        self.next_generation
    }

    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn set_next_generation_for_test(&mut self, next: u64) {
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
    /// An unchanged candidate keeps its generation without queuing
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
        mut candidate: PublishedCandidate,
    ) -> Result<(), PublishSlotError> {
        let idx = self.check_index(index)?;
        candidate.address = wire_address(candidate.address);
        if self.slots.get(&idx).and_then(PublishedSlot::candidate) == Some(&candidate) {
            return Ok(());
        }
        let generation = self.allocate_generation()?;
        self.slots.insert(
            idx,
            PublishedSlot {
                generation,
                content: SlotContent::Published(candidate),
                transmission: SlotTransmission::PendingSend,
                packet_written: false,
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
        let Some(candidate) = existing.candidate() else {
            return Ok(());
        };
        // Keep one predecessor only while the withdrawal occupies this slot.
        // Fixed cost per slot is size_of::<SlotContent>() bytes.
        let withdrawn = WithdrawnCandidate {
            address: candidate.address,
            generation: existing.generation,
            packet_written: existing.packet_written,
        };
        let generation = self.allocate_generation()?;
        self.slots.insert(
            idx,
            PublishedSlot {
                generation,
                content: SlotContent::Withdrawn(withdrawn),
                transmission: SlotTransmission::PendingSend,
                packet_written: false,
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
    pub fn sync_desired(&mut self, desired: &[PublishedCandidate]) -> Result<(), PublishSlotError> {
        let targets = self.select_targets(desired);
        let diff = self.compare_slots(targets);
        self.apply_diff(diff)
    }

    fn select_targets(
        &self,
        desired: &[PublishedCandidate],
    ) -> BTreeMap<SocketAddr, PublishedCandidate> {
        // Deduplicate by IP and port keeping best Reachability (Relay < Open < Punch).
        let mut deduped: Vec<PublishedCandidate> = Vec::new();
        let mut addr_index: BTreeMap<SocketAddr, usize> = BTreeMap::new();
        for mut item in desired.iter().cloned() {
            item.address = wire_address(item.address);
            if let Some(&pos) = addr_index.get(&item.address) {
                if item.reachability < deduped[pos].reachability {
                    deduped[pos] = item;
                }
            } else {
                addr_index.insert(item.address, deduped.len());
                deduped.push(item);
            }
        }

        let limit = usize::try_from(self.peer_limit.get().get()).unwrap_or(usize::MAX);
        if deduped.len() > limit {
            let currently_published: BTreeSet<SocketAddr> = self
                .slots
                .values()
                .filter_map(|slot| slot.candidate().map(|c| c.address))
                .collect();
            // Stable sorting keeps input order as the final tie breaker.
            deduped.sort_by_key(|item| {
                (
                    item.reachability,
                    !currently_published.contains(&item.address),
                )
            });
            deduped.truncate(limit);
        }

        deduped
            .into_iter()
            .map(|item| (item.address, item))
            .collect()
    }

    fn compare_slots(&self, mut targets: BTreeMap<SocketAddr, PublishedCandidate>) -> PublishDiff {
        let mut updates = Vec::new();
        let mut withdrawals = Vec::new();
        let mut empty = Vec::new();
        for (&idx, slot) in &self.slots {
            // Every slot was checked against the peer limit on insertion.
            let index = VarInt::new(idx).expect("existing slot index fits VarInt");
            let Some(current) = slot.candidate() else {
                empty.push(index);
                continue;
            };
            match targets.remove(&current.address) {
                Some(target) if target != *current => updates.push((index, target)),
                Some(_) => {}
                None => withdrawals.push(index),
            }
        }
        PublishDiff {
            updates,
            withdrawals,
            empty,
            additions: targets,
        }
    }

    fn apply_diff(&mut self, diff: PublishDiff) -> Result<(), PublishSlotError> {
        // A replacement consumes just one generation. Check the whole batch
        // before changing any slot.
        let needed = diff
            .updates
            .len()
            .saturating_add(diff.withdrawals.len().max(diff.additions.len()));
        self.ensure_generations_available(needed)?;
        for (index, candidate) in diff.updates {
            self.set_slot(index, candidate)?;
        }

        let mut additions = diff.additions.into_values();
        for index in diff.withdrawals {
            match additions.next() {
                Some(candidate) => self.set_slot(index, candidate)?,
                None => self.withdraw_slot(index)?,
            }
        }

        let mut empty = diff.empty.into_iter();
        let mut next_unused = 0;
        for candidate in additions {
            let index = empty.next().unwrap_or_else(|| {
                while self.slots.contains_key(&next_unused) {
                    next_unused += 1;
                }
                // Targets were truncated to the peer limit, so a free slot fits.
                let index = VarInt::new(next_unused).expect("allocated slot index fits VarInt");
                next_unused += 1;
                index
            });
            self.set_slot(index, candidate)?;
        }
        Ok(())
    }

    fn build_pending_frame(idx: u64, slot: &PublishedSlot) -> Option<OutboundCandidateFrame> {
        // invariant: `idx` was checked against `peer_limit` (`<= VarInt::MAX`).
        let index_var = VarInt::new(idx).ok()?;
        let index_field = VarIntField::shortest(index_var);
        let gen_field = VarIntField::shortest(slot.generation);
        Some(match slot.candidate() {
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

    /// Advertisement replaced by the current withdrawal, until slot reuse.
    pub fn withdrawn_candidate(&self, index: VarInt) -> Option<WithdrawnCandidate> {
        match &self.slots.get(&index.get())?.content {
            SlotContent::Published(_) => None,
            SlotContent::Withdrawn(old) => Some(*old),
        }
    }

    /// Latest generation of each populated slot, including withdrawals,
    /// independent of whether a frame is queued, in flight or acknowledged.
    pub fn current_frames(&self) -> impl Iterator<Item = OutboundCandidateFrame> + '_ {
        self.slots
            .iter()
            .filter_map(|(&index, slot)| Self::build_pending_frame(index, slot))
    }

    /// Whether the connection frame source has written this generation
    /// into a packet. Retained across loss until superseded. Taking a frame
    /// manually does not establish a packet write, nor does a write establish
    /// UDP transmission or receipt by the peer. On a live entity connection
    /// the first write and generation replacement notify observers. Loss,
    /// retransmission and ACK alone do not change this evidence.
    pub fn packet_written(&self, index: VarInt, generation: VarInt) -> bool {
        self.slots
            .get(&index.get())
            .is_some_and(|slot| slot.generation == generation && slot.packet_written)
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

    /// Peeks at all pending candidate or withdraw frames in ascending slot index
    /// order without advancing their state to in flight.
    pub(crate) fn peek_all_pending_frames(&self) -> Vec<OutboundCandidateFrame> {
        self.slots
            .iter()
            .filter(|(_, slot)| slot.transmission == SlotTransmission::PendingSend)
            .filter_map(|(&idx, slot)| Self::build_pending_frame(idx, slot))
            .collect()
    }

    /// Returns `true` if `expected` is currently pending at its slot index and
    /// generation.
    pub(crate) fn has_pending_frame(&self, expected: OutboundCandidateFrame) -> bool {
        let index = match expected {
            OutboundCandidateFrame::Candidate(frame) => frame.index().get(),
            OutboundCandidateFrame::Withdraw(frame) => frame.index().get(),
        };
        self.slots
            .get(&index.get())
            .filter(|slot| slot.transmission == SlotTransmission::PendingSend)
            .and_then(|slot| Self::build_pending_frame(index.get(), slot))
            == Some(expected)
    }

    /// Marks `(index, generation)` in flight if the slot is currently pending at
    /// `generation`.
    pub(crate) fn mark_frame_in_flight(&mut self, index: VarInt, generation: VarInt) -> bool {
        let Some(slot) = self.slots.get_mut(&index.get()) else {
            return false;
        };
        if slot.transmission == SlotTransmission::PendingSend && slot.generation == generation {
            slot.transmission = SlotTransmission::InFlight { generation };
            slot.packet_written = true;
            true
        } else {
            false
        }
    }

    /// Marks `(index, generation)` acknowledged if it is still the active
    /// in-flight or re-queued pending generation for that slot (tolerating
    /// spurious loss reordering). Stale ACKs are ignored.
    pub fn on_frame_acked(&mut self, index: VarInt, generation: VarInt) {
        let Some(slot) = self.slots.get_mut(&index.get()) else {
            return;
        };
        if slot.generation == generation
            && (matches!(
                slot.transmission,
                SlotTransmission::InFlight { generation: g } if g == generation
            ) || slot.transmission == SlotTransmission::PendingSend)
        {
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
    pub fn lookup_current(&self, address: SocketAddr) -> Option<&PublishedCandidate> {
        let address = wire_address(address);
        let mut best: Option<&PublishedCandidate> = None;
        for slot in self.slots.values() {
            let Some(candidate) = slot.candidate() else {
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
            .filter(|slot| slot.candidate().is_some())
            .count()
    }
}

#[cfg(test)]
mod tests;
