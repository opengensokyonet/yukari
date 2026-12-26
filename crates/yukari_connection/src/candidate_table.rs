//! Client-side candidate address table with sparse slot storage and generation
//! ordering.

use core::net::SocketAddr;
use std::collections::BTreeMap;

use sakuya_var_int::VarInt;
use sakuya_wire_v1::transport_error::TransportErrorCode;
use snafu::Snafu;
use yukari_wire::frame::candidate_address::CandidateAddressFrame;
use yukari_wire::frame::withdraw_candidate_address::WithdrawCandidateAddressFrame;
use yukari_wire::reachability::Reachability;
use yukari_wire::transport_parameter::MaxCandidateAddresses;

/// An active candidate address stored in a [`CandidateTable`] slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CandidateEntry {
    /// Candidate socket address of the entity.
    pub address: SocketAddr,
    /// Reachability advertised by the entity for this slot.
    pub reachability: Reachability,
    /// Generation at which this slot entry took effect.
    pub generation: VarInt,
}

/// Occupancy state of a candidate table slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SlotState {
    /// The slot currently holds no candidate address.
    Empty,
    /// The slot currently holds an active candidate address.
    Occupied(CandidateEntry),
}

/// Recorded state of a slot that has received at least one update.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SlotRecord {
    /// Most recent generation applied to this slot.
    pub last_generation: VarInt,
    /// Current candidate address in this slot, or `None` if withdrawn.
    pub entry: Option<CandidateEntry>,
}

impl SlotRecord {
    /// Returns the occupancy state of this slot record.
    pub const fn state(&self) -> SlotState {
        match self.entry {
            Some(entry) => SlotState::Occupied(entry),
            None => SlotState::Empty,
        }
    }
}

/// Slot index exceeded the negotiated `max_candidate_addresses` limit
/// (`PROTOCOL_VIOLATION`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("slot index {index} is out of range for limit {}", limit.get()))]
pub struct SlotIndexOutOfRangeError {
    index: VarInt,
    limit: MaxCandidateAddresses,
}

impl SlotIndexOutOfRangeError {
    /// Constructs a [`SlotIndexOutOfRangeError`] only when `index >= limit`.
    pub(crate) fn new(index: VarInt, limit: MaxCandidateAddresses) -> Option<Self> {
        (index.get() >= limit.get().get()).then_some(Self { index, limit })
    }

    /// Validates `index < limit`, returning the raw `u64` slot index on success.
    pub(crate) fn check_index(index: VarInt, limit: MaxCandidateAddresses) -> Result<u64, Self> {
        match Self::new(index, limit) {
            Some(err) => Err(err),
            None => Ok(index.get()),
        }
    }

    /// The out-of-range slot index.
    pub const fn index(&self) -> VarInt {
        self.index
    }

    /// The negotiated `max_candidate_addresses` limit.
    pub const fn limit(&self) -> MaxCandidateAddresses {
        self.limit
    }

    /// The QUIC transport error code for this violation
    /// ([`TransportErrorCode::PROTOCOL_VIOLATION`]).
    pub const fn transport_error_code(&self) -> TransportErrorCode {
        TransportErrorCode::PROTOCOL_VIOLATION
    }
}

/// Outcome of applying a candidate or withdraw frame to [`CandidateTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TableUpdate {
    /// The frame carried a strictly newer generation (or initialized an unseen
    /// slot) and updated the table.
    Applied,
    /// The frame was stale (`generation <= last_generation`) and was ignored.
    IgnoredStale,
}

/// Client-side table of candidate addresses advertised by the entity.
///
/// Uses sparse storage (`BTreeMap`) so large negotiated `max_candidate_addresses`
/// values do not pre-allocate memory proportional to the limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateTable {
    limit: MaxCandidateAddresses,
    slots: BTreeMap<u64, SlotRecord>,
}

impl CandidateTable {
    /// Creates an empty candidate table accepting slot indices `0..limit`.
    pub fn new(limit: MaxCandidateAddresses) -> Self {
        Self {
            limit,
            slots: BTreeMap::new(),
        }
    }

    /// Returns the configured slot limit.
    pub const fn limit(&self) -> MaxCandidateAddresses {
        self.limit
    }

    fn check_index(&self, index: VarInt) -> Result<u64, SlotIndexOutOfRangeError> {
        SlotIndexOutOfRangeError::check_index(index, self.limit)
    }

    fn is_newer(&self, index: u64, generation: VarInt) -> bool {
        match self.slots.get(&index) {
            None => true,
            Some(record) => generation > record.last_generation,
        }
    }

    /// Applies a `CANDIDATE_ADDRESS` frame.
    ///
    /// An unseen slot accepts any generation (including `0`); a previously
    /// updated slot requires `generation > last_generation`, otherwise the
    /// frame is silently ignored as [`TableUpdate::IgnoredStale`].
    ///
    /// # Errors
    ///
    /// [`SlotIndexOutOfRangeError`] (`PROTOCOL_VIOLATION`) if `index >= limit`.
    pub fn apply_candidate(
        &mut self,
        frame: &CandidateAddressFrame,
    ) -> Result<TableUpdate, SlotIndexOutOfRangeError> {
        let index = self.check_index(frame.index().get())?;
        let generation = frame.generation().get();
        if !self.is_newer(index, generation) {
            return Ok(TableUpdate::IgnoredStale);
        }
        self.slots.insert(
            index,
            SlotRecord {
                last_generation: generation,
                entry: Some(CandidateEntry {
                    address: frame.address(),
                    reachability: frame.reachability(),
                    generation,
                }),
            },
        );
        Ok(TableUpdate::Applied)
    }

    /// Applies a `WITHDRAW_CANDIDATE_ADDRESS` frame.
    ///
    /// # Errors
    ///
    /// [`SlotIndexOutOfRangeError`] (`PROTOCOL_VIOLATION`) if `index >= limit`.
    pub fn apply_withdraw(
        &mut self,
        frame: &WithdrawCandidateAddressFrame,
    ) -> Result<TableUpdate, SlotIndexOutOfRangeError> {
        let index = self.check_index(frame.index().get())?;
        let generation = frame.generation().get();
        if !self.is_newer(index, generation) {
            return Ok(TableUpdate::IgnoredStale);
        }
        self.slots.insert(
            index,
            SlotRecord {
                last_generation: generation,
                entry: None,
            },
        );
        Ok(TableUpdate::Applied)
    }

    /// Number of currently occupied slots (the same socket address in two slots
    /// counts as two).
    pub fn occupied_slot_count(&self) -> usize {
        self.slots
            .values()
            .filter(|record| record.entry.is_some())
            .count()
    }

    /// Returns the raw slot record for `index`, if that slot has ever been
    /// updated.
    pub fn slot(&self, index: VarInt) -> Option<&SlotRecord> {
        self.slots.get(&index.get())
    }

    /// Returns the active candidate entry in slot `index`, if occupied.
    pub fn slot_entry(&self, index: VarInt) -> Option<&CandidateEntry> {
        self.slots
            .get(&index.get())
            .and_then(|record| record.entry.as_ref())
    }

    /// Returns the deduplicated effective candidate list keyed by `SocketAddr`.
    ///
    /// When the same address occupies multiple slots, the entry with the best
    /// reachability (`Relay < Open < Punch`) is kept, while `generation` is the
    /// maximum generation across all active slots for that address.
    pub fn effective_candidates(&self) -> Vec<CandidateEntry> {
        let mut by_addr: BTreeMap<SocketAddr, CandidateEntry> = BTreeMap::new();
        for entry in self.slots.values().filter_map(|slot| slot.entry) {
            by_addr
                .entry(entry.address)
                .and_modify(|best| *best = merge_same_address(*best, entry))
                .or_insert(entry);
        }
        by_addr.into_values().collect()
    }

    pub(crate) fn effective_candidate(&self, address: SocketAddr) -> Option<CandidateEntry> {
        self.slots
            .values()
            .filter_map(|slot| slot.entry)
            .filter(|entry| entry.address == address)
            .reduce(merge_same_address)
    }
}

fn merge_same_address(a: CandidateEntry, b: CandidateEntry) -> CandidateEntry {
    CandidateEntry {
        address: a.address,
        reachability: a.reachability.min(b.reachability),
        generation: a.generation.max(b.generation),
    }
}

#[cfg(test)]
mod tests {
    use core::net::SocketAddr;

    use super::{CandidateEntry, CandidateTable, SlotState, TableUpdate};
    use sakuya_var_int::{VarInt, VarIntField};
    use sakuya_wire_v1::transport_error::TransportErrorCode;
    use yukari_wire::frame::candidate_address::CandidateAddressFrame;
    use yukari_wire::frame::withdraw_candidate_address::WithdrawCandidateAddressFrame;
    use yukari_wire::reachability::Reachability;
    use yukari_wire::transport_parameter::MaxCandidateAddresses;

    fn limit(n: u64) -> MaxCandidateAddresses {
        MaxCandidateAddresses::new(VarInt::new(n).unwrap()).unwrap()
    }

    fn cand(
        reachability: Reachability,
        idx: u64,
        generation: u64,
        addr: &str,
    ) -> CandidateAddressFrame {
        CandidateAddressFrame::new(
            reachability,
            VarIntField::shortest(VarInt::new(idx).unwrap()),
            VarIntField::shortest(VarInt::new(generation).unwrap()),
            addr.parse().unwrap(),
        )
    }

    fn withdraw(idx: u64, generation: u64) -> WithdrawCandidateAddressFrame {
        WithdrawCandidateAddressFrame::new(
            VarIntField::shortest(VarInt::new(idx).unwrap()),
            VarIntField::shortest(VarInt::new(generation).unwrap()),
        )
    }

    #[test]
    fn bounds_check_and_sparse_max_limit() {
        let mut small = CandidateTable::new(limit(4));
        let err = small
            .apply_candidate(&cand(Reachability::Open, 4, 1, "198.51.100.1:443"))
            .unwrap_err();
        assert_eq!(err.index(), VarInt::from(4u8));
        assert_eq!(err.limit(), limit(4));
        assert_eq!(
            err.transport_error_code(),
            TransportErrorCode::PROTOCOL_VIOLATION
        );

        let err_w = small.apply_withdraw(&withdraw(4, 1)).unwrap_err();
        assert_eq!(err_w.index(), VarInt::from(4u8));

        // Huge limit must not OOM and must allow high valid slot index.
        let mut huge = CandidateTable::new(MaxCandidateAddresses::new(VarInt::MAX).unwrap());
        let high_idx = VarInt::MAX.get() - 1;
        assert_eq!(
            huge.apply_candidate(&cand(Reachability::Relay, high_idx, 0, "198.51.100.2:443")),
            Ok(TableUpdate::Applied)
        );
        assert_eq!(huge.occupied_slot_count(), 1);
        assert!(huge.slot_entry(VarInt::new(high_idx).unwrap()).is_some());
    }

    #[test]
    fn generation_monotonicity_and_withdraw() {
        let mut table = CandidateTable::new(limit(4));

        // Unseen slot accepts generation 0.
        assert_eq!(
            table.apply_candidate(&cand(Reachability::Punch, 0, 0, "203.0.113.1:5000")),
            Ok(TableUpdate::Applied)
        );
        assert_eq!(
            table.slot(VarInt::ZERO).unwrap().state(),
            SlotState::Occupied(CandidateEntry {
                address: "203.0.113.1:5000".parse().unwrap(),
                reachability: Reachability::Punch,
                generation: VarInt::ZERO,
            })
        );

        // Same generation with different content is ignored without error.
        assert_eq!(
            table.apply_candidate(&cand(Reachability::Open, 0, 0, "203.0.113.99:5000")),
            Ok(TableUpdate::IgnoredStale)
        );
        assert_eq!(
            table.slot_entry(VarInt::ZERO).unwrap().address,
            "203.0.113.1:5000".parse::<SocketAddr>().unwrap()
        );

        // Withdraw at generation 1 empties the slot.
        assert_eq!(
            table.apply_withdraw(&withdraw(0, 1)),
            Ok(TableUpdate::Applied)
        );
        assert_eq!(table.occupied_slot_count(), 0);
        assert_eq!(table.slot(VarInt::ZERO).unwrap().state(), SlotState::Empty);

        // Stale candidate at generation 1 or 0 is ignored after withdraw at 1.
        assert_eq!(
            table.apply_candidate(&cand(Reachability::Open, 0, 1, "203.0.113.2:5000")),
            Ok(TableUpdate::IgnoredStale)
        );
        assert_eq!(
            table.apply_candidate(&cand(Reachability::Open, 0, 0, "203.0.113.2:5000")),
            Ok(TableUpdate::IgnoredStale)
        );
        assert_eq!(table.occupied_slot_count(), 0);

        // Newer generation 2 repopulates slot 0.
        assert_eq!(
            table.apply_candidate(&cand(Reachability::Open, 0, 2, "203.0.113.2:5000")),
            Ok(TableUpdate::Applied)
        );
        assert_eq!(table.occupied_slot_count(), 1);
    }

    #[test]
    fn duplicate_address_across_slots_counts_twice_and_deduplicates_by_best_reachability() {
        let mut table = CandidateTable::new(limit(4));
        let addr = "93.184.216.34:443";

        table
            .apply_candidate(&cand(Reachability::Punch, 0, 5, addr))
            .unwrap();
        table
            .apply_candidate(&cand(Reachability::Open, 1, 2, addr))
            .unwrap();
        table
            .apply_candidate(&cand(Reachability::Relay, 2, 1, addr))
            .unwrap();

        assert_eq!(table.occupied_slot_count(), 3);
        let eff = table.effective_candidates();
        assert_eq!(eff.len(), 1);
        assert_eq!(eff[0].reachability, Reachability::Relay);
        assert_eq!(eff[0].generation, VarInt::from(5u8));

        // Withdraw Relay slot -> Open wins over Punch; add another Open with newer generation -> newer wins.
        table.apply_withdraw(&withdraw(2, 6)).unwrap();
        table
            .apply_candidate(&cand(Reachability::Open, 3, 7, addr))
            .unwrap();
        let eff = table.effective_candidates();
        assert_eq!(eff.len(), 1);
        assert_eq!(eff[0].reachability, Reachability::Open);
        assert_eq!(eff[0].generation, VarInt::from(7u8));
    }

    #[test]
    fn single_address_matches_full_table_after_each_withdrawal() {
        let addr = "93.184.216.34:443";
        let other = "93.184.216.35:443";
        for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0]] {
            let mut table = CandidateTable::new(limit(4));
            for frame in [
                cand(Reachability::Punch, 0, 5, addr),
                cand(Reachability::Open, 1, 2, addr),
                cand(Reachability::Relay, 2, 1, addr),
                cand(Reachability::Relay, 3, 9, other),
            ] {
                table.apply_candidate(&frame).unwrap();
            }
            let check = |table: &CandidateTable| {
                let all = table.effective_candidates();
                for address in [addr, other].map(|s| s.parse().unwrap()) {
                    assert_eq!(
                        table.effective_candidate(address),
                        all.iter().find(|entry| entry.address == address).copied()
                    );
                }
            };
            check(&table);
            for index in order {
                table.apply_withdraw(&withdraw(index, 6)).unwrap();
                check(&table);
            }
        }
    }
}
