//! Entity-side prepayment guard for unvalidated active probes.
//!
//! Layer 1 (this module): deduplicates `amplification_prepayment` across
//! concurrent unvalidated probes sharing the same normalized `(entity, client)`
//! 4-tuple, so a shared `sakuya` `LinkEntry` never accumulates prepayment above
//! a single probe charge (strictly below QUIC's 1200-byte minimum datagram
//! size).

use core::net::SocketAddr;
use std::collections::BTreeMap;

use sakuya_wire_multipath::path_id::PathId;
use yukari_wire::frame::pair_path::PairAddresses;

use crate::publish_table::wire_address;

type NormalizedTuple = (SocketAddr, SocketAddr);

fn normalize_tuple(addresses: PairAddresses) -> NormalizedTuple {
    (
        wire_address(addresses.entity()),
        wire_address(addresses.client()),
    )
}

/// Tracks active unvalidated entity probes per connection.
///
/// Bounded by the connection's live multipath `PathBudget`: entries are added
/// only when a prepared path is claimed for an active probe and removed as soon
/// as the path validates, retires, or ends.
#[derive(Debug, Default)]
pub(crate) struct EntityPrepaymentTracker {
    active_unvalidated_paths: BTreeMap<PathId, NormalizedTuple>,
}

impl EntityPrepaymentTracker {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Returns the prepayment to pass to `sakuya` for a probe toward
    /// `addresses`: `0` if another live unvalidated probe already targets the
    /// same normalized `(entity, client)` 4-tuple, otherwise `quota_bytes`.
    pub(crate) fn link_prepayment(&self, addresses: PairAddresses, quota_bytes: u64) -> u64 {
        let tuple = normalize_tuple(addresses);
        if self
            .active_unvalidated_paths
            .values()
            .any(|&active| active == tuple)
        {
            0
        } else {
            quota_bytes
        }
    }

    /// Records that `path_id` has been submitted with an unvalidated candidate
    /// link for `addresses`.
    pub(crate) fn record_unvalidated_probe(&mut self, path_id: PathId, addresses: PairAddresses) {
        self.active_unvalidated_paths
            .insert(path_id, normalize_tuple(addresses));
    }

    /// Clears all active unvalidated entries sharing the validated path's
    /// 4-tuple, because `sakuya` marks the underlying `LinkEntry` validated for
    /// every link path over that logical link.
    pub(crate) fn on_path_validated(
        &mut self,
        path_id: PathId,
        seen_addresses: Option<PairAddresses>,
    ) {
        let tuple = self
            .active_unvalidated_paths
            .remove(&path_id)
            .or_else(|| seen_addresses.map(normalize_tuple));
        if let Some(validated_tuple) = tuple {
            self.active_unvalidated_paths
                .retain(|_, active| *active != validated_tuple);
        }
    }

    /// Removes `path_id` once its logical path or path entry ends.
    ///
    /// Other unvalidated paths sharing the same 4-tuple remain tracked until
    /// they also validate or end.
    pub(crate) fn on_path_ended(&mut self, path_id: PathId) {
        self.active_unvalidated_paths.remove(&path_id);
    }

    /// Retains only entries whose `PathId` satisfies `keep`.
    pub(crate) fn retain_paths(&mut self, mut keep: impl FnMut(&PathId) -> bool) {
        self.active_unvalidated_paths
            .retain(|path_id, _| keep(path_id));
    }

    /// Clears all active probe tracking when the connection closes.
    pub(crate) fn clear_active_probes(&mut self) {
        self.active_unvalidated_paths.clear();
    }
}

#[cfg(test)]
mod tests {
    use core::net::{Ipv6Addr, SocketAddrV4, SocketAddrV6};

    use sakuya_wire_multipath::path_id::PathId;
    use yukari_wire::frame::pair_path::PairAddresses;

    use super::EntityPrepaymentTracker;

    fn v4_pair(entity: &str, client: &str) -> PairAddresses {
        PairAddresses::V4 {
            entity: entity.parse::<SocketAddrV4>().unwrap(),
            client: client.parse::<SocketAddrV4>().unwrap(),
        }
    }

    #[test]
    fn active_four_tuple_dedup_tracks_overlapping_paths_and_clears_on_validation_or_end() {
        let mut tracker = EntityPrepaymentTracker::new();
        let pair_a = v4_pair("198.51.100.1:443", "192.0.2.99:55555");
        let pair_b = v4_pair("198.51.100.1:443", "192.0.2.99:55556");

        assert_eq!(tracker.link_prepayment(pair_a, 512), 512);
        tracker.record_unvalidated_probe(PathId::new(1), pair_a);

        // Second path on same 4-tuple gets 0; different client port still gets 512 at layer 1.
        assert_eq!(tracker.link_prepayment(pair_a, 512), 0);
        assert_eq!(tracker.link_prepayment(pair_b, 512), 512);
        tracker.record_unvalidated_probe(PathId::new(2), pair_a);

        // Ending path 1 alone leaves path 2 holding the unvalidated 4-tuple.
        tracker.on_path_ended(PathId::new(1));
        assert_eq!(tracker.link_prepayment(pair_a, 512), 0);

        // Ending path 2 releases the 4-tuple.
        tracker.on_path_ended(PathId::new(2));
        assert_eq!(tracker.link_prepayment(pair_a, 512), 512);

        // Validating one path clears all overlapping entries for that 4-tuple.
        tracker.record_unvalidated_probe(PathId::new(3), pair_a);
        tracker.record_unvalidated_probe(PathId::new(4), pair_a);
        tracker.on_path_validated(PathId::new(3), Some(pair_a));
        assert_eq!(tracker.link_prepayment(pair_a, 512), 512);
    }

    #[test]
    fn ipv6_flowinfo_and_scope_id_normalize_to_same_tuple() {
        let mut tracker = EntityPrepaymentTracker::new();
        let entity_ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let client_ip: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let scoped = PairAddresses::V6 {
            entity: SocketAddrV6::new(entity_ip, 443, 7, 3),
            client: SocketAddrV6::new(client_ip, 55555, 9, 4),
        };
        let plain = PairAddresses::V6 {
            entity: SocketAddrV6::new(entity_ip, 443, 0, 0),
            client: SocketAddrV6::new(client_ip, 55555, 0, 0),
        };

        tracker.record_unvalidated_probe(PathId::new(1), scoped);
        assert_eq!(tracker.link_prepayment(plain, 512), 0);
    }
}
