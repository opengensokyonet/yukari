//! Multipath path-ID limit policy for Yukari connections.

use sakuya_connection_multipath::paths::budget::{Demand, PathLimitPolicy};
use sakuya_wire_multipath::path_id::PathId;

/// Path limit policy that immediately raises the local `MAX_PATH_ID` limit to
/// the budget `ceiling` on any demand, without ever moving backwards.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CeilingPathLimitPolicy;

impl PathLimitPolicy for CeilingPathLimitPolicy {
    fn increase(&mut self, _demand: Demand, current: PathId, ceiling: PathId) -> PathId {
        ceiling.max(current)
    }
}

#[cfg(test)]
mod tests {
    use super::CeilingPathLimitPolicy;
    use sakuya_connection_multipath::paths::budget::{Demand, PathLimitPolicy};
    use sakuya_wire_multipath::path_id::PathId;

    #[test]
    fn raises_to_ceiling_on_every_demand_and_never_regresses() {
        let mut policy = CeilingPathLimitPolicy;
        for demand in [Demand::LocalOpen, Demand::PeerBlocked, Demand::Reclaimed] {
            assert_eq!(
                policy.increase(demand, PathId::ZERO, PathId::new(8)),
                PathId::new(8)
            );
            assert_eq!(
                policy.increase(demand, PathId::new(5), PathId::new(3)),
                PathId::new(5)
            );
            assert_eq!(
                policy.increase(demand, PathId::new(4), PathId::MAX),
                PathId::MAX
            );
            assert_eq!(
                policy.increase(demand, PathId::MAX, PathId::new(1)),
                PathId::MAX
            );
        }
    }
}
