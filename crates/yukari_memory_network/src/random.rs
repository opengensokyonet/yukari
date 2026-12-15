//! The random numbers of the network: SplitMix64, one stream for each place
//! that draws, all derived from the network's seed.

/// The SplitMix64 generator (Steele, Lea and Flood, "Fast splittable
/// pseudorandom number generators", 2014): a 64-bit state advanced by a
/// constant and mixed on output. It is not for cryptography; it only makes
/// what the network does a function of its seed.
#[derive(Debug, Clone)]
pub(crate) struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub(crate) fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// The stream of the place `place` at index `index`, under the network
    /// seed `seed`.
    pub(crate) fn for_place(seed: u64, place: Place, index: u64, sub_index: u64) -> Self {
        let mut mixer = Self::new(seed ^ place.tag());
        let first = mixer.next_u64() ^ index;
        let mut mixer = Self::new(first);
        let second = mixer.next_u64() ^ sub_index;
        Self::new(Self::new(second).next_u64())
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// An output below `bound`, which is above zero; the slight bias of a
    /// remainder does not matter here.
    pub(crate) fn below(&mut self, bound: u64) -> u64 {
        debug_assert!(bound > 0, "a bound above zero");
        self.next_u64() % bound
    }
}

/// The places that draw random numbers.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Place {
    HostAttachment,
    GatewayUplink,
    GatewayPorts,
}

impl Place {
    fn tag(self) -> u64 {
        match self {
            Self::HostAttachment => 0x686f_7374_6c69_6e6b,
            Self::GatewayUplink => 0x6777_7570_6c69_6e6b,
            Self::GatewayPorts => 0x6777_706f_7274_7300,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SplitMix64;

    #[test]
    fn the_outputs_of_seed_zero_are_those_of_the_reference() {
        // the reference implementation's first outputs for seed 0
        let mut random = SplitMix64::new(0);
        assert_eq!(random.next_u64(), 0xe220_a839_7b1d_cdaf);
        assert_eq!(random.next_u64(), 0x6e78_9e6a_a1b9_65f4);
        assert_eq!(random.next_u64(), 0x06c4_5d18_8009_454f);
    }
}
