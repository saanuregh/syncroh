// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The seeded random source and the fault rates that pick a run's schedule.

/// SplitMix64: small, seedable, good enough to pick schedules.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }

    pub fn chance(&mut self, per_mille: u32) -> bool {
        self.below(1000) < u64::from(per_mille)
    }
}

/// Fault rates, in parts per thousand.
#[derive(Clone, Copy, Debug)]
pub struct Faults {
    pub drop: u32,
    pub duplicate: u32,
    /// A scanned file that was being written, reported without a hash and rescanned later.
    pub unhashed: u32,
    /// A block fetch for content no device serves any more fails instead of waiting.
    pub fetch_fail: u32,
}

impl Faults {
    pub const NONE: Faults = Faults {
        drop: 0,
        duplicate: 0,
        unhashed: 0,
        fetch_fail: 100,
    };

    pub const DEFAULT: Faults = Faults {
        drop: 100,
        duplicate: 100,
        unhashed: 50,
        fetch_fail: 100,
    };
}
