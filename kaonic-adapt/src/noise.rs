//! The channel's noise floor, from energy readings taken while the band is idle.

use std::collections::VecDeque;

/// Readings kept: with one every 2 s, the last minute.
const KEPT: usize = 30;
/// Readings needed before the floor is trusted.
pub const ENOUGH: usize = 10;
/// The floor is this percentile of the readings, so frames and bursts of interference that
/// happened to be measured do not raise it.
const PERCENTILE: usize = 20;

#[derive(Debug, Default)]
pub struct NoiseFloor {
    readings: VecDeque<i32>,
}

impl NoiseFloor {
    pub fn add(&mut self, dbm: i32) {
        if self.readings.len() == KEPT {
            self.readings.pop_front();
        }
        self.readings.push_back(dbm);
    }

    pub fn len(&self) -> usize {
        self.readings.len()
    }

    /// The floor, once there are enough readings.
    pub fn floor(&self) -> Option<i32> {
        if self.readings.len() < ENOUGH {
            return None;
        }
        let mut sorted: Vec<i32> = self.readings.iter().copied().collect();
        sorted.sort_unstable();
        Some(sorted[(sorted.len() - 1) * PERCENTILE / 100])
    }

    pub fn clear(&mut self) {
        self.readings.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_floor_ignores_frames_measured_by_chance_and_waits_for_enough_readings() {
        let mut noise = NoiseFloor::default();
        for _ in 0..ENOUGH - 1 {
            noise.add(-86);
        }
        assert_eq!(noise.floor(), None);
        noise.add(-30);
        assert_eq!(noise.floor(), Some(-86));
        for _ in 0..KEPT {
            noise.add(-77);
        }
        assert_eq!(noise.floor(), Some(-77), "old readings age out");
    }
}
