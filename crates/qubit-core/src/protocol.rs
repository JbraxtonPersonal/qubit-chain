//! Protocol versions and the heights at which they take effect.
//!
//! A change to the consensus rules must start at a height every node agrees on
//! ahead of time. Otherwise some nodes apply the new rule and some the old one,
//! and the chain splits. Each block header carries the version it was built
//! under, and a node accepts a block only if that version is the one the
//! schedule assigns to the block's height.
//!
//! The schedule is part of the node's chain parameters, like the chain id. To
//! ship a rule change, a release adds an entry for a height far enough ahead
//! that validators have time to upgrade. A node that does not know a scheduled
//! version stops at the activation height instead of guessing at the new rules.

/// Highest protocol version this build understands.
pub const SUPPORTED_PROTOCOL_VERSION: u32 = 1;

/// First protocol version in which staking transactions are valid. Blocks under
/// an earlier version that carry one are rejected, so a chain that has not
/// activated the open validator set behaves exactly as before.
pub const STAKING_VERSION: u32 = 2;

/// Why a schedule was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScheduleError {
    Empty,
    /// The first entry must start at height 0 so every height has a version.
    DoesNotStartAtGenesis,
    /// Heights and versions must both strictly increase.
    NotIncreasing,
}

/// `(first height, version)` entries, ordered by height.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolSchedule {
    activations: Vec<(u64, u32)>,
}

impl ProtocolSchedule {
    pub fn new(activations: Vec<(u64, u32)>) -> Result<Self, ScheduleError> {
        match activations.first() {
            None => return Err(ScheduleError::Empty),
            Some((h, _)) if *h != 0 => return Err(ScheduleError::DoesNotStartAtGenesis),
            _ => {}
        }
        if activations
            .windows(2)
            .any(|w| w[1].0 <= w[0].0 || w[1].1 <= w[0].1)
        {
            return Err(ScheduleError::NotIncreasing);
        }
        Ok(Self { activations })
    }

    /// The schedule of the current network: version 1 from genesis.
    pub fn mainline() -> Self {
        Self {
            activations: vec![(0, 1)],
        }
    }

    /// The `(first height, version)` entries, for storing the schedule.
    pub fn activations(&self) -> &[(u64, u32)] {
        &self.activations
    }

    /// Version that blocks at `height` must carry.
    pub fn version_at(&self, height: u64) -> u32 {
        self.activations
            .iter()
            .rev()
            .find(|(first, _)| *first <= height)
            .map(|(_, v)| *v)
            .expect("a schedule always starts at height 0")
    }

    /// Whether this build knows the rules in force at `height`.
    pub fn is_supported_at(&self, height: u64) -> bool {
        self.version_at(height) <= SUPPORTED_PROTOCOL_VERSION
    }
}

impl Default for ProtocolSchedule {
    fn default() -> Self {
        Self::mainline()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mainline_schedule_is_version_one_everywhere() {
        let s = ProtocolSchedule::mainline();
        assert_eq!(s.version_at(0), 1);
        assert_eq!(s.version_at(u64::MAX), 1);
    }

    #[test]
    fn a_version_takes_effect_exactly_at_its_activation_height() {
        let s = ProtocolSchedule::new(vec![(0, 1), (100, 2), (500, 3)]).unwrap();
        assert_eq!(s.version_at(99), 1);
        assert_eq!(s.version_at(100), 2);
        assert_eq!(s.version_at(499), 2);
        assert_eq!(s.version_at(500), 3);
    }

    #[test]
    fn a_build_stops_only_once_it_reaches_a_version_it_does_not_know() {
        let s = ProtocolSchedule::new(vec![(0, 1), (100, SUPPORTED_PROTOCOL_VERSION + 1)]).unwrap();
        assert!(s.is_supported_at(99));
        assert!(!s.is_supported_at(100));
    }

    #[test]
    fn malformed_schedules_are_refused() {
        assert_eq!(ProtocolSchedule::new(vec![]), Err(ScheduleError::Empty));
        assert_eq!(
            ProtocolSchedule::new(vec![(5, 1)]),
            Err(ScheduleError::DoesNotStartAtGenesis)
        );
        assert_eq!(
            ProtocolSchedule::new(vec![(0, 1), (10, 1)]),
            Err(ScheduleError::NotIncreasing)
        );
        assert_eq!(
            ProtocolSchedule::new(vec![(0, 1), (10, 2), (10, 3)]),
            Err(ScheduleError::NotIncreasing)
        );
    }
}
