//! Bootstrap the first post-genesis upgrade without rewriting the launch
//! schedule. A release specifies the first block of a new epoch. The schedule
//! in snapshots records the transition only once that block has executed.
use super::{CoreError, ProtocolSchedule, StateMachine, STAKING_VERSION};

const LIVE_VERSION: u32 = 3;
const TESTNET_ID: [u8; 32] = [
    0xaf, 0x0b, 0x09, 0xbe, 0xeb, 0xb1, 0x56, 0x7b, 0xc3, 0x3b, 0xc6, 0x88, 0x0b, 0x0d, 0xbb, 0x0f,
    0x8a, 0x59, 0x50, 0xc0, 0x63, 0xe7, 0x30, 0x3d, 0x51, 0xe6, 0x8d, 0xdd, 0xa0, 0x8d, 0x2f, 0xdc,
];
// A separate reviewed release must set this after operator coordination.
// Never take it from a peer, a local flag, or the wall clock.
const TESTNET_ACTIVATION: Option<u64> = None;

impl StateMachine {
    fn live_activation(&self) -> Option<u64> {
        #[cfg(test)]
        if self.chain_id == [0xad; 32] {
            return Some(21);
        }
        if self.chain_id == TESTNET_ID {
            return TESTNET_ACTIVATION;
        }
        None
    }

    /// The proposer and verifier must see the new version while the
    /// activation block's parent still has the old schedule.
    pub fn protocol_version_at(&self, height: u64) -> u32 {
        if self.live_activation().is_some_and(|first| height >= first) {
            return LIVE_VERSION;
        }
        self.protocol.version_at(height)
    }

    /// Version three is implemented only for a release that selects this chain.
    pub fn supports_height(&self, height: u64) -> bool {
        if let Some(first) = self.live_activation() {
            if height >= first {
                return self.valid_activation(first);
            }
        }
        self.protocol.is_supported_at(height)
    }

    fn valid_activation(&self, first: u64) -> bool {
        first > 1
            && first < u64::MAX
            && self.staking.epoch_blocks != 0
            && self.is_epoch_boundary(first - 1)
    }

    /// Snapshots must contain precisely the schedule committed at their
    /// finalized height. A pre-upgrade snapshot can still replay across it.
    pub fn validate_upgrade_history(&self, finalized: u64) -> Result<(), CoreError> {
        let Some(first) = self.live_activation() else {
            return Ok(());
        };
        let entries = self.protocol.activations();
        let valid = if finalized < first {
            entries == [(0, STAKING_VERSION)]
        } else {
            entries == [(0, STAKING_VERSION), (first, LIVE_VERSION)]
        };
        if !self.valid_activation(first) || !valid {
            return Err(CoreError::InvalidEncoding);
        }
        Ok(())
    }

    pub(super) fn migrate_for_block(&mut self, height: u64) -> Result<(), CoreError> {
        let Some(first) = self.live_activation() else {
            return Ok(());
        };
        self.validate_upgrade_history(height.saturating_sub(1))?;
        if height == first {
            // The first migration changes only the committed schedule. No
            // account, bond, grant, validator key or snapshot layout changes.
            self.protocol =
                ProtocolSchedule::new(vec![(0, STAKING_VERSION), (first, LIVE_VERSION)])
                    .map_err(|_| CoreError::InvalidEncoding)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_launch_is_unchanged() {
        let spec = crate::genesis_spec::GenesisSpec::parse(include_str!(
            "../../../../networks/qubit-testnet-1/genesis.txt"
        ))
        .unwrap();
        let (mut sm, genesis) = spec.build().unwrap();
        assert_eq!(sm.chain_id(), &TESTNET_ID);
        let hex = |bytes: [u8; 32]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(genesis.hash()),
            "289545f9bfeed4905cd8c25283d5fe92663110c0ba6a3da61ab69e95d4998d38"
        );
        sm.apply_block(&genesis).unwrap();
        assert_eq!(
            hex(sm.state_root()),
            "cbf623a1c3acfadc645e6ca2300d048abd2c78ac9a7f733c861bb531a2159d16"
        );
        assert_eq!(sm.protocol_version_at(u64::MAX), 2);
        assert!(!sm.valid_activation(0));
        assert!(!sm.valid_activation(1));
        assert!(!sm.valid_activation(1_000));
        assert!(sm.valid_activation(1_001));
    }
}
