//! Accepting a copy of the state from a peer that is not trusted.

use super::{StateMachine, StateSnapshot};
use crate::block::Block;
use crate::checkpoint::Checkpoint;
use crate::error::CoreError;
use crate::validator_set::ValidatorSetKeys;

impl StateMachine {
    /// Rebuild the state right after `checkpoint` from a block and a snapshot
    /// that anyone may have sent.
    ///
    /// Accepted only if the block is the one the checkpoint names, the snapshot
    /// is for this chain and hashes to the block's `state_root`, and the block
    /// carries a valid certificate from the validators in that state.
    /// `state_root` covers every field of the snapshot, so nothing in it can be
    /// altered on the way.
    pub fn from_checkpoint(
        validator_set: ValidatorSetKeys,
        chain_id: &[u8; 32],
        checkpoint: Checkpoint,
        block: &Block,
        snapshot: StateSnapshot,
    ) -> Result<Self, CoreError> {
        if block.header.height != checkpoint.height || block.hash() != checkpoint.block_hash {
            return Err(CoreError::InvalidEncoding);
        }
        if snapshot.chain_id != *chain_id {
            return Err(CoreError::InvalidEncoding);
        }
        let state = Self::from_snapshot(validator_set, snapshot)?;
        state.validate_upgrade_history(checkpoint.height)?;
        let got = state.state_root();
        if got != block.header.state_root {
            return Err(CoreError::InvalidStateRoot {
                expected: block.header.state_root,
                got,
            });
        }
        state.verify_commit_certificate(block)?;
        Ok(state)
    }
}
