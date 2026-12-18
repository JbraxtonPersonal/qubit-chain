//! Node-layer durable persistence.
//!
//! Persistence is a node concern, not a consensus one: the [`ConsensusEngine`]
//! emits a [`ChainSnapshot`] with each finalization and this layer — which owns
//! the [`ChainStore`] — writes the block and snapshot atomically. This keeps the
//! consensus crate free of any storage dependency.

use std::sync::Arc;

use qubit_consensus::engine::{ConsensusEvent, VoteJournal};
use qubit_core::block::Block;
use qubit_core::snapshot::ChainSnapshot;
use qubit_core::VoteRecord;
use qubit_storage::ChainStore;

/// Persist a finalized block together with its snapshot.
///
/// A failure is returned, not swallowed. The engine has already moved on and
/// may sign the next height's votes, so a node that cannot save what it
/// finalized must stop (see [`halt_after_storage_failure`]) rather than keep
/// signing on top of state that exists only in memory.
pub fn persist_finalized(
    store: &ChainStore,
    block: &Block,
    snapshot: &ChainSnapshot,
) -> Result<(), qubit_storage::StorageError> {
    store.commit_block(block, snapshot).map_err(|e| {
        tracing::error!(
            height = block.header.height,
            error = %e,
            "PERSIST ERROR: failed to durably store finalized block"
        );
        e
    })
}

/// Persist every [`ConsensusEvent::Finalized`] found in `events`, stopping at
/// the first failure.
pub fn persist_finalized_events(
    store: &ChainStore,
    events: &[ConsensusEvent],
) -> Result<(), qubit_storage::StorageError> {
    for event in events {
        if let ConsensusEvent::Finalized {
            block, snapshot, ..
        } = event
        {
            persist_finalized(store, block, snapshot)?;
        }
    }
    Ok(())
}

/// Stop the process after a failed write.
///
/// Restarting is safe: the signing journal stops a restarted validator from
/// signing differently than before, and whatever block was lost is fetched from
/// peers. Carrying on is not: the node would keep signing and broadcasting
/// while its disk is behind what it told the network.
pub fn halt_after_storage_failure(error: &qubit_storage::StorageError) -> ! {
    tracing::error!(%error, "halting: cannot persist finalized state; restart after fixing storage");
    std::process::exit(2)
}

/// Gives the engine its signing journal: every vote is saved to the same redb
/// file as the chain before it is signed, so a restart cannot sign a different
/// vote for a round it already voted in.
pub struct StoreJournal(pub Arc<ChainStore>);

impl VoteJournal for StoreJournal {
    fn record(&mut self, record: &VoteRecord) -> Result<(), String> {
        self.0.record_vote(record).map_err(|e| e.to_string())
    }

    fn record_proposal(&mut self, record: &qubit_core::ProposalRecord) -> Result<(), String> {
        self.0.record_proposal(record).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qubit_consensus::engine::ConsensusEngine;
    use qubit_core::dev_genesis;

    #[test]
    fn a_failed_write_is_reported_to_the_caller() {
        let path = std::env::temp_dir().join(format!(
            "qubit-persist-test-{}-{}.redb",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = ChainStore::open(&path).unwrap();
        let (state, genesis) = dev_genesis();
        let snapshot = ConsensusEngine::with_dev_genesis(0, state, &genesis).chain_snapshot();
        assert!(persist_finalized(&store, &genesis, &snapshot).is_ok());

        // A different block for a height already on disk must not be swallowed.
        let mut other = genesis.clone();
        other.header.timestamp += 1;
        let mut other_snapshot = snapshot.clone();
        other_snapshot.last_finalized_hash = other.hash();
        assert!(persist_finalized(&store, &other, &other_snapshot).is_err());
        drop(store);
        let _ = std::fs::remove_file(&path);
    }
}
