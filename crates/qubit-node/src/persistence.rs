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
/// A failure is logged but never fatal: the in-memory engine has already
/// advanced, and on restart the node recovers the missing tail from peers
/// rather than serving corrupt local state.
pub fn persist_finalized(store: &ChainStore, block: &Block, snapshot: &ChainSnapshot) {
    if let Err(e) = store.commit_block(block, snapshot) {
        tracing::error!(
            height = block.header.height,
            error = %e,
            "PERSIST ERROR: failed to durably store finalized block"
        );
    }
}

/// Persist every [`ConsensusEvent::Finalized`] found in `events`.
pub fn persist_finalized_events(store: &ChainStore, events: &[ConsensusEvent]) {
    for event in events {
        if let ConsensusEvent::Finalized {
            block, snapshot, ..
        } = event
        {
            persist_finalized(store, block, snapshot);
        }
    }
}

/// Gives the engine its signing journal: every vote is saved to the same redb
/// file as the chain before it is signed, so a restart cannot sign a different
/// vote for a round it already voted in.
pub struct StoreJournal(pub Arc<ChainStore>);

impl VoteJournal for StoreJournal {
    fn record(&mut self, record: &VoteRecord) -> Result<(), String> {
        self.0.record_vote(record).map_err(|e| e.to_string())
    }
}
