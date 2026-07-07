//! Durable load-or-genesis: construct the consensus engine at startup.

use std::path::Path;

use qubit_consensus::engine::ConsensusEngine;
use qubit_core::dev_genesis;
use qubit_storage::ChainStore;

/// Build the consensus engine, resuming from durable state when available.
///
/// - If the store holds a snapshot, rebuild the engine from disk at the exact
///   persisted height (no genesis reset, no history replay). This is what lets a
///   node — including a full-cluster restart with no peers yet reachable —
///   resume from its own local data.
/// - Otherwise (first run) apply dev genesis and immediately persist it so the
///   store is never empty after startup.
pub fn bootstrap_engine(
    validator_id: u8,
    data_dir: &Path,
) -> Result<(ConsensusEngine, ChainStore), String> {
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("create data dir {}: {e}", data_dir.display()))?;
    let db_path = data_dir.join(format!("validator-{validator_id}.redb"));
    let store = ChainStore::open(&db_path).map_err(|e| format!("open store: {e}"))?;

    match store.load_snapshot().map_err(|e| format!("load snapshot: {e}"))? {
        Some(snapshot) => {
            let height = snapshot.finalized_height;
            let chain = store
                .load_chain(height)
                .map_err(|e| format!("load chain 0..={height}: {e}"))?;
            eprintln!(
                "resuming validator {validator_id} from durable state at finalized height {height} ({})",
                db_path.display()
            );
            let engine = ConsensusEngine::from_snapshot(validator_id, snapshot, chain);
            Ok((engine, store))
        }
        None => {
            eprintln!(
                "no durable state found; initializing validator {validator_id} from genesis ({})",
                db_path.display()
            );
            let (state, genesis_block) = dev_genesis();
            let engine = ConsensusEngine::with_genesis(validator_id, state, &genesis_block);
            // Record genesis so the store is never empty after first startup.
            // Persistence is a node concern, so the node writes it directly.
            qubit_node::persistence::persist_finalized(
                &store,
                &genesis_block,
                &engine.chain_snapshot(),
            );
            Ok((engine, store))
        }
    }
}
