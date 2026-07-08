//! Durable load-or-genesis: construct the consensus engine at startup.

use std::path::Path;

use qubit_consensus::engine::ConsensusEngine;
use qubit_core::genesis;
use qubit_storage::ChainStore;

use crate::keys::NodeKeys;

/// Build the consensus engine, resuming from durable state when available.
pub fn bootstrap_engine(
    validator_id: u8,
    data_dir: &Path,
    keys: &NodeKeys,
) -> Result<(ConsensusEngine, ChainStore), String> {
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("create data dir {}: {e}", data_dir.display()))?;
    let db_path = data_dir.join(format!("validator-{validator_id}.redb"));
    let store = ChainStore::open(&db_path).map_err(|e| format!("open store: {e}"))?;

    let signing_key = keys.material.dsa.clone();
    let validator_set = keys.validator_set.clone();

    match store.load_snapshot().map_err(|e| format!("load snapshot: {e}"))? {
        Some(snapshot) => {
            let height = snapshot.finalized_height;
            let chain = store
                .load_chain(height)
                .map_err(|e| format!("load chain 0..={height}: {e}"))?;
            tracing::info!(
                validator = validator_id,
                height,
                path = %db_path.display(),
                "resuming from durable state"
            );
            let engine = ConsensusEngine::from_snapshot(
                validator_id,
                snapshot,
                chain,
                signing_key,
                validator_set,
            );
            Ok((engine, store))
        }
        None => {
            tracing::info!(
                validator = validator_id,
                path = %db_path.display(),
                "no durable state; initializing from genesis"
            );
            let (state, genesis_block) = genesis(&validator_set);
            let engine = ConsensusEngine::with_genesis(
                validator_id,
                state,
                &genesis_block,
                signing_key,
                validator_set,
            );
            qubit_node::persistence::persist_finalized(
                &store,
                &genesis_block,
                &engine.chain_snapshot(),
            );
            Ok((engine, store))
        }
    }
}
