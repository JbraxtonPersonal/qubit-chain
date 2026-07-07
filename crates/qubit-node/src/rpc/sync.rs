//! Peer-driven catch-up: pull finalized blocks from peers over RPC and apply
//! them locally, persisting each caught-up block without re-gossiping it.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use qubit_consensus::engine::{ConsensusEngine, ConsensusEvent};
use qubit_storage::ChainStore;

use super::client::{rpc_get_block, rpc_get_status};

pub fn sync_from_peer_rpcs(
    consensus: &Arc<Mutex<ConsensusEngine>>,
    peer_rpcs: &[SocketAddr],
    store: &ChainStore,
) -> Vec<ConsensusEvent> {
    let mut events = Vec::new();
    for peer in peer_rpcs {
        let Ok((peer_height, _)) = rpc_get_status(*peer) else {
            continue;
        };
        loop {
            let local_height = consensus.lock().unwrap().finalized_height();
            if local_height >= peer_height {
                break;
            }
            let next = local_height + 1;
            let Ok(Some(block)) = rpc_get_block(*peer, next) else {
                break;
            };
            let mut engine = consensus.lock().unwrap();
            let before = engine.finalized_height();
            let block_events = engine.catch_up_block(block);
            if engine.finalized_height() == before {
                let validator = engine.validator_id();
                let mempool = engine.pending_mempool_txs();
                drop(engine);
                // Divergence: rebuild from genesis. The store is owned by the
                // node (not the engine), so persistence continues seamlessly —
                // we just re-record the reset genesis head so the durable
                // snapshot matches the reset in-memory state; subsequent
                // catch-up blocks re-persist as they apply.
                let mut rebuilt = ConsensusEngine::rebuild_from_genesis(validator);
                for tx in mempool {
                    let _ = rebuilt.ingest_transaction(tx);
                }
                if let Some(genesis) = rebuilt.finalized_block(0).cloned() {
                    crate::persistence::persist_finalized(
                        store,
                        &genesis,
                        &rebuilt.chain_snapshot(),
                    );
                }
                *consensus.lock().unwrap() = rebuilt;
                events.clear();
                continue;
            }
            // Persist caught-up blocks here (they are NOT re-gossiped), then keep
            // only non-finalized events for the caller to dispatch. This matches
            // the prior behavior where catch-up persisted without broadcasting.
            crate::persistence::persist_finalized_events(store, &block_events);
            events.extend(
                block_events
                    .into_iter()
                    .filter(|e| !matches!(e, ConsensusEvent::Finalized { .. })),
            );
        }
    }
    let mut engine = consensus.lock().unwrap();
    if engine.height() <= engine.finalized_height() {
        let next = engine.finalized_height() + 1;
        events.extend(engine.start_height(next));
    }
    events
}
