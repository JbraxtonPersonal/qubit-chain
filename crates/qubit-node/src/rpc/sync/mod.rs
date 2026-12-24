//! Peer-driven catch-up: pull finalized blocks from peers over RPC and apply
//! them locally with full per-block verification, persisting each without
//! re-gossiping.
//!
//! Split by concern:
//! - [`head`]  — pure peer-head gathering/ordering (no agreement gate; see there).
//! - [`fetch`] — batched block fetch with single-block fallback.
//! - [`checkpoint`] — starting from a state copy when the next block is gone.
//!
//! # Safety model
//! Every fetched block is verified by [`ConsensusEngine::catch_up_block`] — the
//! same commit-certificate, evidence, transaction, and state-root checks a
//! live-finalized block gets. A peer therefore cannot make this node adopt
//! invalid state, no matter which peer it came from. The peer ordering and
//! per-peer failover below protect *liveness* only: a peer that stalls,
//! withholds, or serves a forking/unverifiable block is skipped — never trusted,
//! and never a reason to discard our own already-verified chain.
//!
//! # Concurrency with live consensus
//! This runs from the node's periodic maintenance, so heights can advance while
//! it works. It re-gathers peer heads between passes and stops as soon as a full
//! pass over all ahead-peers makes no progress, so it both follows a moving tip
//! and terminates promptly once caught up.

mod checkpoint;
mod fetch;
mod head;
pub use checkpoint::{agreed_checkpoint, ask_history};

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use qubit_consensus::engine::{ConsensusEngine, ConsensusEvent};
use qubit_core::block::Block;
use qubit_core::Checkpoint;
use qubit_storage::ChainStore;

use crate::rpc::client::rpc_get_status;
use head::{syncable_peers, PeerHead};

/// Who to catch up from.
#[derive(Clone, Copy)]
pub struct SyncPeers<'a> {
    /// Peers the operator named.
    pub listed: &'a [SocketAddr],
    /// Peers learned from other peers. They serve blocks as well as any, so
    /// the network does not depend on the listed ones staying up.
    pub discovered: &'a [SocketAddr],
    /// Ask the discovered peers from the start. Otherwise they are asked only
    /// when a listed peer is ahead but cannot help: each question can cost a
    /// timeout, and a node that is keeping up should not pay that for strangers.
    pub ask_everyone: bool,
    /// Where to start if the next block is gone, when the operator said so.
    pub checkpoint: Option<Checkpoint>,
}

pub fn sync_from_peers(
    consensus: &Arc<Mutex<ConsensusEngine>>,
    peers: SyncPeers,
    store: &ChainStore,
) -> Vec<ConsensusEvent> {
    let mut events = Vec::new();
    let start_height = consensus.lock().unwrap().finalized_height();
    let mut logged_start = false;
    let mut everyone = peers.ask_everyone;

    // Passes follow a moving tip (live finalization during a long sync) and end
    // as soon as no ahead-peer can extend our verified chain any further.
    loop {
        let local = consensus.lock().unwrap().finalized_height();
        let mut heads = gather_heads(peers.listed);
        if everyone {
            heads.extend(gather_heads(peers.discovered));
        }
        let ahead = syncable_peers(&heads, local);
        if ahead.is_empty() {
            break;
        }

        if !logged_start {
            let target = ahead.iter().map(|(_, h)| *h).max().unwrap_or(local);
            tracing::info!(
                from_height = local,
                target_height = target,
                peers = ahead.len(),
                "sync started"
            );
            logged_start = true;
        }

        for (peer, peer_head) in &ahead {
            drain_peer(consensus, store, *peer, *peer_head, &mut events);
        }
        if consensus.lock().unwrap().finalized_height() > local {
            continue;
        }
        if !everyone {
            everyone = true;
            continue;
        }
        let ahead: Vec<SocketAddr> = ahead.into_iter().map(|(peer, _)| peer).collect();
        match checkpoint::jump(consensus, store, &ahead, peers.listed, peers.checkpoint) {
            Ok(more) => events.extend(more),
            Err(reason) => {
                tracing::warn!(need_height = local + 1, %reason, "sync: cannot catch up yet");
                break;
            }
        }
    }

    if logged_start {
        let end_height = consensus.lock().unwrap().finalized_height();
        tracing::info!(
            from_height = start_height,
            to_height = end_height,
            applied = end_height - start_height,
            "sync completed"
        );
    }

    finish(consensus, events)
}

/// Pull and apply verified blocks from one peer until it can no longer extend
/// our chain toward `peer_head` (caught up, exhausted, or served bad data).
fn drain_peer(
    consensus: &Arc<Mutex<ConsensusEngine>>,
    store: &ChainStore,
    peer: SocketAddr,
    peer_head: u64,
    events: &mut Vec<ConsensusEvent>,
) {
    loop {
        let local = consensus.lock().unwrap().finalized_height();
        if local >= peer_head {
            return;
        }
        let remaining = peer_head - local;
        let batch = match fetch::fetch_batch(peer, local + 1, remaining) {
            Ok(b) if !b.is_empty() => b,
            _ => return, // peer cannot serve; caller tries the next peer
        };

        let mut applied_any = false;
        for block in batch {
            let height = block.header.height;
            if apply_verified_block(consensus, store, block, events) {
                applied_any = true;
            } else {
                // `catch_up_block` already logged the specific rejection reason;
                // only note that we are abandoning this peer for another.
                tracing::debug!(%peer, height, "sync: abandoning peer after block rejection");
                return;
            }
        }
        if !applied_any {
            return;
        }
    }
}

/// Apply one block through the verifying catch-up path and persist it if it
/// advanced our finalized head. Returns whether the block was accepted.
fn apply_verified_block(
    consensus: &Arc<Mutex<ConsensusEngine>>,
    store: &ChainStore,
    block: Block,
    events: &mut Vec<ConsensusEvent>,
) -> bool {
    let mut engine = consensus.lock().unwrap();
    let before = engine.finalized_height();
    let block_events = engine.catch_up_block(block);
    if engine.finalized_height() == before {
        return false;
    }
    drop(engine);

    // Persist caught-up blocks atomically (same two-phase commit as live
    // finalization); they are NOT re-gossiped, so drop Finalized events and
    // keep only the round events for the caller to dispatch.
    if let Err(e) = crate::persistence::persist_finalized_events(store, &block_events) {
        crate::persistence::halt_after_storage_failure(&e);
    }
    events.extend(
        block_events
            .into_iter()
            .filter(|e| !matches!(e, ConsensusEvent::Finalized { .. })),
    );
    true
}

fn gather_heads(peer_rpcs: &[SocketAddr]) -> Vec<PeerHead> {
    // At once, so that silent peers cost one timeout and not one each.
    std::thread::scope(|scope| {
        let asked: Vec<_> = peer_rpcs
            .iter()
            .map(|peer| (*peer, scope.spawn(|| rpc_get_status(*peer))))
            .collect();
        asked
            .into_iter()
            .filter_map(|(peer, answer)| {
                let (height, state_root) = answer.join().ok()?.ok()?;
                Some(PeerHead {
                    peer,
                    height,
                    state_root,
                })
            })
            .collect()
    })
}

/// Ensure the engine has a live working height once catch-up settles.
fn finish(
    consensus: &Arc<Mutex<ConsensusEngine>>,
    mut events: Vec<ConsensusEvent>,
) -> Vec<ConsensusEvent> {
    let mut engine = consensus.lock().unwrap();
    if engine.height() <= engine.finalized_height() {
        let next = engine.finalized_height() + 1;
        events.extend(engine.start_height(next));
    }
    events
}
