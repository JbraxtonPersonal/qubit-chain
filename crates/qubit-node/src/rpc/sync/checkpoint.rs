//! Catching up when no peer still has the next block.
//!
//! Nodes delete old blocks, so a new node, or one that was away for days, may
//! find nobody who can continue its chain. It then takes a recent copy of the
//! state and downloads only the blocks after it.
//!
//! # What is trusted
//! The copy itself can come from anyone: it must match the block the checkpoint
//! names (see [`StateMachine::from_checkpoint`]). The checkpoint is either given
//! by the operator, or agreed by the peers the operator listed: at least two of
//! them, with none disagreeing. One honest peer in that list is enough to stop
//! a false chain. Peers learned from other peers get no say, since an attacker
//! can add as many of those as it likes; they only supply data.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use qubit_consensus::engine::{ConsensusEngine, ConsensusEvent};
use qubit_core::codec::Decode;
use qubit_core::{ChainSnapshot, Checkpoint, StateMachine, StateSnapshot};
use qubit_storage::{ChainStore, HistoryInfo};

use crate::rpc::client::{rpc_get_block, rpc_get_history, rpc_get_state_piece};

/// Peers that must name the same block when the operator gave no checkpoint.
const MIN_AGREEING: usize = 2;
/// Most pieces (1 MiB each) a state copy may have. The whole copy has to fit in
/// memory, and this stops a false claim from filling it.
const MAX_PIECES: u32 = 512;

/// The newest block every answering peer has a state copy for.
///
/// Peers with no copy yet are ignored. Errors say what an operator can do.
pub fn agreed_checkpoint(answers: &[(SocketAddr, HistoryInfo)]) -> Result<Checkpoint, String> {
    let with_copies: Vec<_> = answers
        .iter()
        .filter(|(_, info)| !info.states.is_empty())
        .collect();
    if with_copies.len() < MIN_AGREEING {
        return Err(format!(
            "need {MIN_AGREEING} listed peers with a state copy to compare, found {}; \
             list more peers or give --checkpoint",
            with_copies.len()
        ));
    }
    let (first, rest) = (&with_copies[0].1, &with_copies[1..]);
    for mine in first.states.iter().rev() {
        let theirs: Vec<_> = rest
            .iter()
            .filter_map(|(peer, info)| {
                let copy = info.states.iter().find(|s| s.height == mine.height)?;
                Some((peer, copy.block_hash))
            })
            .collect();
        if let Some((peer, _)) = theirs.iter().find(|(_, hash)| *hash != mine.block_hash) {
            return Err(format!(
                "listed peers {} and {peer} disagree about block {}: one of them is on a \
                 false chain; find out which, or give --checkpoint from a source you trust",
                with_copies[0].0, mine.height
            ));
        }
        if theirs.len() == rest.len() {
            return Ok(Checkpoint {
                height: mine.height,
                block_hash: mine.block_hash,
            });
        }
    }
    Err("listed peers have no state copy at the same height; trying again".into())
}

/// Ask `peers` what they hold, skipping any that do not answer.
pub fn ask_history(peers: &[SocketAddr]) -> Vec<(SocketAddr, HistoryInfo)> {
    peers
        .iter()
        .filter_map(|peer| rpc_get_history(*peer).ok().map(|info| (*peer, info)))
        .collect()
}

/// Move this node to a checkpoint. `ahead` are the peers further along than us,
/// `listed` the ones the operator named. Returns the follow-up events.
pub(super) fn jump(
    consensus: &Arc<Mutex<ConsensusEngine>>,
    store: &ChainStore,
    ahead: &[SocketAddr],
    listed: &[SocketAddr],
    given: Option<Checkpoint>,
) -> Result<Vec<ConsensusEvent>, String> {
    let (local, chain_id, validator_set) = {
        let engine = consensus.lock().unwrap();
        (
            engine.finalized_height(),
            *engine.state().chain_id(),
            engine.validator_set().clone(),
        )
    };
    let answers = ask_history(ahead);
    if answers.is_empty() {
        return Err("no peer ahead of this node answered".into());
    }
    // Skipping blocks gives up checking them, so do it only when every peer
    // says the next one is gone, never because of a slow or failed download.
    if let Some((peer, _)) = answers.iter().find(|(_, i)| i.oldest_block <= local + 1) {
        return Err(format!("{peer} still has block {}", local + 1));
    }

    let checkpoint = match given {
        Some(checkpoint) => checkpoint,
        None => {
            let from_listed: Vec<_> = answers
                .iter()
                .filter(|(peer, _)| listed.contains(peer))
                .cloned()
                .collect();
            agreed_checkpoint(&from_listed)?
        }
    };
    if checkpoint.height <= local {
        return Err(format!(
            "checkpoint {} is not ahead of this node (at {local}); a newer one is needed",
            checkpoint.height
        ));
    }

    let mut last_error = format!(
        "no peer has a state copy for block {}; copies are kept for about a day, so an older \
         checkpoint has to be replaced with a recent one",
        checkpoint.height
    );
    for (peer, info) in &answers {
        let Some(copy) = info
            .states
            .iter()
            .find(|s| s.height == checkpoint.height && s.block_hash == checkpoint.block_hash)
        else {
            continue;
        };
        match download(*peer, checkpoint, copy.pieces).and_then(|(block, snapshot)| {
            let state = StateMachine::from_checkpoint(
                validator_set.clone(),
                &chain_id,
                checkpoint,
                &block,
                snapshot,
            )
            .map_err(|e| format!("state copy failed verification: {e:?}"))?;
            Ok((block, state))
        }) {
            Ok((block, state)) => {
                let saved = ChainSnapshot::new(
                    checkpoint.height,
                    checkpoint.block_hash,
                    state.export_snapshot(),
                    Vec::new(),
                    Vec::new(),
                );
                // Saved before the engine moves, so a crash in between restarts
                // from the new position instead of signing from an unsaved one.
                if let Err(e) = store.install_checkpoint(&block, &saved) {
                    crate::persistence::halt_after_storage_failure(&e);
                }
                tracing::info!(
                    %checkpoint, from_height = local, source = %peer,
                    "sync: started from a verified state copy; compare this checkpoint with \
                     any source you trust"
                );
                return Ok(consensus.lock().unwrap().adopt_checkpoint(&block, state));
            }
            Err(error) => {
                tracing::warn!(%peer, %checkpoint, %error, "sync: state copy rejected");
                last_error = error;
            }
        }
    }
    Err(last_error)
}

fn download(
    peer: SocketAddr,
    checkpoint: Checkpoint,
    pieces: u32,
) -> Result<(qubit_core::Block, StateSnapshot), String> {
    if pieces == 0 || pieces > MAX_PIECES {
        return Err(format!("peer claims a state copy of {pieces} pieces"));
    }
    let block = rpc_get_block(peer, checkpoint.height)?.ok_or("peer no longer has the block")?;
    let mut bytes = Vec::new();
    for piece in 0..pieces {
        bytes.extend(rpc_get_state_piece(peer, checkpoint.height, piece)?);
    }
    let (snapshot, read) =
        StateSnapshot::decode(&bytes).map_err(|e| format!("unreadable state copy: {e:?}"))?;
    if read != bytes.len() {
        return Err("state copy has extra bytes".into());
    }
    Ok((block, snapshot))
}

#[cfg(test)]
mod tests {
    use super::*;
    use qubit_storage::StateCopy;

    fn answer(port: u16, copies: &[(u64, u8)]) -> (SocketAddr, HistoryInfo) {
        let states = copies
            .iter()
            .map(|&(height, hash)| StateCopy {
                height,
                block_hash: [hash; 32],
                pieces: 1,
            })
            .collect();
        (
            SocketAddr::from(([127, 0, 0, 1], port)),
            HistoryInfo {
                oldest_block: 1,
                states,
            },
        )
    }

    #[test]
    fn the_newest_block_everyone_has_is_chosen() {
        let picked = agreed_checkpoint(&[
            answer(1, &[(10, 1), (20, 2), (30, 3)]),
            answer(2, &[(10, 1), (20, 2)]),
            answer(3, &[]),
        ]);
        assert_eq!(picked.unwrap().height, 20);
    }

    #[test]
    fn one_peer_that_disagrees_stops_it_however_many_agree() {
        let error = agreed_checkpoint(&[
            answer(1, &[(10, 1)]),
            answer(2, &[(10, 1)]),
            answer(3, &[(10, 9)]),
        ])
        .unwrap_err();
        assert!(error.contains("disagree"), "{error}");
    }

    #[test]
    fn a_single_peer_is_not_enough() {
        assert!(agreed_checkpoint(&[answer(1, &[(10, 1)])]).is_err());
        assert!(agreed_checkpoint(&[answer(1, &[(10, 1)]), answer(2, &[(20, 1)])]).is_err());
    }
}
