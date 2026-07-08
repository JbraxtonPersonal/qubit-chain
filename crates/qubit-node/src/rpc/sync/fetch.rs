//! Batched finalized-block fetch with single-block fallback.
//!
//! Batching amortizes TCP round-trips over a long catch-up. The fallback keeps
//! catch-up working against a peer that cannot serve ranges (returns an error or
//! an empty batch), so progress never depends on the batch path alone.

use std::net::SocketAddr;

use qubit_core::block::Block;

use crate::rpc::client::{rpc_get_block, rpc_get_block_range};

/// Blocks requested per batch. The server clamps to its own cap, so this only
/// needs to be a sensible upper bound for the client's ask.
pub(crate) const FETCH_BATCH: u16 = 64;

/// Fetch the next contiguous batch beginning at `start`, no more than
/// `remaining` blocks. Returns an empty vec when the peer has nothing at
/// `start`. Errors only on a hard transport failure with no data.
pub(crate) fn fetch_batch(
    peer: SocketAddr,
    start: u64,
    remaining: u64,
) -> Result<Vec<Block>, String> {
    let want = FETCH_BATCH.min(remaining.clamp(1, u16::MAX as u64) as u16);

    match rpc_get_block_range(peer, start, want) {
        Ok(blocks) if !blocks.is_empty() => Ok(blocks),
        // Empty or unsupported range: fall back to a single block so a peer
        // without range support (or exactly one block to give) still helps.
        Ok(_) | Err(_) => match rpc_get_block(peer, start)? {
            Some(block) => Ok(vec![block]),
            None => Ok(Vec::new()),
        },
    }
}
