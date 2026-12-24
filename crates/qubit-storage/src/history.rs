//! How much of the past a node keeps, and the state copies it hands to others.
//!
//! Every node runs the same policy, so no node matters more than another: each
//! keeps a window of recent blocks plus a few copies of the state, taken at
//! heights that are the same everywhere. A new node takes a state copy from any
//! peer, checks it, and downloads the blocks after it. The first block is never
//! needed.

use redb::{ReadableDatabase, ReadableTable, Table, TableDefinition};

use qubit_core::block::Block;
use qubit_core::codec::Encode;
use qubit_core::{ChainSnapshot, StateSnapshot};

use super::{
    read_stored, ChainStore, StorageError, BLOCKS_TABLE, CERT_CURSOR_KEY, META_TABLE, SNAPSHOT_KEY,
};

/// Copies of the state, cut into pieces: (height, piece) -> bytes.
pub(crate) const STATE_TABLE: TableDefinition<(u64, u32), &[u8]> =
    TableDefinition::new("state_copies");

/// Bytes per piece. Under the RPC frame limit, and small enough that serving
/// one does not need the whole state in memory.
const PIECE_BYTES: usize = 1024 * 1024;

/// State copies kept. More than one, so a copy is not deleted while a slow
/// peer is still downloading it.
pub const STATE_COPIES: u64 = 3;

/// Blocks between state copies: about 8 hours. The same on every node, because
/// a new node compares what several peers say about the same height.
pub const STATE_COPY_EVERY: u64 = 5_000;

/// Recent blocks a node keeps unless told otherwise: about three days.
pub const DEFAULT_KEEP_BLOCKS: u64 = 50_000;

/// What a node keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryPolicy {
    /// Newest blocks to keep; `None` keeps all of them.
    pub keep_blocks: Option<u64>,
    /// Blocks between state copies. Zero takes none.
    pub state_every: u64,
}

impl HistoryPolicy {
    /// Fewest blocks that may be kept: the oldest state copy is only useful
    /// while every block after it is still here.
    pub fn min_keep_blocks(state_every: u64) -> u64 {
        state_every.saturating_mul(STATE_COPIES + 1)
    }

    /// The oldest height, other than genesis, to keep once `tip` is stored.
    pub(crate) fn oldest_kept(&self, tip: u64) -> u64 {
        match self.keep_blocks {
            Some(keep) => tip.saturating_sub(keep.max(1) - 1).max(1),
            None => 1,
        }
    }
}

impl Default for HistoryPolicy {
    fn default() -> Self {
        Self {
            keep_blocks: Some(DEFAULT_KEEP_BLOCKS),
            state_every: STATE_COPY_EVERY,
        }
    }
}

/// A state copy this node can hand out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateCopy {
    pub height: u64,
    pub block_hash: [u8; 32],
    pub pieces: u32,
}

/// What this node can give a peer that is behind.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HistoryInfo {
    /// Oldest block above genesis held here; zero if there is none.
    pub oldest_block: u64,
    /// Oldest first.
    pub states: Vec<StateCopy>,
}

/// Store a copy of `state` at `height` and drop the oldest copies over the limit.
pub(crate) fn write_state_copy(
    table: &mut Table<(u64, u32), &'static [u8]>,
    height: u64,
    state: &StateSnapshot,
) -> Result<(), StorageError> {
    let mut bytes = Vec::new();
    state.encode(&mut bytes);
    for (piece, chunk) in bytes.chunks(PIECE_BYTES).enumerate() {
        table
            .insert((height, piece as u32), chunk)
            .map_err(db_err!("insert state copy"))?;
    }
    let heights = copy_heights(table)?;
    let excess = heights.len().saturating_sub(STATE_COPIES as usize);
    for (old, _) in &heights[..excess] {
        table
            .retain_in((*old, 0)..=(*old, u32::MAX), |_, _| false)
            .map_err(db_err!("delete old state copy"))?;
    }
    Ok(())
}

/// Every stored copy as (height, pieces), oldest first.
fn copy_heights(
    table: &impl ReadableTable<(u64, u32), &'static [u8]>,
) -> Result<Vec<(u64, u32)>, StorageError> {
    let mut heights = Vec::new();
    let mut from = 0;
    // Hop from one copy to the next rather than reading every piece.
    while let Some(first) = table
        .range((from, 0)..)
        .map_err(db_err!("scan state copies"))?
        .next()
    {
        let height = first.map_err(db_err!("read state copy"))?.0.value().0;
        let last = table
            .range((height, 0)..=(height, u32::MAX))
            .map_err(db_err!("scan state copy"))?
            .next_back();
        if let Some(last) = last {
            let piece = last.map_err(db_err!("read state copy"))?.0.value().1;
            heights.push((height, piece + 1));
        }
        from = height + 1;
    }
    Ok(heights)
}

impl ChainStore {
    pub fn history_info(&self) -> Result<HistoryInfo, StorageError> {
        let read = self.db.begin_read().map_err(db_err!("begin read txn"))?;
        let blocks = read
            .open_table(BLOCKS_TABLE)
            .map_err(db_err!("open blocks table"))?;
        let table = read
            .open_table(STATE_TABLE)
            .map_err(db_err!("open state copies"))?;
        let oldest_block = match blocks.range(1..).map_err(db_err!("scan blocks"))?.next() {
            Some(first) => first.map_err(db_err!("read oldest block"))?.0.value(),
            None => 0,
        };
        let mut states = Vec::new();
        for (height, pieces) in copy_heights(&table)? {
            // A copy is no use without its block.
            if let Some(block) = read_stored(&blocks, height)? {
                states.push(StateCopy {
                    height,
                    block_hash: block.hash(),
                    pieces,
                });
            }
        }
        Ok(HistoryInfo {
            oldest_block,
            states,
        })
    }

    pub fn state_piece(&self, height: u64, piece: u32) -> Result<Option<Vec<u8>>, StorageError> {
        let read = self.db.begin_read().map_err(db_err!("begin read txn"))?;
        let table = read
            .open_table(STATE_TABLE)
            .map_err(db_err!("open state copies"))?;
        let bytes = table
            .get((height, piece))
            .map_err(db_err!("get state piece"))?;
        Ok(bytes.map(|v| v.value().to_vec()))
    }

    /// Replace this node's chain with one that starts at `block`.
    ///
    /// The caller has already verified `block` and `snapshot`. The blocks held
    /// so far are dropped, because nothing would connect them to the new ones.
    /// The signing journal is kept: it is what stops a validator from signing
    /// twice, and it must survive any change of chain data.
    pub fn install_checkpoint(
        &self,
        block: &Block,
        snapshot: &ChainSnapshot,
    ) -> Result<(), StorageError> {
        let height = block.header.height;
        if snapshot.finalized_height != height || snapshot.last_finalized_hash != block.hash() {
            return Err(StorageError::InconsistentStore(format!(
                "snapshot does not describe block {height}"
            )));
        }
        let mut block_bytes = Vec::new();
        block.encode(&mut block_bytes);
        let mut snapshot_bytes = Vec::new();
        snapshot.encode(&mut snapshot_bytes);

        let mut write = self.db.begin_write().map_err(db_err!("begin write txn"))?;
        write.set_two_phase_commit(true);
        {
            let mut blocks = write
                .open_table(BLOCKS_TABLE)
                .map_err(db_err!("open blocks table"))?;
            blocks
                .retain(|height, _| height == 0)
                .map_err(db_err!("drop old blocks"))?;
            blocks
                .insert(height, block_bytes.as_slice())
                .map_err(db_err!("insert block"))?;
            let mut meta = write
                .open_table(META_TABLE)
                .map_err(db_err!("open meta table"))?;
            meta.insert(SNAPSHOT_KEY, snapshot_bytes.as_slice())
                .map_err(db_err!("insert snapshot"))?;
            meta.insert(CERT_CURSOR_KEY, height.to_le_bytes().as_slice())
                .map_err(db_err!("insert certificate cursor"))?;
            let mut states = write
                .open_table(STATE_TABLE)
                .map_err(db_err!("open state copies"))?;
            states
                .retain(|_, _| false)
                .map_err(db_err!("drop old state copies"))?;
            // Kept so this node can pass it on straight away.
            write_state_copy(&mut states, height, &snapshot.state)?;
        }
        write.commit().map_err(db_err!("commit checkpoint"))?;
        Ok(())
    }
}
