//! Crash-safe durable chain storage for qubit-chain.
//!
//! Backed by [`redb`], a pure-Rust embedded ACID key-value store (chosen over
//! RocksDB to avoid a C++ toolchain dependency, matching the pure-Rust
//! `ml-dsa`/`ml-kem` choice). redb commits are crash-safe by default: each
//! commit updates an inactive slot, flips a checksummed "god byte", and fsyncs.
//! A crash therefore leaves the database at either the previous or the new
//! committed state — never a torn mixture.
//!
//! # Atomicity contract
//! [`ChainStore::commit_block`] writes the finalized block AND the full state
//! snapshot inside a **single** redb write transaction with two-phase commit
//! enabled. This guarantees a restarted node never observes a block whose
//! height is ahead of (or behind) the persisted state snapshot.
//!
//! # Schema versioning
//! Every [`ChainSnapshot`] is prefixed with [`SCHEMA_VERSION`]. Loading a
//! snapshot with an unknown version fails loudly rather than silently
//! misinterpreting bytes — the hook point for future migrations (tokenomics
//! finalization, genesis distribution, QVM state, etc.).

use std::path::Path;

use qubit_core::block::Block;
use qubit_core::codec::{Decode, Encode};
use qubit_core::evidence::EquivocationEvidence;
use qubit_core::state::StateSnapshot;
use qubit_core::transaction::SignedTransaction;
use qubit_core::CoreError;

use redb::{Database, ReadableDatabase, TableDefinition};

/// On-disk format version. Bump on any breaking change to [`ChainSnapshot`]'s
/// encoding and add a migration path in [`ChainSnapshot::decode`].
pub const SCHEMA_VERSION: u32 = 1;

/// Metadata table: fixed keys -> encoded blobs. Holds the single current
/// [`ChainSnapshot`] under [`SNAPSHOT_KEY`].
const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
/// Block table: height -> encoded [`Block`].
const BLOCKS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks");

const SNAPSHOT_KEY: &str = "chain_snapshot";

/// Errors from the storage layer.
#[derive(Debug)]
pub enum StorageError {
    /// Underlying redb failure (I/O, corruption, lock contention).
    Db(String),
    /// A persisted blob failed to decode into the expected type.
    Decode(CoreError),
    /// On-disk schema version is not understood by this build.
    UnsupportedSchema { found: u32, supported: u32 },
    /// Snapshot references a block height whose body is missing (torn write
    /// that should be impossible given the atomic commit — treated as fatal).
    InconsistentStore(String),
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StorageError::Db(e) => write!(f, "storage db error: {e}"),
            StorageError::Decode(e) => write!(f, "storage decode error: {e:?}"),
            StorageError::UnsupportedSchema { found, supported } => write!(
                f,
                "unsupported on-disk schema version {found} (this build supports {supported})"
            ),
            StorageError::InconsistentStore(e) => write!(f, "inconsistent store: {e}"),
        }
    }
}

impl std::error::Error for StorageError {}

macro_rules! db_err {
    ($e:expr) => {
        |err| StorageError::Db(format!("{}: {err}", $e))
    };
}

/// Full durable snapshot of a node's chain state at a finalized height.
///
/// Everything needed to resume WITHOUT replaying history or resyncing from
/// peers for data already held locally. The block bodies themselves are stored
/// separately (keyed by height) so they can be served to peers and replayed;
/// this snapshot carries the derived/auxiliary state that is expensive or
/// impossible to reconstruct without full replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainSnapshot {
    /// Schema version this snapshot was written with. Always [`SCHEMA_VERSION`]
    /// for freshly created snapshots.
    pub schema_version: u32,
    pub finalized_height: u64,
    pub last_finalized_hash: [u8; 32],
    pub state: StateSnapshot,
    /// Equivocation evidence observed but not yet included in a finalized block.
    pub pending_evidence: Vec<EquivocationEvidence>,
    /// Mempool transactions not yet finalized (best-effort resume; also
    /// recoverable via gossip, but persisting avoids silent loss on crash).
    pub mempool: Vec<SignedTransaction>,
}

impl ChainSnapshot {
    /// Construct a snapshot tagged with the current schema version.
    pub fn new(
        finalized_height: u64,
        last_finalized_hash: [u8; 32],
        state: StateSnapshot,
        pending_evidence: Vec<EquivocationEvidence>,
        mempool: Vec<SignedTransaction>,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            finalized_height,
            last_finalized_hash,
            state,
            pending_evidence,
            mempool,
        }
    }
}

impl Encode for ChainSnapshot {
    fn encode(&self, out: &mut Vec<u8>) {
        // Version MUST be first so a decoder can branch before touching the rest.
        self.schema_version.encode(out);
        self.finalized_height.encode(out);
        self.last_finalized_hash.encode(out);
        self.state.encode(out);
        (self.pending_evidence.len() as u32).encode(out);
        for ev in &self.pending_evidence {
            ev.encode(out);
        }
        (self.mempool.len() as u32).encode(out);
        for tx in &self.mempool {
            tx.encode(out);
        }
    }
}

impl ChainSnapshot {
    /// Decode a snapshot, enforcing the schema version before interpreting the
    /// remainder. Unknown versions fail loudly (migration hook).
    pub fn decode(buf: &[u8]) -> Result<Self, StorageError> {
        let (schema_version, mut off) = u32::decode(buf).map_err(StorageError::Decode)?;
        if schema_version != SCHEMA_VERSION {
            return Err(StorageError::UnsupportedSchema {
                found: schema_version,
                supported: SCHEMA_VERSION,
            });
        }
        let (finalized_height, n) = u64::decode(&buf[off..]).map_err(StorageError::Decode)?;
        off += n;
        let (last_finalized_hash, n) =
            <[u8; 32]>::decode(&buf[off..]).map_err(StorageError::Decode)?;
        off += n;
        let (state, n) = StateSnapshot::decode(&buf[off..]).map_err(StorageError::Decode)?;
        off += n;

        let (ev_len, n) = u32::decode(&buf[off..]).map_err(StorageError::Decode)?;
        off += n;
        let mut pending_evidence = Vec::with_capacity(ev_len as usize);
        for _ in 0..ev_len {
            let (ev, n) =
                EquivocationEvidence::decode(&buf[off..]).map_err(StorageError::Decode)?;
            off += n;
            pending_evidence.push(ev);
        }

        let (tx_len, n) = u32::decode(&buf[off..]).map_err(StorageError::Decode)?;
        off += n;
        let mut mempool = Vec::with_capacity(tx_len as usize);
        for _ in 0..tx_len {
            let (tx, n) =
                SignedTransaction::decode(&buf[off..]).map_err(StorageError::Decode)?;
            off += n;
            mempool.push(tx);
        }

        Ok(ChainSnapshot {
            schema_version,
            finalized_height,
            last_finalized_hash,
            state,
            pending_evidence,
            mempool,
        })
    }
}

/// Crash-safe, redb-backed chain store.
pub struct ChainStore {
    db: Database,
}

impl ChainStore {
    /// Open (or create) a store at `path`. The parent directory must exist.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let db = Database::create(path).map_err(db_err!("create database"))?;
        // Ensure tables exist so first-run reads don't error on a missing table.
        let write = db.begin_write().map_err(db_err!("begin init txn"))?;
        {
            write
                .open_table(META_TABLE)
                .map_err(db_err!("open meta table"))?;
            write
                .open_table(BLOCKS_TABLE)
                .map_err(db_err!("open blocks table"))?;
        }
        write.commit().map_err(db_err!("commit init txn"))?;
        Ok(Self { db })
    }

    /// Persist a finalized block and the resulting state snapshot ATOMICALLY.
    ///
    /// Both writes occur in one redb transaction with two-phase commit, so a
    /// crash at any instant leaves the store at either the pre-commit state
    /// (this block absent, prior snapshot intact) or the post-commit state
    /// (this block present, snapshot advanced) — never a mixture.
    pub fn commit_block(
        &self,
        block: &Block,
        snapshot: &ChainSnapshot,
    ) -> Result<(), StorageError> {
        let mut block_bytes = Vec::new();
        block.encode(&mut block_bytes);
        let mut snapshot_bytes = Vec::new();
        snapshot.encode(&mut snapshot_bytes);

        let mut write = self.db.begin_write().map_err(db_err!("begin write txn"))?;
        // Two-phase commit: checksummed slots, most-recent-valid wins on reopen.
        write.set_two_phase_commit(true);
        {
            let mut blocks = write
                .open_table(BLOCKS_TABLE)
                .map_err(db_err!("open blocks table"))?;
            blocks
                .insert(block.header.height, block_bytes.as_slice())
                .map_err(db_err!("insert block"))?;

            let mut meta = write
                .open_table(META_TABLE)
                .map_err(db_err!("open meta table"))?;
            meta.insert(SNAPSHOT_KEY, snapshot_bytes.as_slice())
                .map_err(db_err!("insert snapshot"))?;
        }
        write.commit().map_err(db_err!("commit write txn"))?;
        Ok(())
    }

    /// Load the current chain snapshot, if one has ever been committed.
    pub fn load_snapshot(&self) -> Result<Option<ChainSnapshot>, StorageError> {
        let read = self.db.begin_read().map_err(db_err!("begin read txn"))?;
        let meta = read
            .open_table(META_TABLE)
            .map_err(db_err!("open meta table"))?;
        match meta.get(SNAPSHOT_KEY).map_err(db_err!("get snapshot"))? {
            Some(v) => Ok(Some(ChainSnapshot::decode(v.value())?)),
            None => Ok(None),
        }
    }

    /// Load a single finalized block by height.
    pub fn load_block(&self, height: u64) -> Result<Option<Block>, StorageError> {
        let read = self.db.begin_read().map_err(db_err!("begin read txn"))?;
        let blocks = read
            .open_table(BLOCKS_TABLE)
            .map_err(db_err!("open blocks table"))?;
        match blocks.get(height).map_err(db_err!("get block"))? {
            Some(v) => {
                let (block, _) = Block::decode(v.value()).map_err(StorageError::Decode)?;
                Ok(Some(block))
            }
            None => Ok(None),
        }
    }

    /// Load the contiguous chain `0..=up_to`, verifying every block is present.
    ///
    /// Returns [`StorageError::InconsistentStore`] if any height in range is
    /// missing — which would indicate a torn write that the atomic commit is
    /// designed to prevent, so it is treated as fatal rather than silently
    /// truncating the chain.
    pub fn load_chain(&self, up_to: u64) -> Result<Vec<Block>, StorageError> {
        let read = self.db.begin_read().map_err(db_err!("begin read txn"))?;
        let blocks = read
            .open_table(BLOCKS_TABLE)
            .map_err(db_err!("open blocks table"))?;
        let mut chain = Vec::with_capacity(up_to as usize + 1);
        for height in 0..=up_to {
            match blocks.get(height).map_err(db_err!("get block"))? {
                Some(v) => {
                    let (block, _) = Block::decode(v.value()).map_err(StorageError::Decode)?;
                    chain.push(block);
                }
                None => {
                    return Err(StorageError::InconsistentStore(format!(
                        "missing block at height {height} (chain claims height {up_to})"
                    )));
                }
            }
        }
        Ok(chain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qubit_core::dev_genesis;

    fn genesis_snapshot() -> (Block, ChainSnapshot) {
        let (state, genesis) = dev_genesis();
        let snap = ChainSnapshot::new(
            0,
            genesis.hash(),
            state.export_snapshot(),
            Vec::new(),
            Vec::new(),
        );
        (genesis, snap)
    }

    #[test]
    fn snapshot_roundtrip_through_disk() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = ChainStore::open(tmp.path()).unwrap();
        let (genesis, snap) = genesis_snapshot();
        store.commit_block(&genesis, &snap).unwrap();

        let loaded = store.load_snapshot().unwrap().unwrap();
        assert_eq!(loaded, snap);
        assert_eq!(loaded.schema_version, SCHEMA_VERSION);

        let block = store.load_block(0).unwrap().unwrap();
        assert_eq!(block, genesis);
    }

    #[test]
    fn missing_snapshot_returns_none() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = ChainStore::open(tmp.path()).unwrap();
        assert!(store.load_snapshot().unwrap().is_none());
    }

    #[test]
    fn reopen_preserves_committed_state() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let (genesis, snap) = genesis_snapshot();
        {
            let store = ChainStore::open(&path).unwrap();
            store.commit_block(&genesis, &snap).unwrap();
        }
        // Reopen as a separate handle — simulates process restart.
        let store = ChainStore::open(&path).unwrap();
        assert_eq!(store.load_snapshot().unwrap().unwrap(), snap);
        assert_eq!(store.load_chain(0).unwrap(), vec![genesis]);
    }

    #[test]
    fn unsupported_schema_version_is_rejected() {
        let (_, mut snap) = genesis_snapshot();
        snap.schema_version = 999;
        let mut bytes = Vec::new();
        snap.encode(&mut bytes);
        match ChainSnapshot::decode(&bytes) {
            Err(StorageError::UnsupportedSchema { found: 999, .. }) => {}
            other => panic!("expected UnsupportedSchema, got {other:?}"),
        }
    }

    #[test]
    fn load_chain_detects_missing_block() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = ChainStore::open(tmp.path()).unwrap();
        let (genesis, mut snap) = genesis_snapshot();
        // Claim height 5 but only genesis is stored.
        snap.finalized_height = 5;
        store.commit_block(&genesis, &snap).unwrap();
        match store.load_chain(5) {
            Err(StorageError::InconsistentStore(_)) => {}
            other => panic!("expected InconsistentStore, got {other:?}"),
        }
    }
}
