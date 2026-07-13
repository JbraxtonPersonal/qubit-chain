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
use qubit_core::{CoreError, ValidatorSetKeys};

use redb::{Database, ReadableDatabase, TableDefinition};

/// The canonical snapshot format lives in `qubit-core`; storage is a pure
/// persistence mechanism operating on it. Re-exported so existing callers can
/// keep referring to `qubit_storage::{ChainSnapshot, SCHEMA_VERSION}`.
pub use qubit_core::{ChainSnapshot, SCHEMA_VERSION};

/// Metadata table: fixed keys -> encoded blobs. Holds the single current
/// [`ChainSnapshot`] under [`SNAPSHOT_KEY`].
const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
/// Block table: height -> encoded [`Block`].
const BLOCKS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks");

const SNAPSHOT_KEY: &str = "chain_snapshot";
/// Meta key for the durably-embedded validator set (written once, at genesis).
const VALIDATOR_SET_KEY: &str = "validator_set";

/// Errors from the storage layer.
#[derive(Debug)]
pub enum StorageError {
    /// Underlying redb failure (I/O, corruption, lock contention).
    Db(String),
    /// A persisted blob failed to decode into the expected type. This also
    /// carries an unsupported-schema failure surfaced by [`ChainSnapshot::decode`]
    /// (via [`CoreError::UnsupportedSchema`]).
    Decode(CoreError),
    /// Snapshot references a block height whose body is missing (torn write
    /// that should be impossible given the atomic commit — treated as fatal).
    InconsistentStore(String),
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StorageError::Db(e) => write!(f, "storage db error: {e}"),
            StorageError::Decode(e) => write!(f, "storage decode error: {e:?}"),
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

    /// Persist the genesis block, its state snapshot, AND the validator set in
    /// ONE atomic redb transaction.
    ///
    /// The validator set is the chain's root of identity trust; embedding it in
    /// the same crash-safe commit as genesis means a node with valid persisted
    /// genesis is never dependent on an external validator-set file surviving on
    /// disk across restarts. It is written exactly once (immutable for the life
    /// of this 4-validator set), so live block finalization keeps using the
    /// lighter [`commit_block`] path.
    pub fn commit_genesis(
        &self,
        block: &Block,
        snapshot: &ChainSnapshot,
        validator_set: &ValidatorSetKeys,
    ) -> Result<(), StorageError> {
        let mut block_bytes = Vec::new();
        block.encode(&mut block_bytes);
        let mut snapshot_bytes = Vec::new();
        snapshot.encode(&mut snapshot_bytes);
        let mut set_bytes = Vec::new();
        validator_set.encode(&mut set_bytes);

        let mut write = self.db.begin_write().map_err(db_err!("begin write txn"))?;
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
            meta.insert(VALIDATOR_SET_KEY, set_bytes.as_slice())
                .map_err(db_err!("insert validator set"))?;
        }
        write.commit().map_err(db_err!("commit write txn"))?;
        Ok(())
    }

    /// Load the durably-embedded validator set, if genesis was committed with
    /// one (absent only for stores written before validator-set embedding).
    pub fn load_validator_set(&self) -> Result<Option<ValidatorSetKeys>, StorageError> {
        let read = self.db.begin_read().map_err(db_err!("begin read txn"))?;
        let meta = read
            .open_table(META_TABLE)
            .map_err(db_err!("open meta table"))?;
        match meta
            .get(VALIDATOR_SET_KEY)
            .map_err(db_err!("get validator set"))?
        {
            Some(v) => {
                let (set, _) =
                    ValidatorSetKeys::decode(v.value()).map_err(StorageError::Decode)?;
                Ok(Some(set))
            }
            None => Ok(None),
        }
    }

    /// Load the current chain snapshot, if one has ever been committed.
    pub fn load_snapshot(&self) -> Result<Option<ChainSnapshot>, StorageError> {
        let read = self.db.begin_read().map_err(db_err!("begin read txn"))?;
        let meta = read
            .open_table(META_TABLE)
            .map_err(db_err!("open meta table"))?;
        match meta.get(SNAPSHOT_KEY).map_err(db_err!("get snapshot"))? {
            Some(v) => Ok(Some(
                ChainSnapshot::decode(v.value()).map_err(StorageError::Decode)?,
            )),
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
    /// **Not for node startup.** Materializing the full history into a `Vec`
    /// costs ~10–13 KiB per height (ML-DSA commit certificates) and OOMs a
    /// typical 2 GiB validator around height ~100k. Production resume loads only
    /// the tip + snapshot; RPC serves history via [`Self::load_block`].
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
        // A store that never committed genesis has no embedded validator set.
        assert!(store.load_validator_set().unwrap().is_none());
    }

    #[test]
    fn commit_genesis_embeds_validator_set_atomically() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let (genesis, snap) = genesis_snapshot();
        let set = qubit_core::ValidatorSetKeys::dev_derived();
        {
            let store = ChainStore::open(&path).unwrap();
            store.commit_genesis(&genesis, &snap, &set).unwrap();
        }
        // Reopen: validator set survives restart alongside block + snapshot.
        let store = ChainStore::open(&path).unwrap();
        assert_eq!(store.load_snapshot().unwrap().unwrap(), snap);
        assert_eq!(store.load_block(0).unwrap().unwrap(), genesis);
        assert_eq!(store.load_validator_set().unwrap().unwrap(), set);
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

    // Schema-version rejection is owned by `qubit_core::snapshot` and covered by
    // its unit test; the store surfaces it as `StorageError::Decode`.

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
