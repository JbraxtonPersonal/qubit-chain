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
//! # What is kept
//! A block carries its own finality certificate and also the one of the block
//! before it. ML-DSA signatures make each copy about 3.3 KB per validator, so
//! once a block has a successor its own copy is dropped and
//! [`ChainStore::load_block`] rebuilds it from the successor. Blocks older than
//! the node's [`HistoryPolicy`] are deleted.
//!
//! # Schema versioning
//! Every [`ChainSnapshot`] is prefixed with [`SCHEMA_VERSION`]. Loading a
//! snapshot with an unknown version fails loudly rather than silently
//! misinterpreting bytes — the hook point for future migrations (tokenomics
//! finalization, genesis distribution, contract state, etc.).

use std::path::Path;
use std::sync::Mutex;

use qubit_core::block::Block;
use qubit_core::codec::{Decode, Encode};
use qubit_core::protocol::STAKING_VERSION;
use qubit_core::{CoreError, ProposalRecord, ValidatorSetKeys, VoteRecord, VoteSlot};

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};

macro_rules! db_err {
    ($e:expr) => {
        |err| StorageError::Db(format!("{}: {err}", $e))
    };
}

mod history;
use history::{write_state_copy, STATE_TABLE};
pub use history::{
    HistoryInfo, HistoryPolicy, StateCopy, DEFAULT_KEEP_BLOCKS, STATE_COPIES, STATE_COPY_EVERY,
};

/// The canonical snapshot format lives in `qubit-core`; storage is a pure
/// persistence mechanism operating on it. Re-exported so existing callers can
/// keep referring to `qubit_storage::{ChainSnapshot, SCHEMA_VERSION}`.
pub use qubit_core::{ChainSnapshot, SCHEMA_VERSION};

/// Metadata table: fixed keys -> encoded blobs. Holds the single current
/// [`ChainSnapshot`] under [`SNAPSHOT_KEY`].
const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
/// Block table: height -> encoded [`Block`].
const BLOCKS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks");

/// Vote journal: [`VoteSlot::to_key`] -> 32-byte block hash. Written before a
/// vote is signed; pruned in the same transaction that commits the height.
const VOTE_JOURNAL_TABLE: TableDefinition<u128, &[u8]> = TableDefinition::new("vote_journal");

const SNAPSHOT_KEY: &str = "chain_snapshot";
/// Meta key for the durably-embedded validator set (written once, at genesis).
const VALIDATOR_SET_KEY: &str = "validator_set";

/// Meta key for the next height whose duplicate certificate is still to be
/// dropped (u64, little endian). Lets a store written before this existed be
/// worked through a little at a time.
const CERT_CURSOR_KEY: &str = "cert_cursor";

/// Old blocks tidied per commit. More than one, so a store with a backlog
/// catches up while the chain runs; bounded, so no single commit is slow.
const CERTS_PER_COMMIT: u64 = 16;
/// Old blocks deleted per commit when history is limited. Same reasoning.
const DELETES_PER_COMMIT: usize = 64;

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
    /// A write would contradict something already durably recorded: a different
    /// vote for a slot already signed, or a different block at a finalized
    /// height. Refused outright, never overwritten.
    Conflict(String),
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StorageError::Db(e) => write!(f, "storage db error: {e}"),
            StorageError::Decode(e) => write!(f, "storage decode error: {e:?}"),
            StorageError::InconsistentStore(e) => write!(f, "inconsistent store: {e}"),
            StorageError::Conflict(e) => write!(f, "conflicting write refused: {e}"),
        }
    }
}

impl std::error::Error for StorageError {}

/// Default cap on redb's in-memory page cache (64 MiB).
pub const DEFAULT_DB_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Crash-safe, redb-backed chain store.
pub struct ChainStore {
    db: Database,
    history: Mutex<HistoryPolicy>,
}

/// Whether `next` proves `block` final to anyone who asks, so that `block`'s own
/// certificate need not be stored.
///
/// Under staking both certificates are checked against the same epoch set by
/// the same rules. Before staking they are not quite: a validator slashed by
/// `block` may appear in the later copy and would be refused in `block`'s own.
/// There the copy is dropped only when it adds no signer.
fn next_certifies(block: &Block, next: &Block) -> bool {
    let votes = &next.last_commit_precommits;
    next.header.prev_hash == block.hash()
        && !votes.is_empty()
        && (block.header.protocol_version >= STAKING_VERSION
            || votes.iter().all(|v| {
                block
                    .commit_participants
                    .contains(v.vote.validator as usize)
            }))
}

/// Put back the certificate dropped from `block`, using the copy in `next`.
fn restore_certificate(block: &mut Block, next: &Block) {
    // The stored bitmap keeps its length (it depends on the size of the
    // validator set); only the marks change to match the signatures.
    for id in block.commit_participants.ids().collect::<Vec<_>>() {
        block.commit_participants.clear(id);
    }
    for signed in &next.last_commit_precommits {
        block
            .commit_participants
            .set(signed.vote.validator as usize);
    }
    block.commit_precommits = next.last_commit_precommits.clone();
}

/// Decode the block stored at `height`, exactly as stored.
fn read_stored(
    blocks: &impl ReadableTable<u64, &'static [u8]>,
    height: u64,
) -> Result<Option<Block>, StorageError> {
    match blocks.get(height).map_err(db_err!("get block"))? {
        Some(v) => {
            let (block, _) = Block::decode(v.value()).map_err(StorageError::Decode)?;
            Ok(Some(block))
        }
        None => Ok(None),
    }
}

/// Decode the block at `height` with its certificate, wherever that is stored.
fn read_whole(
    blocks: &impl ReadableTable<u64, &'static [u8]>,
    height: u64,
) -> Result<Option<Block>, StorageError> {
    let Some(mut block) = read_stored(blocks, height)? else {
        return Ok(None);
    };
    // Genesis has no certificate to restore.
    if height > 0 && block.commit_precommits.is_empty() {
        if let Some(next) = read_stored(blocks, height + 1)? {
            restore_certificate(&mut block, &next);
        }
    }
    Ok(Some(block))
}

impl ChainStore {
    /// Open (or create) a store at `path` with the default page-cache cap
    /// ([`DEFAULT_DB_CACHE_BYTES`]). The parent directory must exist.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::open_with_cache(path, DEFAULT_DB_CACHE_BYTES)
    }

    /// Like [`ChainStore::open`] but with an explicit redb page-cache cap.
    ///
    /// redb's own default is 1 GiB, which on a small validator host grows
    /// with the database until the kernel OOM-kills the node (testnet
    /// outage, Dec 2026). The cache only speeds up reads, so capping it
    /// costs nothing in correctness.
    pub fn open_with_cache(
        path: impl AsRef<Path>,
        cache_bytes: usize,
    ) -> Result<Self, StorageError> {
        let db = Database::builder()
            .set_cache_size(cache_bytes)
            .create(path)
            .map_err(db_err!("create database"))?;
        // Ensure tables exist so first-run reads don't error on a missing table.
        let write = db.begin_write().map_err(db_err!("begin init txn"))?;
        {
            write
                .open_table(META_TABLE)
                .map_err(db_err!("open meta table"))?;
            write
                .open_table(BLOCKS_TABLE)
                .map_err(db_err!("open blocks table"))?;
            write
                .open_table(VOTE_JOURNAL_TABLE)
                .map_err(db_err!("open vote journal table"))?;
            write
                .open_table(STATE_TABLE)
                .map_err(db_err!("open state copies"))?;
        }
        write.commit().map_err(db_err!("commit init txn"))?;
        Ok(Self {
            db,
            history: Mutex::new(HistoryPolicy::default()),
        })
    }

    /// Choose how much of the past to keep, from the next commit on.
    pub fn set_history(&self, policy: HistoryPolicy) {
        *self.history.lock().unwrap_or_else(|p| p.into_inner()) = policy;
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

        if snapshot.finalized_height != block.header.height
            || snapshot.last_finalized_hash != block.hash()
        {
            return Err(StorageError::InconsistentStore(format!(
                "snapshot (height {}) does not describe block {}",
                snapshot.finalized_height, block.header.height
            )));
        }

        let mut write = self.db.begin_write().map_err(db_err!("begin write txn"))?;
        // Two-phase commit: checksummed slots, most-recent-valid wins on reopen.
        write.set_two_phase_commit(true);
        {
            let mut blocks = write
                .open_table(BLOCKS_TABLE)
                .map_err(db_err!("open blocks table"))?;

            // The chain on disk only ever grows by one block that extends the
            // last one. A replay of a block already stored is a harmless no-op;
            // anything else that disagrees with what is stored is refused
            // rather than overwritten.
            let stored_head = {
                let meta = write
                    .open_table(META_TABLE)
                    .map_err(db_err!("open meta table"))?;
                let head = match meta.get(SNAPSHOT_KEY).map_err(db_err!("get snapshot"))? {
                    Some(v) => {
                        Some(ChainSnapshot::decode(v.value()).map_err(StorageError::Decode)?)
                    }
                    None => None,
                };
                head
            };
            if let Some(head) = stored_head {
                let height = block.header.height;
                if height <= head.finalized_height {
                    let same = match blocks.get(height).map_err(db_err!("get block"))? {
                        Some(v) => Block::decode(v.value())
                            .map(|(old, _)| old.hash() == block.hash())
                            .unwrap_or(false),
                        None => false,
                    };
                    if same {
                        return Ok(());
                    }
                    return Err(StorageError::Conflict(format!(
                        "block at height {height} differs from the finalized one"
                    )));
                }
                if height != head.finalized_height + 1 {
                    return Err(StorageError::InconsistentStore(format!(
                        "block {height} would leave a gap after height {}",
                        head.finalized_height
                    )));
                }
                if block.header.prev_hash != head.last_finalized_hash {
                    return Err(StorageError::Conflict(format!(
                        "block {height} does not extend the stored chain"
                    )));
                }
            }

            blocks
                .insert(block.header.height, block_bytes.as_slice())
                .map_err(db_err!("insert block"))?;

            let mut meta = write
                .open_table(META_TABLE)
                .map_err(db_err!("open meta table"))?;
            meta.insert(SNAPSHOT_KEY, snapshot_bytes.as_slice())
                .map_err(db_err!("insert snapshot"))?;

            let height = block.header.height;
            let policy = *self.history.lock().unwrap_or_else(|p| p.into_inner());
            if policy.state_every > 0 && height > 0 && height % policy.state_every == 0 {
                let mut states = write
                    .open_table(STATE_TABLE)
                    .map_err(db_err!("open state copies"))?;
                write_state_copy(&mut states, height, &snapshot.state)?;
            }
            let oldest_kept = policy.oldest_kept(height);
            let too_old: Vec<u64> = blocks
                .range(1..oldest_kept)
                .map_err(db_err!("scan old blocks"))?
                .take(DELETES_PER_COMMIT)
                .map(|entry| entry.map(|(h, _)| h.value()))
                .collect::<Result<_, _>>()
                .map_err(db_err!("read old blocks"))?;
            for old in too_old {
                blocks.remove(old).map_err(db_err!("delete old block"))?;
            }

            // Only blocks that have a successor on disk, so never the tip: the
            // node needs the tip's own certificate to build the next proposal.
            let cursor = match meta
                .get(CERT_CURSOR_KEY)
                .map_err(db_err!("get certificate cursor"))?
            {
                Some(v) => u64::from_le_bytes(v.value().try_into().map_err(|_| {
                    StorageError::InconsistentStore("malformed certificate cursor".into())
                })?),
                None => 1,
            }
            .max(oldest_kept);
            let end = height.min(cursor.saturating_add(CERTS_PER_COMMIT));
            for old in cursor..end {
                let (Some(mut stored), Some(next)) =
                    (read_stored(&blocks, old)?, read_stored(&blocks, old + 1)?)
                else {
                    continue;
                };
                if !stored.commit_precommits.is_empty() && next_certifies(&stored, &next) {
                    stored.commit_precommits.clear();
                    let mut bytes = Vec::new();
                    stored.encode(&mut bytes);
                    blocks
                        .insert(old, bytes.as_slice())
                        .map_err(db_err!("rewrite block"))?;
                }
            }
            meta.insert(CERT_CURSOR_KEY, end.max(cursor).to_le_bytes().as_slice())
                .map_err(db_err!("insert certificate cursor"))?;

            // Votes for this height and below can no longer matter once the
            // block is final; dropping them atomically with the block keeps the
            // journal from growing without bound.
            let mut journal = write
                .open_table(VOTE_JOURNAL_TABLE)
                .map_err(db_err!("open vote journal table"))?;
            let finished: Vec<u128> = journal
                .range(..=VoteSlot::last_key_of_height(block.header.height))
                .map_err(db_err!("scan vote journal"))?
                .map(|entry| entry.map(|(k, _)| k.value()))
                .collect::<Result<_, _>>()
                .map_err(db_err!("read vote journal"))?;
            for key in finished {
                journal.remove(key).map_err(db_err!("prune vote journal"))?;
            }
        }
        write.commit().map_err(db_err!("commit write txn"))?;
        Ok(())
    }

    /// Durably record what this validator is about to sign. Returns only after
    /// the record has been committed (redb fsyncs on commit), because the vote
    /// must not leave the process before this is safe on disk.
    pub fn record_vote(&self, record: &VoteRecord) -> Result<(), StorageError> {
        let write = self.db.begin_write().map_err(db_err!("begin write txn"))?;
        {
            let mut journal = write
                .open_table(VOTE_JOURNAL_TABLE)
                .map_err(db_err!("open vote journal table"))?;
            // One vote per slot, ever. The engine keeps the same rule in memory;
            // enforcing it here too means a bug above this layer cannot make a
            // validator sign two different votes for one slot.
            let key = record.slot.to_key();
            if let Some(existing) = journal.get(key).map_err(db_err!("read vote record"))? {
                if existing.value() == record.block_hash.as_slice() {
                    return Ok(());
                }
                return Err(StorageError::Conflict(
                    "a different vote is already recorded for this slot".into(),
                ));
            }
            journal
                .insert(key, record.block_hash.as_slice())
                .map_err(db_err!("insert vote record"))?;
        }
        write.commit().map_err(db_err!("commit vote record"))?;
        Ok(())
    }

    /// Durably record the block this validator is about to sign a proposal
    /// for. Same guarantee as `record_vote`: one proposal per round, ever.
    pub fn record_proposal(&self, record: &ProposalRecord) -> Result<(), StorageError> {
        let write = self.db.begin_write().map_err(db_err!("begin write txn"))?;
        {
            let mut journal = write
                .open_table(VOTE_JOURNAL_TABLE)
                .map_err(db_err!("open vote journal table"))?;
            let key = ProposalRecord::key(record.height, record.round);
            if let Some(existing) = journal.get(key).map_err(db_err!("read proposal record"))? {
                if existing.value() == record.block_hash.as_slice() {
                    return Ok(());
                }
                return Err(StorageError::Conflict(
                    "a different proposal is already recorded for this round".into(),
                ));
            }
            journal
                .insert(key, record.block_hash.as_slice())
                .map_err(db_err!("insert proposal record"))?;
        }
        write.commit().map_err(db_err!("commit proposal record"))?;
        Ok(())
    }

    /// Every journaled proposal at `min_height` or later.
    pub fn load_proposal_records(
        &self,
        min_height: u64,
    ) -> Result<Vec<ProposalRecord>, StorageError> {
        let read = self.db.begin_read().map_err(db_err!("begin read txn"))?;
        let journal = read
            .open_table(VOTE_JOURNAL_TABLE)
            .map_err(db_err!("open vote journal table"))?;
        let start = if min_height == 0 {
            0
        } else {
            VoteSlot::last_key_of_height(min_height.saturating_sub(1)) + 1
        };
        let mut records = Vec::new();
        for entry in journal
            .range(start..)
            .map_err(db_err!("scan vote journal"))?
        {
            let (key, value) = entry.map_err(db_err!("read vote journal"))?;
            if !ProposalRecord::is_proposal_key(key.value()) {
                continue;
            }
            let block_hash: [u8; 32] = value.value().try_into().map_err(|_| {
                StorageError::InconsistentStore("vote journal has a malformed hash".into())
            })?;
            records.push(
                ProposalRecord::from_key(key.value(), block_hash).ok_or_else(|| {
                    StorageError::InconsistentStore("vote journal has an unreadable key".into())
                })?,
            );
        }
        Ok(records)
    }

    /// Every journaled vote at `min_height` or later, used to rebuild the
    /// engine's memory of what it already signed after a restart.
    pub fn load_vote_records(&self, min_height: u64) -> Result<Vec<VoteRecord>, StorageError> {
        let read = self.db.begin_read().map_err(db_err!("begin read txn"))?;
        let journal = read
            .open_table(VOTE_JOURNAL_TABLE)
            .map_err(db_err!("open vote journal table"))?;
        let first = VoteSlot::last_key_of_height(min_height.saturating_sub(1));
        let start = if min_height == 0 { 0 } else { first + 1 };
        let mut records = Vec::new();
        for entry in journal
            .range(start..)
            .map_err(db_err!("scan vote journal"))?
        {
            let (key, value) = entry.map_err(db_err!("read vote journal"))?;
            if ProposalRecord::is_proposal_key(key.value()) {
                continue;
            }
            let slot = VoteSlot::from_key(key.value()).ok_or_else(|| {
                StorageError::InconsistentStore("vote journal has an unreadable key".into())
            })?;
            let block_hash: [u8; 32] = value.value().try_into().map_err(|_| {
                StorageError::InconsistentStore("vote journal has a malformed hash".into())
            })?;
            records.push(VoteRecord { slot, block_hash });
        }
        Ok(records)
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
                let (set, _) = ValidatorSetKeys::decode(v.value()).map_err(StorageError::Decode)?;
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

    /// Height of the newest block that is safely on disk, if any.
    ///
    /// The engine can be a block ahead of this while that block is being
    /// written. Anything that tells other nodes how far this one has got should
    /// report this height, since it is the one that can actually be served and
    /// that survives a crash.
    pub fn durable_height(&self) -> Result<Option<u64>, StorageError> {
        let read = self.db.begin_read().map_err(db_err!("begin read txn"))?;
        let blocks = read
            .open_table(BLOCKS_TABLE)
            .map_err(db_err!("open blocks table"))?;
        let last = blocks.last().map_err(db_err!("read newest block"))?;
        Ok(last.map(|(height, _)| height.value()))
    }

    /// Load a single finalized block by height.
    pub fn load_block(&self, height: u64) -> Result<Option<Block>, StorageError> {
        let read = self.db.begin_read().map_err(db_err!("begin read txn"))?;
        let blocks = read
            .open_table(BLOCKS_TABLE)
            .map_err(db_err!("open blocks table"))?;
        read_whole(&blocks, height)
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
            match read_whole(&blocks, height)? {
                Some(block) => chain.push(block),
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

    fn proposal(height: u64, round: u32, byte: u8) -> ProposalRecord {
        ProposalRecord {
            height,
            round,
            block_hash: [byte; 32],
        }
    }

    #[test]
    fn proposals_are_kept_once_per_round_and_stay_out_of_the_vote_list() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = ChainStore::open(tmp.path()).unwrap();
        store.record_proposal(&proposal(4, 0, 1)).unwrap();
        store.record_proposal(&proposal(4, 0, 1)).unwrap();
        assert!(matches!(
            store.record_proposal(&proposal(4, 0, 2)),
            Err(StorageError::Conflict(_))
        ));
        store.record_proposal(&proposal(4, 1, 2)).unwrap();
        store.record_proposal(&proposal(5, 0, 3)).unwrap();
        store
            .record_vote(&vote(4, 0, qubit_core::VoteType::Prevote, 1))
            .unwrap();

        assert_eq!(
            store.load_proposal_records(4).unwrap(),
            vec![proposal(4, 0, 1), proposal(4, 1, 2), proposal(5, 0, 3)]
        );
        assert_eq!(
            store.load_proposal_records(5).unwrap(),
            vec![proposal(5, 0, 3)]
        );
        // The vote list is unchanged by proposals sharing the table.
        assert_eq!(store.load_vote_records(0).unwrap().len(), 1);
    }

    fn vote(height: u64, round: u32, vote_type: qubit_core::VoteType, byte: u8) -> VoteRecord {
        VoteRecord {
            slot: VoteSlot {
                height,
                round,
                vote_type,
            },
            block_hash: [byte; 32],
        }
    }

    #[test]
    fn vote_journal_survives_reopen() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let first = vote(3, 0, qubit_core::VoteType::Prevote, 7);
        let second = vote(3, 1, qubit_core::VoteType::Precommit, 9);
        {
            let store = ChainStore::open(tmp.path()).unwrap();
            store.record_vote(&first).unwrap();
            store.record_vote(&second).unwrap();
        }
        let store = ChainStore::open(tmp.path()).unwrap();
        assert_eq!(store.load_vote_records(0).unwrap(), vec![first, second]);
    }

    #[test]
    fn load_vote_records_skips_finished_heights() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = ChainStore::open(tmp.path()).unwrap();
        let old = vote(2, 0, qubit_core::VoteType::Prevote, 1);
        let live = vote(3, 0, qubit_core::VoteType::Prevote, 2);
        store.record_vote(&old).unwrap();
        store.record_vote(&live).unwrap();
        assert_eq!(store.load_vote_records(3).unwrap(), vec![live]);
    }

    #[test]
    fn committing_a_block_prunes_its_votes_and_older_ones() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = ChainStore::open(tmp.path()).unwrap();
        let (genesis, snap) = genesis_snapshot();
        let at_genesis = vote(0, 0, qubit_core::VoteType::Prevote, 1);
        let next = vote(1, 0, qubit_core::VoteType::Prevote, 2);
        store.record_vote(&at_genesis).unwrap();
        store.record_vote(&next).unwrap();
        store.commit_block(&genesis, &snap).unwrap();
        assert_eq!(store.load_vote_records(0).unwrap(), vec![next]);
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
        // Claim height 5 but only genesis is stored. The store refuses to write
        // such a pair, so corrupt it behind the API's back.
        snap.finalized_height = 5;
        store
            .commit_genesis(
                &genesis,
                &snap,
                &qubit_core::ValidatorSetKeys::dev_derived(),
            )
            .unwrap();
        match store.load_chain(5) {
            Err(StorageError::InconsistentStore(_)) => {}
            other => panic!("expected InconsistentStore, got {other:?}"),
        }
    }

    #[test]
    fn a_second_different_vote_for_a_slot_is_refused() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = ChainStore::open(tmp.path()).unwrap();
        let first = vote(3, 0, qubit_core::VoteType::Precommit, 1);
        let different = vote(3, 0, qubit_core::VoteType::Precommit, 2);
        store.record_vote(&first).unwrap();
        // Same vote again is fine (idempotent); a different one is not.
        store.record_vote(&first).unwrap();
        assert!(matches!(
            store.record_vote(&different),
            Err(StorageError::Conflict(_))
        ));
        assert_eq!(store.load_vote_records(0).unwrap(), vec![first]);
    }

    #[test]
    fn a_block_that_leaves_a_gap_or_disagrees_with_the_snapshot_is_refused() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = ChainStore::open(tmp.path()).unwrap();
        let (genesis, snap) = genesis_snapshot();
        store.commit_block(&genesis, &snap).unwrap();

        // Snapshot says height 0 but the block is height 2.
        let mut skipped = genesis.clone();
        skipped.header.height = 2;
        assert!(matches!(
            store.commit_block(&skipped, &snap),
            Err(StorageError::InconsistentStore(_))
        ));
        assert_eq!(store.load_snapshot().unwrap().unwrap(), snap);
    }

    #[test]
    fn replaying_the_stored_block_changes_nothing_and_a_different_one_is_refused() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = ChainStore::open(tmp.path()).unwrap();
        let (genesis, snap) = genesis_snapshot();
        store.commit_block(&genesis, &snap).unwrap();
        store.commit_block(&genesis, &snap).unwrap();

        let mut other = genesis.clone();
        other.header.timestamp += 1;
        let mut other_snap = snap.clone();
        other_snap.last_finalized_hash = other.hash();
        assert!(matches!(
            store.commit_block(&other, &other_snap),
            Err(StorageError::Conflict(_))
        ));
        assert_eq!(store.load_block(0).unwrap().unwrap(), genesis);
    }

    #[test]
    fn durable_height_follows_what_was_committed() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = ChainStore::open(tmp.path()).unwrap();
        assert_eq!(store.durable_height().unwrap(), None);
        let (genesis, snap) = genesis_snapshot();
        store.commit_block(&genesis, &snap).unwrap();
        assert_eq!(store.durable_height().unwrap(), Some(0));
    }

    #[test]
    fn open_with_small_cache_roundtrips() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = ChainStore::open_with_cache(tmp.path(), 1024 * 1024).unwrap();
        assert!(store.load_snapshot().unwrap().is_none());
    }

    fn precommits(block: &Block, signers: &[u8]) -> Vec<qubit_core::SignedVote> {
        signers
            .iter()
            .map(|&validator| qubit_core::SignedVote {
                vote: qubit_core::Vote {
                    vote_type: qubit_core::VoteType::Precommit,
                    height: block.header.height,
                    round: 0,
                    block_hash: block.hash(),
                    validator,
                },
                signature: [validator; qubit_crypto::DSA_SIG_LEN],
            })
            .collect()
    }

    /// Commit heights 1..=`tip` on top of what is stored. Each block is final
    /// by `own` signers, and the next block's proposer saw it signed by `seen`.
    fn extend(store: &ChainStore, version: u32, tip: u64, own: &[u8], seen: &[u8]) -> Vec<Block> {
        let mut snap = store.load_snapshot().unwrap().unwrap();
        let mut prev = store.load_block(snap.finalized_height).unwrap().unwrap();
        let mut written = Vec::new();
        for height in prev.header.height + 1..=tip {
            let mut block = prev.clone();
            block.header.protocol_version = version;
            block.header.height = height;
            block.header.prev_hash = prev.hash();
            block.last_commit_precommits = if height > 1 {
                precommits(&prev, seen)
            } else {
                Vec::new()
            };
            block.commit_participants = qubit_core::ValidatorBitmap::empty(4);
            for &id in own {
                block.commit_participants.set(id as usize);
            }
            block.commit_precommits = precommits(&block, own);
            snap.finalized_height = height;
            snap.last_finalized_hash = block.hash();
            store.commit_block(&block, &snap).unwrap();
            written.push(block.clone());
            prev = block;
        }
        written
    }

    fn store_with_genesis(tmp: &tempfile::NamedTempFile) -> ChainStore {
        let store = ChainStore::open(tmp.path()).unwrap();
        let (genesis, snap) = genesis_snapshot();
        store.commit_block(&genesis, &snap).unwrap();
        store
    }

    /// The block exactly as it sits on disk.
    fn stored(store: &ChainStore, height: u64) -> Option<Block> {
        let read = store.db.begin_read().unwrap();
        read_stored(&read.open_table(BLOCKS_TABLE).unwrap(), height).unwrap()
    }

    #[test]
    fn each_certificate_is_stored_once_and_read_back_whole() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = store_with_genesis(&tmp);
        let written = extend(&store, STAKING_VERSION, 6, &[0, 1, 2, 3], &[0, 1, 2, 3]);
        for block in &written {
            let height = block.header.height;
            let dropped = stored(&store, height).unwrap().commit_precommits.is_empty();
            assert_eq!(dropped, height < 6, "height {height}");
            assert_eq!(&store.load_block(height).unwrap().unwrap(), block);
        }
        assert_eq!(store.load_chain(6).unwrap()[1..], written[..]);
    }

    #[test]
    fn a_rebuilt_certificate_names_the_signers_it_really_has() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = store_with_genesis(&tmp);
        // This node saw 0, 1, 2 sign; the next proposer saw 1, 2, 3.
        extend(&store, STAKING_VERSION, 3, &[0, 1, 2], &[1, 2, 3]);
        let block = store.load_block(1).unwrap().unwrap();
        assert_eq!(
            block.commit_participants.ids().collect::<Vec<_>>(),
            [1, 2, 3]
        );
        assert_eq!(block.commit_precommits, precommits(&block, &[1, 2, 3]));
        assert!(block.commit_participants.is_canonical_for(4));
    }

    #[test]
    fn before_staking_a_copy_with_an_extra_signer_does_not_replace_the_original() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = store_with_genesis(&tmp);
        let written = extend(&store, STAKING_VERSION - 1, 3, &[0, 1, 2], &[1, 2, 3]);
        assert_eq!(stored(&store, 1).unwrap(), written[0]);
    }

    #[test]
    fn a_store_from_before_this_existed_is_worked_through() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = store_with_genesis(&tmp);
        let written = extend(&store, STAKING_VERSION, 40, &[0, 1, 2], &[0, 1, 2]);
        // Put the store back the way an older build leaves it.
        let write = store.db.begin_write().unwrap();
        {
            let mut blocks = write.open_table(BLOCKS_TABLE).unwrap();
            for block in &written {
                let mut bytes = Vec::new();
                block.encode(&mut bytes);
                blocks
                    .insert(block.header.height, bytes.as_slice())
                    .unwrap();
            }
            let mut meta = write.open_table(META_TABLE).unwrap();
            meta.remove(CERT_CURSOR_KEY).unwrap();
        }
        write.commit().unwrap();

        extend(&store, STAKING_VERSION, 44, &[0, 1, 2], &[0, 1, 2]);
        for height in 1..44 {
            let block = stored(&store, height).unwrap();
            assert!(block.commit_precommits.is_empty(), "height {height}");
        }
        assert_eq!(store.load_chain(40).unwrap()[1..], written[..]);
    }

    #[test]
    fn limited_history_deletes_old_blocks_but_not_genesis() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = store_with_genesis(&tmp);
        let mut written = extend(&store, STAKING_VERSION, 100, &[0, 1, 2], &[0, 1, 2]);
        store.set_history(HistoryPolicy {
            keep_blocks: Some(5),
            state_every: 0,
        });
        written.extend(extend(&store, STAKING_VERSION, 110, &[0, 1, 2], &[0, 1, 2]));

        assert!(store.load_block(0).unwrap().is_some());
        for height in 1..=105 {
            assert_eq!(store.load_block(height).unwrap(), None, "height {height}");
        }
        for block in &written[105..] {
            let height = block.header.height;
            assert_eq!(&store.load_block(height).unwrap().unwrap(), block);
        }
    }

    fn every(state_every: u64, keep: u64) -> HistoryPolicy {
        HistoryPolicy {
            keep_blocks: Some(keep),
            state_every,
        }
    }

    #[test]
    fn state_copies_are_taken_on_schedule_and_only_the_newest_kept() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = store_with_genesis(&tmp);
        store.set_history(every(10, 40));
        let written = extend(&store, STAKING_VERSION, 75, &[0, 1, 2], &[0, 1, 2]);

        let info = store.history_info().unwrap();
        assert_eq!(info.oldest_block, 36);
        let heights: Vec<u64> = info.states.iter().map(|s| s.height).collect();
        assert_eq!(heights, [50, 60, 70]);
        assert_eq!(info.states[0].block_hash, written[49].hash());

        // The pieces join up into the state itself.
        let bytes: Vec<u8> = (0..info.states[0].pieces)
            .flat_map(|piece| store.state_piece(50, piece).unwrap().unwrap())
            .collect();
        let (state, _) = qubit_core::StateSnapshot::decode(&bytes).unwrap();
        assert_eq!(state, store.load_snapshot().unwrap().unwrap().state);
        assert_eq!(store.state_piece(40, 0).unwrap(), None);
    }

    #[test]
    fn an_installed_checkpoint_replaces_the_chain_but_not_the_votes() {
        let source_file = tempfile::NamedTempFile::new().unwrap();
        let source = store_with_genesis(&source_file);
        extend(&source, STAKING_VERSION, 30, &[0, 1, 2], &[0, 1, 2]);
        let tip = source.load_block(30).unwrap().unwrap();
        let snapshot = source.load_snapshot().unwrap().unwrap();

        let tmp = tempfile::NamedTempFile::new().unwrap();
        {
            let store = store_with_genesis(&tmp);
            store.set_history(every(10, 40));
            extend(&store, STAKING_VERSION, 12, &[0, 1, 2], &[0, 1, 2]);
            let signed = vote(31, 0, qubit_core::VoteType::Precommit, 7);
            store.record_vote(&signed).unwrap();
            store.install_checkpoint(&tip, &snapshot).unwrap();
        }

        let store = ChainStore::open(tmp.path()).unwrap();
        store.set_history(every(10, 40));
        assert_eq!(store.load_snapshot().unwrap().unwrap(), snapshot);
        assert_eq!(store.load_block(12).unwrap(), None);
        assert_eq!(store.load_vote_records(31).unwrap().len(), 1);
        // It can pass the copy on at once, and the chain carries on from it.
        let info = store.history_info().unwrap();
        assert_eq!((info.oldest_block, info.states[0].height), (30, 30));
        extend(&store, STAKING_VERSION, 35, &[0, 1, 2], &[0, 1, 2]);
        assert_eq!(store.durable_height().unwrap(), Some(35));
    }
}
