//! Durable chain snapshot: the canonical, serializable description of a node's
//! chain state at a finalized height.
//!
//! This lives in `qubit-core` (not the storage crate) so that any layer which
//! produces or consumes chain state — consensus emitting a finalized snapshot,
//! storage persisting it, the node resuming from it — depends only on core.
//! Storage remains a pure persistence mechanism (redb tables + atomic commit)
//! operating on this type; it does not own the format.

use crate::codec::{Decode, Encode};
use crate::error::CoreError;
use crate::evidence::EquivocationEvidence;
use crate::state::StateSnapshot;
use crate::transaction::SignedTransaction;

/// On-disk format version. Bump on any breaking change to [`ChainSnapshot`]'s
/// encoding and add a migration path in [`ChainSnapshot::decode`].
pub const SCHEMA_VERSION: u32 = 11;

/// Full durable snapshot of a node's chain state at a finalized height.
///
/// Everything needed to resume WITHOUT replaying history or resyncing from
/// peers for data already held locally. Block bodies are stored separately
/// (keyed by height) so they can be served to peers and replayed; this snapshot
/// carries the derived/auxiliary state that is expensive or impossible to
/// reconstruct without full replay.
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

    /// Decode a snapshot, enforcing the schema version before interpreting the
    /// remainder. Unknown versions fail loudly (migration hook) rather than
    /// silently misinterpreting bytes.
    pub fn decode(buf: &[u8]) -> Result<Self, CoreError> {
        let (schema_version, mut off) = u32::decode(buf)?;
        if schema_version != SCHEMA_VERSION {
            return Err(CoreError::UnsupportedSchema {
                found: schema_version,
                supported: SCHEMA_VERSION,
            });
        }
        let (finalized_height, n) = u64::decode(&buf[off..])?;
        off += n;
        let (last_finalized_hash, n) = <[u8; 32]>::decode(&buf[off..])?;
        off += n;
        let (state, n) = StateSnapshot::decode(&buf[off..])?;
        off += n;

        let (ev_len, n) = u32::decode(&buf[off..])?;
        off += n;
        let mut pending_evidence = Vec::with_capacity(ev_len as usize);
        for _ in 0..ev_len {
            let (ev, n) = EquivocationEvidence::decode(&buf[off..])?;
            off += n;
            pending_evidence.push(ev);
        }

        let (tx_len, n) = u32::decode(&buf[off..])?;
        off += n;
        let mut mempool = Vec::with_capacity(tx_len as usize);
        for _ in 0..tx_len {
            let (tx, n) = SignedTransaction::decode(&buf[off..])?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev_genesis;

    #[test]
    fn snapshot_roundtrip_in_memory() {
        let (state, genesis) = dev_genesis();
        let snap = ChainSnapshot::new(
            0,
            genesis.hash(),
            state.export_snapshot(),
            Vec::new(),
            Vec::new(),
        );
        let mut bytes = Vec::new();
        snap.encode(&mut bytes);
        assert_eq!(ChainSnapshot::decode(&bytes).unwrap(), snap);
    }

    #[test]
    fn unsupported_schema_version_is_rejected() {
        let (state, genesis) = dev_genesis();
        let mut snap = ChainSnapshot::new(
            0,
            genesis.hash(),
            state.export_snapshot(),
            Vec::new(),
            Vec::new(),
        );
        snap.schema_version = 999;
        let mut bytes = Vec::new();
        snap.encode(&mut bytes);
        match ChainSnapshot::decode(&bytes) {
            Err(CoreError::UnsupportedSchema { found: 999, .. }) => {}
            other => panic!("expected UnsupportedSchema, got {other:?}"),
        }
    }
}
