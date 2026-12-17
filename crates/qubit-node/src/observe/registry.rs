//! Shared observability handle: the single place that holds runtime-observed
//! facts the consensus engine does not itself own — peer connectivity, sync
//! target, and the slashing tally.
//!
//! The runtime is the sole writer (it sees gossip peers, peer heights, and
//! finalized blocks); the status RPC handler, the `/metrics` HTTP endpoint, and
//! the periodic health log are readers. Keeping one writer and shared readers is
//! what makes the logs and the endpoint agree by construction rather than each
//! recomputing peer/sync/slash state independently.

use qubit_core::Amount;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use qubit_core::VALIDATOR_COUNT;

use super::slashing::{SlashEvent, SlashSummary, SlashWatcher};

/// Observed mean block time on the dev testnet (~2.6s). Used only for stall
/// detection — not a consensus parameter.
pub const EXPECTED_BLOCK_INTERVAL: Duration = Duration::from_millis(2600);
/// Finalization is considered stalled when height has not advanced for this many
/// expected block intervals (~31s at the default interval).
pub const STALL_TOLERANCE_MULTIPLIER: u32 = 12;

/// Process-wide observability state, shared behind an `Arc`.
pub struct HealthRegistry {
    connected_peers: AtomicUsize,
    known_peers: AtomicUsize,
    /// Highest finalized height reported by any reachable peer (0 if none).
    peer_max_height: AtomicU64,
    slash: Mutex<SlashState>,
    liveness: Mutex<LivenessState>,
}

struct LivenessState {
    last_height: u64,
    last_advanced: Instant,
}

struct SlashState {
    watcher: SlashWatcher,
    summary: SlashSummary,
    /// Highest finalized height already fed to the watcher — guards against
    /// double-counting when the same block is observed on more than one path.
    last_height: u64,
}

impl HealthRegistry {
    /// Create a registry seeded with the bonds already in effect so the slash
    /// watcher does not report the genesis/resume baseline as slashes.
    pub fn new(initial_bonds: [Amount; VALIDATOR_COUNT]) -> Self {
        Self {
            connected_peers: AtomicUsize::new(0),
            known_peers: AtomicUsize::new(0),
            peer_max_height: AtomicU64::new(0),
            slash: Mutex::new(SlashState {
                watcher: SlashWatcher::new(initial_bonds),
                summary: SlashSummary::default(),
                last_height: 0,
            }),
            liveness: Mutex::new(LivenessState {
                last_height: 0,
                last_advanced: Instant::now(),
            }),
        }
    }

    pub fn set_peer_counts(&self, connected: usize, known: usize) {
        self.connected_peers.store(connected, Ordering::Relaxed);
        self.known_peers.store(known, Ordering::Relaxed);
    }

    pub fn set_peer_max_height(&self, height: u64) {
        self.peer_max_height.store(height, Ordering::Relaxed);
    }

    pub fn connected_peers(&self) -> usize {
        self.connected_peers.load(Ordering::Relaxed)
    }

    pub fn known_peers(&self) -> usize {
        self.known_peers.load(Ordering::Relaxed)
    }

    pub fn peer_max_height(&self) -> u64 {
        self.peer_max_height.load(Ordering::Relaxed)
    }

    /// Feed a finalized block's post-state bonds and evidence-named validators to
    /// the slash watcher, folding any inferred events into the summary. Returns
    /// the newly inferred events (for structured logging). Idempotent per height:
    /// a block already observed is ignored so multi-path delivery cannot inflate
    /// the tally.
    pub fn record_finalized(
        &self,
        height: u64,
        evidence_validators: &[u8],
        new_bonds: &[Amount; VALIDATOR_COUNT],
    ) -> Vec<SlashEvent> {
        let mut state = self.slash.lock().unwrap_or_else(|p| p.into_inner());
        if height <= state.last_height {
            return Vec::new();
        }
        state.last_height = height;
        let events = state
            .watcher
            .observe(height, evidence_validators, new_bonds);
        for ev in &events {
            state.summary.count += 1;
            state.summary.most_recent = Some(*ev);
        }
        events
    }

    pub fn slash_summary(&self) -> SlashSummary {
        self.slash.lock().unwrap_or_else(|p| p.into_inner()).summary
    }

    /// Record the latest locally finalized height and advance the liveness clock
    /// when progress is observed. Idempotent when height is unchanged.
    pub fn observe_finalized_height(&self, height: u64) {
        let mut state = self.liveness.lock().unwrap_or_else(|p| p.into_inner());
        if height > state.last_height {
            state.last_height = height;
            state.last_advanced = Instant::now();
        }
    }

    /// True when finalized height has not advanced for longer than the configured
    /// tolerance. Suppressed at height 0 (genesis / cold start).
    pub fn is_finalization_stalled(&self) -> bool {
        let state = self.liveness.lock().unwrap_or_else(|p| p.into_inner());
        if state.last_height == 0 {
            return false;
        }
        let limit = EXPECTED_BLOCK_INTERVAL.saturating_mul(STALL_TOLERANCE_MULTIPLIER);
        state.last_advanced.elapsed() > limit
    }

    #[cfg(test)]
    pub fn backdate_finalization_for_test(&self, by: Duration) {
        let mut state = self.liveness.lock().unwrap_or_else(|p| p.into_inner());
        state.last_advanced = Instant::now().checked_sub(by).unwrap_or_else(Instant::now);
    }
}
