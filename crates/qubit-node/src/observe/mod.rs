//! Always-on node observability: structured logging, an aggregate health
//! snapshot, and the surfaces that expose it (status RPC + `/metrics` HTTP).
//!
//! Split by concern to keep any one file small:
//! - [`logging`]  — `tracing` subscriber initialization.
//! - [`slashing`] — pure two-signal slash-event inference.
//! - [`registry`] — shared runtime-observed state (peers, sync, slash tally).
//! - [`metrics`]  — Prometheus text rendering of a [`NodeHealth`].
//! - [`http`]     — dependency-free `/metrics` + `/healthz` responder.
//!
//! [`NodeHealth`] is the single aggregate snapshot: the status RPC, the metrics
//! endpoint, and the periodic health log all render THIS one value, assembled in
//! one place ([`NodeHealth::assemble`]), so they cannot drift from each other.

pub mod http;
pub mod logging;
pub mod metrics;
pub mod registry;
pub mod slashing;

use std::sync::Mutex;

use qubit_consensus::engine::{ConsensusEngine, ConsensusStep, DebugView};
use qubit_core::codec::{Decode, Encode};
use qubit_core::error::CoreError;
use qubit_core::{ValidatorId, VALIDATOR_COUNT};

use registry::HealthRegistry;
use slashing::SlashReason;

/// Build the aggregate [`NodeHealth`] from the live engine plus the shared
/// registry. This is the ONE assembly path used by the status RPC, the metrics
/// endpoint, and the periodic health log — so all three always agree. The engine
/// lock is held only briefly to copy out the values.
pub fn snapshot(consensus: &Mutex<ConsensusEngine>, registry: &HealthRegistry) -> NodeHealth {
    let engine = consensus.lock().unwrap_or_else(|p| p.into_inner());
    let validator_id = engine.validator_id();
    let view = engine.debug_view();
    let (_, state_root) = engine.status();
    let mut validators = [ValidatorStatus { bonded: 0, active: false }; VALIDATOR_COUNT];
    for (id, v) in validators.iter_mut().enumerate() {
        let vid = id as ValidatorId;
        v.bonded = engine.state().validator_bonded_stake(vid).unwrap_or(0);
        v.active = engine.state().validator_active(vid).unwrap_or(false);
    }
    drop(engine);
    NodeHealth::assemble(validator_id, &view, state_root, validators, registry)
}

/// Per-validator bond/active status in a health snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatorStatus {
    pub bonded: u64,
    pub active: bool,
}

/// The most recent inferred slash, in a form cheap to encode/report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecentSlash {
    pub height: u64,
    pub validator: ValidatorId,
    pub reason: SlashReason,
    /// Whether the two independent inference signals agreed (see [`slashing`]).
    pub consistent: bool,
}

/// A complete point-in-time answer to "is this node healthy, in consensus,
/// synced, slashing/slashed, and seeing peers?"
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeHealth {
    pub validator_id: ValidatorId,
    // Chain / consensus.
    pub finalized_height: u64,
    pub state_root: [u8; 32],
    pub live_height: u64,
    pub round: u32,
    pub step: u8,
    pub halted: bool,
    pub active_validators: u8,
    pub min_active_floor: u8,
    pub quorum: u8,
    pub absent_validators: u8,
    pub validators: [ValidatorStatus; VALIDATOR_COUNT],
    // Networking.
    pub connected_peers: u32,
    pub known_peers: u32,
    // Sync.
    pub peer_max_height: u64,
    pub blocks_behind: u64,
    pub syncing: bool,
    // Slashing.
    pub slash_count: u64,
    pub recent_slash: Option<RecentSlash>,
}

impl NodeHealth {
    /// Assemble the one true snapshot from the consensus view, the derived
    /// state-root and per-validator bonds, and the shared runtime registry.
    /// Every reader goes through here so no two surfaces compute health
    /// differently.
    pub fn assemble(
        validator_id: ValidatorId,
        view: &DebugView,
        state_root: [u8; 32],
        validators: [ValidatorStatus; VALIDATOR_COUNT],
        registry: &HealthRegistry,
    ) -> Self {
        let peer_max_height = registry.peer_max_height();
        let blocks_behind = peer_max_height.saturating_sub(view.finalized_height);
        let summary = registry.slash_summary();
        let recent_slash = summary.most_recent.map(|e| RecentSlash {
            height: e.height,
            validator: e.validator,
            reason: e.reason,
            consistent: e.consistent,
        });
        NodeHealth {
            validator_id,
            finalized_height: view.finalized_height,
            state_root,
            live_height: view.live_height,
            round: view.round,
            step: step_code(view.step),
            halted: view.halted_insufficient_validators,
            active_validators: view.active_count,
            min_active_floor: view.min_active_floor,
            quorum: view.quorum,
            absent_validators: view.absent_count,
            validators,
            connected_peers: registry.connected_peers() as u32,
            known_peers: registry.known_peers() as u32,
            peer_max_height,
            blocks_behind,
            syncing: blocks_behind > 0,
            slash_count: summary.count,
            recent_slash,
        }
    }

    /// Human-readable one-line status label for logs.
    pub fn status_label(&self) -> &'static str {
        if self.halted {
            "HALTED"
        } else if self.syncing {
            "SYNCING"
        } else {
            "HEALTHY"
        }
    }
}

/// Wire encoding for the RPC `GetNodeHealth` response. Manual and explicit to
/// match the crate's hand-rolled codec style (no serde dependency).
pub(crate) fn step_code(step: ConsensusStep) -> u8 {
    match step {
        ConsensusStep::Propose => 0,
        ConsensusStep::Prevote => 1,
        ConsensusStep::Precommit => 2,
        ConsensusStep::Commit => 3,
    }
}

fn reason_code(reason: SlashReason) -> u8 {
    match reason {
        SlashReason::Equivocation => 0,
        SlashReason::Downtime => 1,
        SlashReason::Ambiguous => 2,
    }
}

fn reason_from_code(code: u8) -> SlashReason {
    match code {
        0 => SlashReason::Equivocation,
        1 => SlashReason::Downtime,
        _ => SlashReason::Ambiguous,
    }
}

impl Encode for NodeHealth {
    fn encode(&self, out: &mut Vec<u8>) {
        self.validator_id.encode(out);
        self.finalized_height.encode(out);
        self.state_root.encode(out);
        self.live_height.encode(out);
        self.round.encode(out);
        self.step.encode(out);
        (self.halted as u8).encode(out);
        self.active_validators.encode(out);
        self.min_active_floor.encode(out);
        self.quorum.encode(out);
        self.absent_validators.encode(out);
        for v in &self.validators {
            v.bonded.encode(out);
            (v.active as u8).encode(out);
        }
        self.connected_peers.encode(out);
        self.known_peers.encode(out);
        self.peer_max_height.encode(out);
        self.blocks_behind.encode(out);
        (self.syncing as u8).encode(out);
        self.slash_count.encode(out);
        match self.recent_slash {
            None => 0u8.encode(out),
            Some(r) => {
                1u8.encode(out);
                r.height.encode(out);
                r.validator.encode(out);
                reason_code(r.reason).encode(out);
                (r.consistent as u8).encode(out);
            }
        }
    }
}

impl Decode for NodeHealth {
    fn decode(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        let mut off = 0;
        macro_rules! take {
            ($ty:ty) => {{
                let (v, n) = <$ty>::decode(&buf[off..])?;
                off += n;
                v
            }};
        }
        let validator_id = take!(u8);
        let finalized_height = take!(u64);
        let state_root = take!([u8; 32]);
        let live_height = take!(u64);
        let round = take!(u32);
        let step = take!(u8);
        let halted = take!(u8) != 0;
        let active_validators = take!(u8);
        let min_active_floor = take!(u8);
        let quorum = take!(u8);
        let absent_validators = take!(u8);
        let mut validators = [ValidatorStatus { bonded: 0, active: false }; VALIDATOR_COUNT];
        for v in validators.iter_mut() {
            v.bonded = take!(u64);
            v.active = take!(u8) != 0;
        }
        let connected_peers = take!(u32);
        let known_peers = take!(u32);
        let peer_max_height = take!(u64);
        let blocks_behind = take!(u64);
        let syncing = take!(u8) != 0;
        let slash_count = take!(u64);
        let recent_slash = match take!(u8) {
            0 => None,
            _ => {
                let height = take!(u64);
                let validator = take!(u8);
                let reason = reason_from_code(take!(u8));
                let consistent = take!(u8) != 0;
                Some(RecentSlash {
                    height,
                    validator,
                    reason,
                    consistent,
                })
            }
        };
        Ok((
            NodeHealth {
                validator_id,
                finalized_height,
                state_root,
                live_height,
                round,
                step,
                halted,
                active_validators,
                min_active_floor,
                quorum,
                absent_validators,
                validators,
                connected_peers,
                known_peers,
                peer_max_height,
                blocks_behind,
                syncing,
                slash_count,
                recent_slash,
            },
            off,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> NodeHealth {
        NodeHealth {
            validator_id: 2,
            finalized_height: 42,
            state_root: [7u8; 32],
            live_height: 43,
            round: 1,
            step: 2,
            halted: false,
            active_validators: 4,
            min_active_floor: 3,
            quorum: 3,
            absent_validators: 0,
            validators: [
                ValidatorStatus { bonded: 100_000, active: true },
                ValidatorStatus { bonded: 75_000, active: true },
                ValidatorStatus { bonded: 0, active: false },
                ValidatorStatus { bonded: 100_000, active: true },
            ],
            connected_peers: 3,
            known_peers: 3,
            peer_max_height: 45,
            blocks_behind: 3,
            syncing: true,
            slash_count: 2,
            recent_slash: Some(RecentSlash {
                height: 40,
                validator: 2,
                reason: SlashReason::Equivocation,
                consistent: true,
            }),
        }
    }

    #[test]
    fn health_codec_roundtrips() {
        let h = sample();
        let mut bytes = Vec::new();
        h.encode(&mut bytes);
        let (decoded, n) = NodeHealth::decode(&bytes).unwrap();
        assert_eq!(decoded, h);
        assert_eq!(n, bytes.len());
    }

    #[test]
    fn health_codec_roundtrips_without_recent_slash() {
        let mut h = sample();
        h.recent_slash = None;
        h.slash_count = 0;
        let mut bytes = Vec::new();
        h.encode(&mut bytes);
        let (decoded, _) = NodeHealth::decode(&bytes).unwrap();
        assert_eq!(decoded, h);
    }

    #[test]
    fn status_label_reflects_state() {
        let mut h = sample();
        assert_eq!(h.status_label(), "SYNCING");
        h.syncing = false;
        h.blocks_behind = 0;
        assert_eq!(h.status_label(), "HEALTHY");
        h.halted = true;
        assert_eq!(h.status_label(), "HALTED");
    }
}
