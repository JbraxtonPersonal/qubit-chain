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

use qubit_core::Amount;
use std::sync::Mutex;

use qubit_consensus::engine::{ConsensusEngine, ConsensusStep, DebugView};
use qubit_core::codec::{Decode, Encode};
use qubit_core::error::CoreError;
use qubit_core::validator::MAX_VALIDATORS;
use qubit_core::ValidatorId;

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
    let validators: Vec<ValidatorStatus> = engine
        .state()
        .validator_ids()
        .map(|vid| ValidatorStatus {
            bonded: engine.state().validator_bonded_stake(vid).unwrap_or(0),
            active: engine.state().validator_active(vid).unwrap_or(false),
        })
        .collect();
    drop(engine);
    NodeHealth::assemble(validator_id, &view, state_root, validators, registry)
}

/// Per-validator bond/active status in a health snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatorStatus {
    pub bonded: Amount,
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
    pub has_proposal: bool,
    pub prevote_count: u32,
    pub precommit_count: u32,
    pub block_prevotes: u32,
    pub nil_prevotes: u32,
    pub block_precommits: u32,
    pub nil_precommits: u32,
    pub halted: bool,
    pub stalled: bool,
    pub active_validators: u8,
    pub min_active_floor: u8,
    pub quorum: u8,
    pub absent_validators: u8,
    pub validators: Vec<ValidatorStatus>,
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
        validators: Vec<ValidatorStatus>,
        registry: &HealthRegistry,
    ) -> Self {
        registry.observe_finalized_height(view.finalized_height);
        let stalled = !view.halted_insufficient_validators && registry.is_finalization_stalled();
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
            has_proposal: view.has_proposal,
            prevote_count: view.prevote_count,
            precommit_count: view.precommit_count,
            block_prevotes: view.block_prevotes,
            nil_prevotes: view.nil_prevotes,
            block_precommits: view.block_precommits,
            nil_precommits: view.nil_precommits,
            halted: view.halted_insufficient_validators,
            stalled,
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
        } else if self.stalled {
            "STALLED"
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
        (self.has_proposal as u8).encode(out);
        self.prevote_count.encode(out);
        self.precommit_count.encode(out);
        self.block_prevotes.encode(out);
        self.nil_prevotes.encode(out);
        self.block_precommits.encode(out);
        self.nil_precommits.encode(out);
        (self.halted as u8).encode(out);
        (self.stalled as u8).encode(out);
        self.active_validators.encode(out);
        self.min_active_floor.encode(out);
        self.quorum.encode(out);
        self.absent_validators.encode(out);
        (self.validators.len() as u32).encode(out);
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
        let has_proposal = take!(u8) != 0;
        let prevote_count = take!(u32);
        let precommit_count = take!(u32);
        let block_prevotes = take!(u32);
        let nil_prevotes = take!(u32);
        let block_precommits = take!(u32);
        let nil_precommits = take!(u32);
        let halted = take!(u8) != 0;
        let stalled = take!(u8) != 0;
        let active_validators = take!(u8);
        let min_active_floor = take!(u8);
        let quorum = take!(u8);
        let absent_validators = take!(u8);
        let validator_len = take!(u32) as usize;
        if validator_len > MAX_VALIDATORS {
            return Err(CoreError::InvalidEncoding);
        }
        let mut validators = Vec::with_capacity(validator_len);
        for _ in 0..validator_len {
            let bonded = take!(Amount);
            let active = take!(u8) != 0;
            validators.push(ValidatorStatus { bonded, active });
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
                has_proposal,
                prevote_count,
                precommit_count,
                block_prevotes,
                nil_prevotes,
                block_precommits,
                nil_precommits,
                halted,
                stalled,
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
            has_proposal: true,
            prevote_count: 3,
            precommit_count: 2,
            block_prevotes: 3,
            nil_prevotes: 0,
            block_precommits: 2,
            nil_precommits: 0,
            halted: false,
            stalled: false,
            active_validators: 4,
            min_active_floor: 3,
            quorum: 3,
            absent_validators: 0,
            validators: vec![
                ValidatorStatus {
                    bonded: 100_000,
                    active: true,
                },
                ValidatorStatus {
                    bonded: 75_000,
                    active: true,
                },
                ValidatorStatus {
                    bonded: 0,
                    active: false,
                },
                ValidatorStatus {
                    bonded: 100_000,
                    active: true,
                },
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
    fn health_codec_carries_any_number_of_validators() {
        let mut h = sample();
        h.validators = vec![
            ValidatorStatus {
                bonded: 5,
                active: true
            };
            7
        ];
        let mut bytes = Vec::new();
        h.encode(&mut bytes);
        let (decoded, _) = NodeHealth::decode(&bytes).unwrap();
        assert_eq!(decoded.validators.len(), 7);
        assert_eq!(decoded, h);
    }

    #[test]
    fn health_decode_refuses_an_absurd_validator_count() {
        let h = sample();
        // The count is the first byte that differs between a copy with no
        // validators and one with a single validator.
        let mut empty = h.clone();
        empty.validators.clear();
        let mut one = h.clone();
        one.validators.truncate(1);
        let (mut short, mut longer) = (Vec::new(), Vec::new());
        empty.encode(&mut short);
        one.encode(&mut longer);
        let at = short.iter().zip(&longer).position(|(a, b)| a != b).unwrap();
        let mut bad = short.clone();
        bad[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(NodeHealth::decode(&bad).is_err());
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
        h.halted = false;
        h.stalled = true;
        assert_eq!(h.status_label(), "STALLED");
    }

    #[test]
    fn finalization_stall_detected_after_tolerance() {
        use std::time::Duration;

        use crate::observe::registry::{
            HealthRegistry, EXPECTED_BLOCK_INTERVAL, STALL_TOLERANCE_MULTIPLIER,
        };
        use qubit_consensus::engine::DebugView;
        use qubit_core::VALIDATOR_COUNT;

        let registry = HealthRegistry::new(vec![100_000; VALIDATOR_COUNT]);
        let view = DebugView {
            finalized_height: 42,
            live_height: 43,
            round: 0,
            step: ConsensusStep::Precommit,
            mempool_len: 0,
            has_proposal: true,
            proposal_txs: 0,
            prevote_count: 4,
            precommit_count: 4,
            block_prevotes: 2,
            nil_prevotes: 2,
            block_precommits: 2,
            nil_precommits: 2,
            halted_insufficient_validators: false,
            active_count: 4,
            min_active_floor: 3,
            quorum: 3,
            absent_count: 0,
            expected_proposer: 0,
        };
        let validators = vec![
            ValidatorStatus {
                bonded: 100_000,
                active: true,
            };
            VALIDATOR_COUNT
        ];
        let h = NodeHealth::assemble(0, &view, [0u8; 32], validators.clone(), &registry);
        assert!(!h.stalled, "fresh height observation must not be stalled");

        let limit = EXPECTED_BLOCK_INTERVAL.saturating_mul(STALL_TOLERANCE_MULTIPLIER);
        registry.backdate_finalization_for_test(limit + Duration::from_secs(1));
        let h = NodeHealth::assemble(0, &view, [0u8; 32], validators, &registry);
        assert!(h.stalled, "height unchanged past tolerance must be stalled");
        assert_eq!(h.status_label(), "STALLED");
    }
}
