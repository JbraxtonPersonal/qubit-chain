//! Prometheus text-format rendering of a [`NodeHealth`] snapshot.
//!
//! Text exposition format (v0.0.4): `# HELP`/`# TYPE` lines followed by
//! `metric_name value`. Hand-rolled to avoid pulling a metrics/HTTP stack for a
//! pre-testnet node; the same [`NodeHealth`] backs the RPC status endpoint, so
//! scrape values and RPC values are identical by construction.

use std::fmt::Write as _;

use super::NodeHealth;

const NS: &str = "qubit";

/// Render a full `/metrics` body for the given snapshot.
pub fn render(h: &NodeHealth) -> String {
    let mut s = String::with_capacity(2048);

    gauge(
        &mut s,
        "finalized_height",
        "Highest locally finalized block height",
        h.finalized_height,
    );
    gauge(
        &mut s,
        "live_height",
        "Current live consensus height",
        h.live_height,
    );
    gauge(&mut s, "round", "Current consensus round", h.round as u64);
    gauge(
        &mut s,
        "consensus_step",
        "Consensus step (0=propose,1=prevote,2=precommit,3=commit)",
        h.step as u64,
    );
    gauge(
        &mut s,
        "halted",
        "1 if consensus halted for insufficient validators",
        h.halted as u64,
    );
    gauge(
        &mut s,
        "finalization_stalled",
        "1 if finalized height has not advanced within tolerance",
        h.stalled as u64,
    );
    gauge(
        &mut s,
        "active_validators",
        "Validators currently participating",
        h.active_validators as u64,
    );
    gauge(
        &mut s,
        "min_active_floor",
        "Minimum active validators required to progress",
        h.min_active_floor as u64,
    );
    gauge(
        &mut s,
        "quorum",
        "Votes required for quorum (0 while halted)",
        h.quorum as u64,
    );
    gauge(
        &mut s,
        "absent_validators",
        "Validators marked absent",
        h.absent_validators as u64,
    );

    gauge(
        &mut s,
        "connected_peers",
        "Encrypted gossip peers currently connected",
        h.connected_peers as u64,
    );
    gauge(
        &mut s,
        "known_peers",
        "Peers known in the discovery book",
        h.known_peers as u64,
    );

    gauge(
        &mut s,
        "peer_max_height",
        "Highest finalized height reported by any peer",
        h.peer_max_height,
    );
    gauge(
        &mut s,
        "blocks_behind",
        "Finalized blocks behind the best known peer",
        h.blocks_behind,
    );
    gauge(
        &mut s,
        "syncing",
        "1 if this node is catching up to peers",
        h.syncing as u64,
    );

    gauge(
        &mut s,
        "slash_events_total",
        "Total slash events observed by this node",
        h.slash_count,
    );

    gauge(
        &mut s,
        "is_validator",
        "1 if this node holds a validator seat right now",
        h.is_member as u64,
    );

    // Per-validator stake and standing, labeled by the start of its public
    // key: seat numbers change between epochs, the key does not.
    let _ = writeln!(
        s,
        "# HELP {NS}_validator_bonded_stake Bonded stake per validator"
    );
    let _ = writeln!(s, "# TYPE {NS}_validator_bonded_stake gauge");
    for v in &h.validators {
        let _ = writeln!(
            s,
            "{NS}_validator_bonded_stake{{validator=\"{}\"}} {}",
            super::slashing::short_hex(&v.key),
            v.bonded
        );
    }
    let _ = writeln!(
        s,
        "# HELP {NS}_validator_active 1 if validator is active (bonded above floor)"
    );
    let _ = writeln!(s, "# TYPE {NS}_validator_active gauge");
    for v in &h.validators {
        let _ = writeln!(
            s,
            "{NS}_validator_active{{validator=\"{}\"}} {}",
            super::slashing::short_hex(&v.key),
            v.active as u64
        );
    }
    let _ = writeln!(
        s,
        "# HELP {NS}_validator_jailed 1 if the validator is jailed for downtime"
    );
    let _ = writeln!(s, "# TYPE {NS}_validator_jailed gauge");
    for v in &h.validators {
        let _ = writeln!(
            s,
            "{NS}_validator_jailed{{validator=\"{}\"}} {}",
            super::slashing::short_hex(&v.key),
            v.jailed as u64
        );
    }
    let _ = writeln!(
        s,
        "# HELP {NS}_validator_banned 1 if the validator was banned for equivocation"
    );
    let _ = writeln!(s, "# TYPE {NS}_validator_banned gauge");
    for v in &h.validators {
        let _ = writeln!(
            s,
            "{NS}_validator_banned{{validator=\"{}\"}} {}",
            super::slashing::short_hex(&v.key),
            v.banned as u64
        );
    }

    s
}

fn gauge(s: &mut String, name: &str, help: &str, value: u64) {
    let _ = writeln!(s, "# HELP {NS}_{name} {help}");
    let _ = writeln!(s, "# TYPE {NS}_{name} gauge");
    let _ = writeln!(s, "{NS}_{name} {value}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observe::{RecentSlash, ValidatorStatus};
    use qubit_core::VALIDATOR_COUNT;

    fn health() -> NodeHealth {
        NodeHealth {
            validator_id: 0,
            is_member: true,
            finalized_height: 10,
            state_root: [0u8; 32],
            live_height: 11,
            round: 0,
            step: 1,
            has_proposal: false,
            prevote_count: 4,
            precommit_count: 0,
            block_prevotes: 4,
            nil_prevotes: 0,
            block_precommits: 0,
            nil_precommits: 0,
            halted: false,
            stalled: false,
            active_validators: 4,
            min_active_floor: 3,
            quorum: 3,
            absent_validators: 0,
            validators: (0..VALIDATOR_COUNT as u8)
                .map(|n| ValidatorStatus {
                    key: [n; 8],
                    bonded: 100_000,
                    active: true,
                    jailed: n == 1,
                    banned: n == 3,
                })
                .collect(),
            connected_peers: 3,
            known_peers: 3,
            peer_max_height: 12,
            blocks_behind: 2,
            syncing: true,
            slash_count: 1,
            recent_slash: Some(RecentSlash {
                height: 5,
                validator: [2; 8],
                slash_bps: 500,
                consistent: true,
            }),
        }
    }

    #[test]
    fn renders_expected_metric_lines() {
        let body = render(&health());
        assert!(body.contains("qubit_finalized_height 10"));
        assert!(body.contains("qubit_blocks_behind 2"));
        assert!(body.contains("qubit_syncing 1"));
        assert!(body.contains("qubit_connected_peers 3"));
        assert!(body.contains("qubit_slash_events_total 1"));
        assert!(
            body.contains("qubit_validator_bonded_stake{validator=\"0000000000000000\"} 100000")
        );
        assert!(body.contains("qubit_validator_active{validator=\"0202020202020202\"} 1"));
        assert!(body.contains("qubit_validator_jailed{validator=\"0101010101010101\"} 1"));
        assert!(body.contains("qubit_validator_banned{validator=\"0303030303030303\"} 1"));
        assert!(body.contains("qubit_is_validator 1"));
        // Every metric must be preceded by a TYPE line (well-formed exposition).
        assert_eq!(
            body.matches("# TYPE").count(),
            body.matches("# HELP").count(),
            "each metric needs matching HELP/TYPE"
        );
    }
}
