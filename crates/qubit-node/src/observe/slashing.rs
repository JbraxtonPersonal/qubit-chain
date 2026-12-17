//! Slash-event inference from finalized blocks (pure, no I/O).
//!
//! The consensus engine applies slashing inside `apply_block` and does not emit
//! a dedicated event, so the observability layer reconstructs slash events by
//! diffing per-validator bonded stake across finalized blocks. To avoid trusting
//! a single fragile heuristic, every inferred event is classified TWICE by
//! independent signals that must agree:
//!
//! 1. **Evidence-presence** — does the finalized block carry equivocation
//!    evidence naming this validator? Present ⇒ equivocation; absent ⇒ downtime.
//! 2. **Bond-drop magnitude** — equivocation slashes 100% of bond
//!    ([`DEV_TESTNET_SLASH_EQUIVOCATION_PCT_BPS`]); downtime slashes 25%
//!    ([`DEV_TESTNET_SLASH_DOWNTIME_PCT_BPS`]). The observed drop, in basis
//!    points of the prior bond, should match one of those.
//!
//! When the two signals agree we report that reason. When they DISAGREE we do
//! not silently pick one — we flag the event [`SlashReason::Ambiguous`] with
//! `consistent = false` so the caller can surface it as a bug (a divergence here
//! means either the slashing rules changed without this layer being updated, or
//! the diff logic is wrong — both worth a loud warning, not a quiet guess).

use qubit_core::Amount;
use qubit_core::{
    ValidatorId, DEV_TESTNET_SLASH_DOWNTIME_PCT_BPS, DEV_TESTNET_SLASH_EQUIVOCATION_PCT_BPS,
};

/// Tolerance (in basis points) when matching an observed bond-drop magnitude to
/// an expected slash percentage. Absorbs integer-flooring in the two-step
/// `slash_amount` → `drop_bps` computation without admitting an unrelated value.
const MAGNITUDE_TOLERANCE_BPS: u64 = 25;

/// Why a validator's bond decreased at a finalized height.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlashReason {
    /// Double-signing: full-bond slash, backed by in-block evidence.
    Equivocation,
    /// Sustained absence: partial-bond slash from commit-participation history.
    Downtime,
    /// The evidence-presence and magnitude signals disagreed — treated as a bug
    /// to surface, never silently resolved to one reason.
    Ambiguous,
}

impl SlashReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            SlashReason::Equivocation => "equivocation",
            SlashReason::Downtime => "downtime",
            SlashReason::Ambiguous => "ambiguous",
        }
    }
}

/// A single inferred slash: a validator's bond dropping at a finalized height.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlashEvent {
    pub height: u64,
    pub validator: ValidatorId,
    pub prev_bond: Amount,
    pub new_bond: Amount,
    /// Observed drop as basis points of the prior bond.
    pub drop_bps: u64,
    /// Reason from the evidence-presence signal alone.
    pub evidence_reason: SlashReason,
    /// Reason from the bond-drop magnitude signal alone.
    pub magnitude_reason: SlashReason,
    /// Agreed reason when both signals match; [`SlashReason::Ambiguous`] if not.
    pub reason: SlashReason,
    /// Whether the two independent signals agreed. `false` ⇒ surface as a bug.
    pub consistent: bool,
}

/// Rolling summary exposed via the status endpoint and metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlashSummary {
    pub count: u64,
    pub most_recent: Option<SlashEvent>,
}

/// Diffs validator bonds across finalized blocks to infer slash events.
#[derive(Clone, Debug)]
pub struct SlashWatcher {
    last_bonds: Vec<Amount>,
}

impl SlashWatcher {
    /// Seed the baseline with the bonds already in effect (e.g. genesis or a
    /// resumed snapshot) so the first observation does not report spurious
    /// slashes for stake that was never actually reduced.
    pub fn new(initial_bonds: Vec<Amount>) -> Self {
        Self {
            last_bonds: initial_bonds,
        }
    }

    /// Observe a finalized block's post-state bonds and the validators named in
    /// that block's equivocation evidence. Returns any bond decreases as
    /// classified [`SlashEvent`]s and advances the baseline.
    pub fn observe(
        &mut self,
        height: u64,
        evidence_validators: &[ValidatorId],
        new_bonds: &[Amount],
    ) -> Vec<SlashEvent> {
        // A different validator count means the set itself changed, which is
        // not a slash: take the new bonds as the baseline and report nothing.
        if new_bonds.len() != self.last_bonds.len() {
            self.last_bonds = new_bonds.to_vec();
            return Vec::new();
        }
        let mut events = Vec::new();
        for (vid, (&prev, &now)) in self.last_bonds.iter().zip(new_bonds.iter()).enumerate() {
            // Only decreases are slashes; equal/increase are not.
            if now >= prev || prev == 0 {
                continue;
            }
            let drop = prev - now;
            let drop_bps = ratio_in_bps(drop, prev);
            let vid = vid as ValidatorId;
            let has_evidence = evidence_validators.contains(&vid);
            events.push(classify(height, vid, prev, now, drop_bps, has_evidence));
        }
        self.last_bonds = new_bonds.to_vec();
        events
    }
}

/// `part / whole` in basis points, rounded down, for `part <= whole`. Scales
/// both down first in the (unrealistic) case that multiplying would overflow,
/// so an enormous bond gives a slightly coarse answer, never a wrong one.
fn ratio_in_bps(part: Amount, whole: Amount) -> u64 {
    let bps = match part.checked_mul(10_000) {
        Some(scaled) => scaled / whole,
        None => part / (whole / 10_000).max(1),
    };
    u64::try_from(bps).unwrap_or(u64::MAX)
}

fn classify(
    height: u64,
    validator: ValidatorId,
    prev_bond: Amount,
    new_bond: Amount,
    drop_bps: u64,
    has_evidence: bool,
) -> SlashEvent {
    let evidence_reason = if has_evidence {
        SlashReason::Equivocation
    } else {
        SlashReason::Downtime
    };
    let magnitude_reason = magnitude_reason(drop_bps);
    let consistent = evidence_reason == magnitude_reason;
    let reason = if consistent {
        evidence_reason
    } else {
        SlashReason::Ambiguous
    };
    SlashEvent {
        height,
        validator,
        prev_bond,
        new_bond,
        drop_bps,
        evidence_reason,
        magnitude_reason,
        reason,
        consistent,
    }
}

/// Classify a bond-drop magnitude against the known slash percentages.
fn magnitude_reason(drop_bps: u64) -> SlashReason {
    if within(drop_bps, DEV_TESTNET_SLASH_EQUIVOCATION_PCT_BPS) {
        SlashReason::Equivocation
    } else if within(drop_bps, DEV_TESTNET_SLASH_DOWNTIME_PCT_BPS) {
        SlashReason::Downtime
    } else {
        SlashReason::Ambiguous
    }
}

fn within(observed: u64, expected: u64) -> bool {
    observed.abs_diff(expected) <= MAGNITUDE_TOLERANCE_BPS
}

#[cfg(test)]
mod tests {
    use super::*;
    use qubit_core::DEV_TESTNET_BOND_AMOUNT as BOND;

    fn bonds(v: [Amount; 4]) -> Vec<Amount> {
        v.to_vec()
    }

    #[test]
    fn no_event_without_a_drop() {
        let mut w = SlashWatcher::new(bonds([BOND, BOND, BOND, BOND]));
        assert!(w
            .observe(1, &[], &bonds([BOND, BOND, BOND, BOND]))
            .is_empty());
    }

    #[test]
    fn equivocation_both_signals_agree() {
        let mut w = SlashWatcher::new(bonds([BOND, BOND, BOND, BOND]));
        // Validator 2 zeroed AND named in evidence.
        let ev = w.observe(7, &[2], &bonds([BOND, BOND, 0, BOND]));
        assert_eq!(ev.len(), 1);
        let e = ev[0];
        assert_eq!(e.validator, 2);
        assert_eq!(e.drop_bps, 10_000);
        assert_eq!(e.reason, SlashReason::Equivocation);
        assert!(e.consistent, "evidence + 100% magnitude must agree");
    }

    #[test]
    fn downtime_both_signals_agree() {
        let mut w = SlashWatcher::new(bonds([BOND, BOND, BOND, BOND]));
        // 25% drop, no evidence in block.
        let new = BOND - BOND * 2_500 / 10_000;
        let ev = w.observe(9, &[], &bonds([BOND, new, BOND, BOND]));
        assert_eq!(ev.len(), 1);
        let e = ev[0];
        assert_eq!(e.validator, 1);
        assert_eq!(e.reason, SlashReason::Downtime);
        assert!(e.consistent, "no evidence + 25% magnitude must agree");
    }

    #[test]
    fn repeated_downtime_stays_at_quarter_of_current_bond() {
        let mut w = SlashWatcher::new(bonds([BOND, BOND, BOND, BOND]));
        let after1 = BOND - BOND * 2_500 / 10_000;
        let ev1 = w.observe(3, &[], &bonds([after1, BOND, BOND, BOND]));
        assert_eq!(ev1[0].reason, SlashReason::Downtime);
        let after2 = after1 - after1 * 2_500 / 10_000;
        let ev2 = w.observe(4, &[], &bonds([after2, BOND, BOND, BOND]));
        assert_eq!(ev2[0].reason, SlashReason::Downtime);
        assert!(ev2[0].consistent);
    }

    #[test]
    fn disagreeing_signals_flag_ambiguous_not_silently_resolved() {
        let mut w = SlashWatcher::new(bonds([BOND, BOND, BOND, BOND]));
        // 100% magnitude but NO evidence named -> signals disagree.
        let ev = w.observe(5, &[], &bonds([0, BOND, BOND, BOND]));
        let e = ev[0];
        assert_eq!(e.evidence_reason, SlashReason::Downtime);
        assert_eq!(e.magnitude_reason, SlashReason::Equivocation);
        assert_eq!(e.reason, SlashReason::Ambiguous);
        assert!(!e.consistent, "disagreement must be surfaced, not resolved");
    }

    #[test]
    fn multiple_validators_slashed_in_one_block() {
        let mut w = SlashWatcher::new(bonds([BOND, BOND, BOND, BOND]));
        let dt = BOND - BOND * 2_500 / 10_000;
        let ev = w.observe(11, &[0], &bonds([0, dt, BOND, BOND]));
        assert_eq!(ev.len(), 2);
        assert_eq!(ev[0].reason, SlashReason::Equivocation);
        assert_eq!(ev[1].reason, SlashReason::Downtime);
    }
}
