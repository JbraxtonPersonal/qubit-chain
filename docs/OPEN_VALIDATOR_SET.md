# Open validator set: accepted rules (steps 1 to 6 built; a dev network can start on it and new validators can join it)

Status: draft written 17 Dec 2026; accepted by the founder the same day. Build progress: step 1 (the registry, the tagged transaction format and the Bond, BeginUnbond and Unjail transactions, state root v3) step 2 (the epoch boundary that computes the active set, the join limit, the 20% cap and the kept set history) and step 3 (per-height validator views so certificates and the previous block's commit are read against the set that signed them, the consensus engine reading its quorum, skip threshold and seat from those views, and a stake-weighted proposer) and step 5a (activation: the handover that turns the fixed genesis validators into the first registry and active set, staking numbers committed in the state root v7 and snapshot v11, now including the minting and fee numbers, a four-engine test that runs straight through the switch, and dev-network flags (--staking-from, --epoch-blocks, dev keys only, new chains only) with a test where four real node processes cross the switch and keep finalizing) and step 4 (punishment by registry key: double-signing evidence that carries the signer's key, the 5% burn and ban reaching unbonding stake too, and per-epoch downtime counting, which is recorded but costs nothing) are built and tested but not active, because the software still refuses protocol version 2. It becomes protocol version 2, activating at a height the network agrees on, so version 1 keeps running unchanged until then.

Step 6 (randomized membership test): a deterministic simulation on the real engine runs nine nodes (four in genesis, five that join later) with random joins, top-ups, partial and full unbonds, one double-sign, and crashes with restarts, over a network that delays, drops and duplicates messages. Every seed must keep all nodes in agreement, finalize past a target height once faults stop, keep identical state roots, registries and active sets, and respect the one-third join budget per epoch. Across seeds, joins must be seated, the double-signer banned and leavers removed. It found one real engine bug: the periodic re-send of own votes re-signed any vote in its table under the node's own seat, including echoed votes and votes for a seat it no longer held, so a node could sign a vote it never chose. It now re-sends only what that node itself signed. `QUBIT_SIM_SEEDS=<n>` runs more seeds (30 seeds passed).

## What changes

Today the validator set is fixed at genesis and every validator has an equal share. Version 2 lets anyone with enough stake join, lets validators leave, and weights everything (votes, quorum, proposer turns, round skipping) by stake. The weighted quorum, weighted round skip, variable-size set and state-root fields that this needs are already in version 1 code.

## Life of a validator

| State | Meaning |
| --- | --- |
| Pending | Has bonded at least the minimum but is not yet in the active set |
| Active | In the top 100 by stake at the current epoch; votes, proposes and earns |
| Jailed | Removed by a jail term (none issued for downtime in version 2); stake stays bonded and slashable; can rejoin by asking |
| Unbonding | Asked to leave; out of the set from the next epoch; stake locked for 21 days |
| Banned | Signed two conflicting votes; this key can never validate again |

Three transactions drive it: **Bond** (add stake, or register a new validator key), **BeginUnbond** (ask to leave or reduce stake) and **Unjail**. Withdrawal after unbonding needs no transaction; the coins return to the account automatically.

## Epochs

An epoch is 1,000 blocks. The active set is recomputed only at the epoch boundary and takes effect one block later, so nobody changes the rules in the middle of a round.

At each boundary:

1. Take every validator that is not jailed, unbonding or banned and has at least the minimum bond.
2. Rank by bonded stake, ties broken by the validator's public key bytes, so every node ranks identically.
3. The top 100 are active.
4. Apply the per-epoch change limit below.

## Rules, and why

**Minimum bond: 0.001% of current supply** (10,000 QBT at 1B). It follows supply, not price, and supply grows 3% to 5% a year, so it is measured against current supply. It is only a floor against dust validators. The top 100 rule is what limits the set and keeps blocks cheap to verify, so competition for those places, not the floor, sets the real cost of entry. At $1 a coin the floor is $10,000.

**Voting power = bonded stake, capped at 20% of total voting power.** The cap is applied by water-filling: cap the largest, recompute the total, repeat until none exceeds 20%. Stake above the cap earns nothing extra and does not vote. *Edge case:* with fewer than 10 active validators a 20% cap cannot be met (four equal validators are 25% each), so the cap switches on once the active set has 10 or more. Before that the network is openly small and the docs say so.

**Change limit: at most one third of the previous total voting power may be added per epoch.** Members raising their own bond spend this budget first, and new validators spend what is left; whatever does not fit waits for the next epoch. Power that leaves is limited the same way, with one exception (changed 18 Dec 2026, after the reviewer's R5-02). A banned or jailed validator is removed at once. Every other reduction, whether a validator unbonding or falling under the minimum bond, shares one budget of a third of the previous total per epoch, spent in key order, with a partial grant when it runs short; the rest waits for the next epoch. Waiting power is never larger than the stake the validator still has locked, bonded or unbonding, because both are slashable, so stake that has gone backs no power. The set also never shrinks below four members (or below its previous size if smaller) while stake still backs them, and a leaver is held back only when nobody has joined to take its place. Without these limits a few validators leaving together could hand nearly all the power to whoever remained, or empty the set. If every validator's stake is eventually withdrawn, the chain stops, because nobody is left to vote; that needs a coordinated upgrade to recover. The original sentence read: power that goes away is applied at once, because the stake behind it is gone. This matters for safety: a signed certificate has to stay verifiable against the set that signed it, and a set that could be replaced wholesale in one step would break that. Old sets are kept for as long as a certificate might need them (the reviewer's R3-04).

**Proposer: weighted draw.** Each height and round, the proposer is drawn by hashing the chain id, height and round and walking the validators by voting power. Everyone computes the same answer, and over time a validator with twice the power proposes about twice as often. It is not an exact rotation: a small validator can propose twice in a row.

**Unbonding: 21 days, and still slashable.** Evidence of double-signing stays valid for at least 21 days, so a validator cannot sign badly and leave before it can be punished.

**Equivocation (two conflicting votes at the same height and round): 5% of bonded stake slashed, key banned forever.** The remaining 95% comes back after unbonding. Slashed coins are burned.

**Downtime: counted, not punished (decided 17 Dec 2026).** The counter is per epoch and goes into the state root. A proposer chooses which votes a certificate shows, so absence is not strong proof, and a penalty would let a proposer hurt honest validators. The penalty (0.1% burned plus a one-epoch jail for missing more than half an epoch) comes back once absence can be proven in a way no proposer can shape.

**Delegation: not in version 2.** Validators bond their own coins. Letting others delegate to a validator (and share rewards and slashing) is a separate feature with its own rules, and it is easier to design once the base set works.

## State, and what must be tested

New state: for each validator its keys, stake, status, jail-until height, unbonding entries, and a banned flag; plus the validator set of each epoch kept for as long as certificates may reference it. All of this goes into the state root, which becomes version 3.

Tests to write first: join and leave across an epoch boundary; the change limit queueing excess joiners; the cap with and without 10 validators; unbonding stake still being slashed; a banned key being refused; every node ranking identically; a certificate verifying against the set at its own height; and a randomized run of joins, leaves and faults that checks all nodes agree.

## Changing these later

Every number above is a protocol parameter, tied to a protocol version. Changing one means a new version with an activation height. While the founder runs every validator, that is his decision. Once independent validators exist, it takes them installing the upgrade, which is the protection they are owed against rules changing under them. If something goes wrong in version 2, the fix ships the same way, as version 3.

## Decisions (accepted 17 Dec 2026)

1. The 20% cap switches on once the active set has 10 or more validators.
2. At most one third of voting power is added per epoch (top-ups included).
3. Jail lasts one epoch.
4. Delegation is left out of version 2.
5. Minimum bond is 0.001% of current supply.
