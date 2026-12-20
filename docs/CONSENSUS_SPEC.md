# Consensus protocol specification (draft)

Status: draft for review, December 2026. This describes the protocol Qubit should implement. It is not implemented, not model-checked and not independently reviewed. Where it describes today's code, that was read directly from the repository at commit `ec9c368`, not run.

Related: an internal architecture review (findings QC-03 and QC-06 are the reason this document exists).

## 1. Why a specification first

The current engine is described in its own header as a "simplified Tendermint-style" state machine. It has grown by fixing stalls one at a time (an alternate precommit path here, an irreconcilable-split round advance there). Each fix was reasonable, but together they have no single statement of what must always be true, so nobody can say whether two validators can finalize different blocks at the same height.

The audit raised that question and it cannot be answered by reading the patches. The way out is to write down a known-correct protocol, make the code match it, and test the code against it. This document is the first step: the protocol, the invariants, and how we will check them.

The base protocol is Tendermint as described in Buchman, Kwon and Milosevic, "The latest gossip on BFT consensus" (2018, arXiv 1807.04938). I am citing that from memory; check the reference before quoting it. We adopt its algorithm rather than invent a variant, because a published protocol with a safety proof is far cheaper to get right than a new one.

## 2. Where the code differs from a sound protocol

Each item is something I verified in the source. "Provisional" means I have not built an attack and the severity depends on reachability.

| # | What the code does | Where | Problem |
|---|---|---|---|
| D1 | Quorum is computed from the number of validators this node currently considers reachable (`participating_count`, `effective_quorum`). | `engine/liveness.rs` | Two honest nodes can disagree on quorum because they see different networks. Quorum must come from agreed state, never from local connectivity. |
| D2 | Locks are recorded (`locked_round`, `locked_block_hash`) but `cast_prevote` always votes for the current proposal and never consults them. | `engine/finalize.rs`, `engine/proposal.rs` | The lock is what makes a committed block stick across rounds. Without it, safety across rounds is unproven. |
| D3 | `ensure_own_precommit` precommits a block if we prevoted it, with no prevote quorum seen. A late proposal can also be precommitted. | `engine/voting.rs`, `engine/proposal.rs` | A precommit must follow a quorum of prevotes for the same value in the same round. |
| D4 | `enter_round` clears the vote maps and signed-vote maps. Locks and last signed votes are not persisted. | `engine/rounds.rs` | After a restart a validator can sign something that contradicts what it signed before the crash. |
| D5 | Only the round's proposer builds the commit certificate and broadcasts the finalized block. Other nodes that hold a quorum of precommits return early. | `engine/finalize.rs::try_commit` | If that proposer fails after quorum, the others do not finalize on their own. |
| D6 | Commit certificate verification checks height, block hash, signatures and distinct validators, but not that the precommits are from the same round. | `qubit-core/src/state.rs::verify_commit_certificate` | Provisional. Precommits for one block cast in different rounds could be combined into a certificate no single round produced. Safety needs a quorum in one round. |
| D7 | `block.hash()`, which is used as the next block's `prev_hash`, includes `commit_participants` and the certificate. | `qubit-core/src/block.rs` | Two nodes holding different valid certificate subsets for the same proposal compute different chain hashes. |
| D8 | Timeouts are fixed tick counts (about 2 s per tick, 4 or 12 ticks of grace). They do not grow with the round number. | `engine/liveness.rs` | Liveness under partial synchrony needs timeouts that eventually exceed the real network delay. |
| D9 | A single authenticated message for a higher round moves a node there. (Authentication-before-change and a 64-round bound were added in `4b5f775`.) | `engine/voting.rs`, `engine/proposal.rs` | The rule should require messages from more than one third of the voting weight. |
| D10 | Votes are signed over a domain tag, height, round, type and hash, but no chain id. | `qubit-core/src/consensus_signing.rs` | Same cross-network replay issue that transactions had (QC-04). |
| D11 | Validator count, quorum and proposer rule are constants for 4 validators (`QUORUM = 3`, `(height + round) % 4`). | `qubit-consensus/src/validator.rs` | Not usable for an open validator set. |

### 2.1 What the simulator found (December 2026)

`crates/qubit-consensus/src/engine/sim.rs` drives the real engine through a seeded, virtual-time network with delay, loss, duplication, partitions, crashes and restarts, and checks two properties as messages flow: no two honest validators finalize different blocks at one height, and no honest validator signs two different votes for one height, round and type. `sim_scenarios.rs` holds the scenarios. Run them with `cargo test -p qubit-consensus --release sim_scenarios -- --include-ignored`. Each failing scenario is marked `#[ignore]` with its gap number and should lose the `ignore` when the gap is fixed.

| Gap | Result | Scenario |
|---|---|---|
| D5 | **Reproduced, safety.** The proposer finalizes and persists block A, then crashes before relaying it. The other three hold a precommit quorum for A but may not finalize, mark the proposer absent, abandon the round and finalize a different block B at the same height. When the proposer returns, two blocks were final at height 1. No attacker is involved. **Now fixed.** Any validator holding the proposal and a precommit quorum finalizes it, and block identity no longer depends on the certificate. | `crashed_proposer_after_finalizing_does_not_fork_the_chain` |
| D5 | **Reproduced, liveness.** If the proposer withholds the finalized block, validators holding a full precommit quorum wait forever. The simulator has no RPC catch-up, which the real node has, so in production this is a delay, not a permanent stall. **Now fixed**, same change. | `validators_with_a_precommit_quorum_finalize_without_the_proposer` |
| D4 | **Reproduced, now fixed.** A validator restarted after prevoting block A signed a nil prevote for the same round. Fixed by the signing journal (`engine/journal.rs`, saved in the node's redb file before any vote is signed). | `restarted_validator_signs_at_most_one_prevote_per_round` |
| D4 | **Reproduced without any restart, now fixed.** A 2/2 partition that heals makes both halves halt and then resume. Resuming calls `start_height`, which re-enters round 0 and clears the record of what was signed, so honest validators signed a second, different prevote. This was the more worrying form, because it needs only a network partition. The journal survives round re-entry, so the second vote is now the first one again. | `partition_heal_does_not_make_honest_validators_double_sign` |
| D6 | **Reproduced, now fixed.** A certificate stitched together from precommits cast in rounds 0, 3 and 7 was accepted. Verification now requires every precommit in a certificate to come from one round. | `certificate_mixing_rounds_is_rejected` |
| D7 | **Reproduced.** Two valid certificates for the same proposal give two different chain hashes. **Now fixed.** `Block::hash()` equals `proposal_hash()`; the block's own certificate is excluded, and the parent's commit, chosen by the proposer, is included. | `block_identity_does_not_depend_on_certificate_subset` |
| D9 | **Reproduced, now fixed.** One validator's prevote for round 5 moved a node to round 5. A node now follows a later round only when `SKIP_THRESHOLD` (more than one third, so 2 of 4) distinct validators are ahead, and goes to the highest round that many have reached. The node layer's RPC round-convergence path (`sync_to_round`) is a separate way to move rounds and has not been reviewed yet. | `one_validator_cannot_pull_a_node_into_a_later_round` |
| D2, D3 | **Now fixed in code, never demonstrated as an exploit.** A validator that precommits a block is locked on it for the height and prevotes only that block (nil for anything else); it precommits a block only after seeing a prevote quorum for it, and precommits nil when the prevote step times out. A locked proposer re-proposes its locked block, and the lock is rebuilt from the signing journal after a restart. Unit tests cover each rule. Not yet covered: a randomized Byzantine search in the simulator. Original note:  I tried a Byzantine proposer plus a delayed finalized block to split two nodes by exploiting the ignored lock. The engine stalled first (see the D5 liveness row), so the split never got going. That does not show the lock is safe; it only shows this script cannot reach it. A longer or randomized adversary may. | none yet |
| D1 | **Not exploitable at 4 validators.** `effective_quorum` is 3 whether 3 or 4 validators are reachable, and below 3 the node halts. It becomes a real problem only when the validator count is not fixed. | none |
| D8 | **Fixed.** Each step waits `base + 6 * min(round, 16)` ticks. The jitter test needed this once locking was strict: with fixed timeouts shorter than the message delay, no round could finish. | `sustained_jitter_over_many_heights_produces_no_equivocation` |
| D10, D11 | Not tested; they follow from reading the code. | none |

Passing guards: a clean network reaches height 5, a lossy duplicating network never produces disagreement across three seeds, and an even partition that heals never produces disagreement.

What this means: the audit asked whether the engine can finalize two blocks at one height. It can, with a crash at the wrong moment and no attacker (D5). That is the first thing to fix.

## 3. Model and assumptions

- A set of validators, each with a public ML-DSA key and a voting weight. Today weight is 1 each; the open validator set will make it stake.
- Total weight is `W`. The protocol is safe while the weight of Byzantine validators is less than `W/3`.
- A message is accepted only if its signature verifies against the validator set in force at that height.
- Network: partially synchronous. Delays can be arbitrary for a while, but after some unknown time they are bounded. Safety must hold regardless; liveness only after that point.
- Validators can crash and restart. A restarted validator keeps its disk.
- The adversary can delay, drop, reorder and duplicate messages and can control up to the Byzantine bound.

Definitions:

- **Quorum:** voting weight greater than `2W/3`.
- **Skip threshold:** voting weight greater than `W/3` (at least one honest validator).
- With 4 validators of weight 1: quorum is 3 votes, skip threshold is 2 votes.

The validator set, weights and quorum for height `h` come from chain state at `h - 1`. They never depend on which peers a node can currently reach.

## 4. Messages and signing

All signed bytes are `domain || chain_id || fields`, with the domain different for each message type, so a signature for one purpose or network never verifies for another.

- **Proposal:** `(height, round, block, valid_round)` signed by the round's proposer. `valid_round` is `-1` for a fresh block, or the earlier round in which this block got a prevote quorum.
- **Prevote:** `(height, round, block_id or nil)`.
- **Precommit:** `(height, round, block_id or nil)`.
- **Block id:** the hash of header, transactions and evidence. It must not include any certificate or participation data (fixes D7).
- **Commit certificate:** more than `2W/3` of precommit signatures for the same `(height, round, block_id)`, stored beside the block, not inside its identity.

The proposer for `(height, round)` is a deterministic function of the validator set, height and round. Today round-robin; with stake, weighted by stake with a fixed-seed schedule agreed on-chain.

## 5. Per-validator state

For the current height a validator keeps: `round`, `step` (propose, prevote, precommit), `locked_value`, `locked_round`, `valid_value`, `valid_round`, plus the set of votes seen for each round.

It also keeps a **signing journal** on disk (section 9). The in-memory state above is rebuilt from it after a restart.

## 6. The rules

These are the Tendermint rules. "Upon" means the condition becomes true on receiving a message or a timeout.

1. **Start of round `r`.** If this validator is the proposer: propose `valid_value` if one exists (with its `valid_round`), otherwise a freshly built block with `valid_round = -1`. Otherwise start the propose timeout.
2. **Prevote on a proposal.** Upon a proposal with `valid_round = -1` from the round's proposer, while in the propose step: prevote the block if it is valid and (`locked_round = -1` or `locked_value` is that block); otherwise prevote nil.
3. **Prevote on a re-proposal.** Upon a proposal with `valid_round = vr >= 0` plus a quorum of prevotes for that block in round `vr`, while in the propose step: prevote the block if it is valid and (`locked_round <= vr` or `locked_value` is that block); otherwise prevote nil.
4. **Prevote timeout.** If the propose timeout expires and we have not prevoted: prevote nil.
5. **Precommit.** Upon a valid proposal and a quorum of prevotes for it in this round, while in the prevote step: set `locked_value`, `locked_round`, `valid_value`, `valid_round` to this block and round, and precommit it. (If already past the prevote step, update `valid_*` only.)
6. **Precommit nil.** Upon a quorum of nil prevotes in this round, while in the prevote step: precommit nil.
7. **Prevote-any timeout.** Upon a quorum of prevotes of any kind in this round (not for one value), start the prevote timeout. When it expires while in the prevote step: precommit nil.
8. **Commit.** Upon a valid proposal and a quorum of precommits for it in any round of this height: commit the block and start the next height. Any validator that sees this does so itself; no one waits for the proposer.
9. **Precommit-any timeout.** Upon a quorum of precommits of any kind in this round: start the precommit timeout. When it expires: start round `r + 1`.
10. **Round skip.** Upon more than the skip threshold of weight from messages for a round `r' > r` of this height: start round `r'`. A single validator's message is never enough.

Two rules matter most for safety: a validator only precommits a block after seeing a prevote quorum for it in that round (rule 5, fixing D3), and it only prevotes a block that conflicts with its lock if it saw a more recent prevote quorum (rule 3, fixing D2).

## 7. Timeouts

`timeout_propose(r) = P + r * dP`, and likewise for prevote and precommit. They grow with the round so that once the network settles, rounds are eventually long enough to finish (fixes D8). Values are configuration, with testnet defaults to be chosen from measurement (see QC-07 on signature size and verification cost). Ticks are replaced by timers; the engine takes an explicit clock so tests can run deterministically.

## 8. Commit certificates and participation

- Any node holding a quorum of precommits for one `(height, round, block_id)` can assemble the certificate and may relay it. A node that receives a valid certificate for the block it is waiting on commits it (rule 8).
- Verification requires: all precommits in the same round, all for the same block id and height, distinct validators, valid signatures, and total weight above `2W/3` (fixes D6).
- Participation, used for downtime accounting, is taken from the **previous block's certificate as included in the next block** by its proposer. Because the certificate lives in a block that was itself agreed on, every node derives the same participation. It no longer depends on who assembled which subset (fixes D5 and D7). The next proposer may include any valid certificate; if the quorum differs between valid certificates, the rule is "the one included on chain counts", which is deterministic.
- Slashing evidence for downtime uses the on-chain record only.

## 9. Durability

Before a validator sends any prevote or precommit it must write the vote to a **signing journal** on disk and sync it. The journal records, per height: the votes signed (round, type, value) and the current lock and valid values.

On restart the validator reloads the journal and:

- never signs a different vote for a `(height, round, type)` it already signed;
- restores `locked_*` and `valid_*`;
- if the journal's height is behind finalized state, discards it.

This fixes D4. A journal that cannot be written means the validator must stop signing, not carry on.

Operational note: a validator key running on two machines at once will equivocate. The journal does not prevent that; a remote signer or hardware module would. Out of scope here, but required before real value is at stake.

## 10. Validator set, quorum and absence

- Quorum, skip threshold and proposer schedule are computed from the validator set in state (fixes D1, D11). The engine has no notion of "reachable validators" in quorum maths.
- The existing `absent_validators` concept moves to the proposer-wait logic only: if the expected proposer is unreachable, we may shorten our own propose timeout. It never changes how many votes make a quorum.
- If fewer than a quorum of weight is online, the chain stops finalizing. That is the correct behavior of a BFT chain, not a fault to engineer around. The current "halt floor" and automatic resume go away; the chain resumes when enough validators are back.
- Voting weight is bonded stake. Quorum is two thirds of total voting weight in the validator set that state defines for that height, never a count of validators. The active set is the top 100 validators by stake, and no validator may carry more than 20% of weight.
- Validator-set changes (bonding, unbonding, jailing, slashing) are recorded in state during a block and take effect at the next epoch boundary, which is every 1,000 blocks. A block finalized in an epoch is always judged against that epoch's set, so in-flight rounds never see the set change.
- The proposer schedule is weighted round-robin over the epoch's set, computed from state, with nothing random to grind.
- Slashing amounts and the economics are in `QBT_TOKENOMICS.md`.

## 11. Evidence and slashing

- **Equivocation:** two signed votes of the same type from one validator for the same height and round with different values. Already implemented; it must be kept.
- **Amnesia** (precommitting a block, then prevoting a conflicting block in a later round without a justifying prevote quorum) cannot be proven from signed messages alone in Tendermint. It is not slashable under this spec; the signing journal exists to prevent it by honest nodes.
- Evidence names the signing key. Its signatures are bound to the chain id, and before staking the key must be the one the validator set assigns to the voted seat. Under staking see "Punishment under staking" below.

## 12. Invariants to check

These are the statements the tests and the model must establish.

1. **Agreement:** no two honest nodes commit different blocks at the same height, if Byzantine weight is below `W/3`.
2. **Validity:** a committed block was proposed by that round's proposer and passed validity checks.
3. **Lock safety:** if an honest validator precommits block `B` in round `r`, then in any later round it only prevotes a block other than `B` after seeing a prevote quorum for that block in a round after `r`.
4. **Single signature:** an honest validator signs at most one prevote and one precommit per `(height, round)`, including across restarts.
5. **Certificate soundness:** a certificate that verifies is a quorum in one round for one block.
6. **Determinism:** two nodes applying the same chain compute the same state root, block ids and participation.
7. **Liveness (after the network settles):** with at least a quorum of honest validators connected, and an honest proposer in some round, a block commits.

## 13. How we will test it

1. **Deterministic simulator.** Run N engines in one process with a virtual clock and a scripted network: delay, drop, reorder, duplicate, partition. A seed makes any failure replayable. The existing in-process tests are a start but deliver messages in a fixed order.
2. **Byzantine behaviours.** A scripted validator that equivocates, withholds, sends votes for future rounds, replays old rounds, and proposes invalid blocks. Assert Agreement and that honest nodes still progress.
3. **Crash and restart.** Kill a validator at every point between "decided to sign" and "sent", restart from the journal, assert it never signs a conflicting vote and rejoins.
4. **Property tests.** Random schedules, checked against invariants 1 to 6 after every step.
5. **Model checking.** Write the protocol in TLA+ or Quint, with a small validator count, and check Agreement and Lock safety exhaustively for small bounds. I have not done this and it is the step most worth giving to a specialist.
6. **Regression tests for the audit.** One test per item D1 to D11 above that fails on today's code and passes after.

## 14. Migration

Pre-mainnet, so a clean cut is acceptable: this changes vote and certificate formats, so all validators must upgrade together and the testnet restarts from genesis, or the new rules activate at a coordinated height behind a protocol version. Protocol versioning and activation heights are already needed for later features; this is their first use.

Decision: build the version number and activation height first. Status: built (Dec 2026). Each block header carries a protocol version, and a block is accepted only if that version is the one the node's schedule gives for its height. A node that reaches a version it does not implement halts instead of voting. Vote and proposal signatures now include the chain id (`/v2` domains). The chain id is computed once at genesis from the network name and the genesis validators, stored in the state snapshot and never recomputed, so it survives validator-set changes; The protocol schedule is stored in the snapshot too (schema version 4), so a restart cannot swap in a different one. Every path that applies a block (proposal check, live commit, catch-up, sync) goes through the same version check, and older snapshots are refused. What is not built yet is state migration at an activation height, since no version 2 exists. Each protocol version names the rules it uses, a new version switches on at an agreed block height, and any state migration runs at that height. The chain id goes into vote and proposal signing (D10) in the same change. The open validator set is the first rule set that ships behind it.

## 15. Open questions

- Timeout defaults, and the cost of verifying 3,309-byte signatures, which sets a floor on round time (QC-07).
- Whether to follow Tendermint's "last commit in next block" exactly or keep a separate certificate store.
- Weighted round-robin is the working answer for proposer selection. Confirm it gives fair turns when voting weights are very uneven.
- How validator-set changes take effect at height boundaries, and how the first change interacts with in-flight rounds.
- Whether to adopt an existing audited Rust implementation of the consensus core instead of maintaining our own. This is worth a real look before we spend weeks on it.
- Who reviews the finished spec. A model-checked specification plus an outside protocol reviewer is the standard this deserves.

## 16. Order of work

1. Review this document and settle the open questions that change the design.
2. Done: the deterministic simulator exists and its first results are in section 2.1. Extend it with randomized Byzantine strategies to look for a D2/D3 split.
3. Rewrite the engine rules to section 6, with the journal, chain-id signing, quorum from state and certificate rules above.
4. Re-run the simulator, add the property tests, and then model-check.
5. Protocol version number and activation heights, with the chain id in vote and proposal signing (D10). Done.
6. The open validator set on top of that: stake-weighted set in state, quorum from state, bonding and unbonding, epochs, dynamic minting and base fee burn, the 20% cap and non-voting vesting stake. Peer identity is already separate from validator identity at the network layer.
7. Run the randomized Byzantine search, the property tests and the durability tests against those final rules. Then model-check, ideally by a specialist.
8. Genesis allocations and the key ceremony, once at least ten independent validators have joined a public testnet.


## Amounts

Balances, transfer values and bonds are 128-bit unsigned integers (`Amount`) in the smallest coin unit, encoded as 16 little-endian bytes. All arithmetic on them is checked, and the slash percentage is computed in a way that cannot overflow. This leaves room for a one-billion-coin supply with 18 decimals. The number of decimals is still an open decision and nothing in the code depends on it yet.

## Voting power and quorum

A validator's voting power is its bonded stake while it is active, and zero otherwise. A quorum is any set of votes whose power is strictly more than two thirds of the total power in the agreed state. The threshold is computed from that state alone. It does not depend on which validators a node currently thinks are reachable, so every node arrives at the same number. Commit certificates, the previous block's commit, and the engine's prevote and precommit decisions all use this rule. Head counts remain only in status displays. With four equally bonded validators it works out to three, exactly as before. The validator list itself is still fixed at four, and the commit bitmask is still one byte; moving both into state is the next step toward the open set.

## Participation bitmap

The record of which validators precommitted a block is a bitmap with one bit per validator, `ceil(n / 8)` bytes for `n` validators, encoded with a 4-byte length in front. It replaces the single byte that could only describe eight validators. There is exactly one valid encoding for a given set: the right length and no bits beyond the last validator. A block whose bitmap differs from the one derived from its signed certificate is rejected, so a proposer cannot change a block's bytes without changing what it says. The validator count is still the fixed four, so the bitmap is one byte for now.

## Validator count

The validator list lives in state and its length is not fixed in the core or
consensus crates. Each validator has a bond and an absence counter, the
snapshot stores both with a count prefix (at most `MAX_VALIDATORS` = 256), and
quorum, the proposer rotation and round skipping (see below) follow
the set. The chain id includes the count, so a snapshot for a different
validator set is refused.

Limits today:

- A single-validator chain is not supported.
- Dev networks (`--dev-keys`) are limited to 4-16 validators
  (`--dev-validators`), because dev keys come from a small seed space. Real
  networks use a validator-set file of any size up to `MAX_VALIDATORS`.


### Bounds on sizes and sums

- Validator ids are enumerated from the count as a `usize` range, so a set of
  exactly `MAX_VALIDATORS` (256) works even though 256 does not fit in an id.
- Bonds must sum to no more than `Amount::MAX`. Setting a bond that would break
  this fails with `Overflow`, and a snapshot whose bonds break it is refused.
  Weight sums therefore never saturate.
- Lists decoded from the wire (transactions, votes, evidence, accounts) refuse
  a declared length larger than the bytes remaining, and reserve at most 1024
  slots up front, so a lying length cannot force a large allocation.

### State root (v7)

The state root is a hash over a versioned domain tag (`qubit-state-root/v7`),
the chain id, the protocol schedule, the staking numbers (epoch length, caps, slash rates, unbonding time), the validator key registry, every bond and
absence counter, the staking registry (below), the applied evidence hashes
(sorted) and every account, each section length-prefixed. Local data such as
the mempool is not part of it. A test changes each part in turn and checks that
the root moves. Snapshot schema is now v8 and carries the staking numbers, so a restart cannot swap them; numbers the rules cannot run on (a zero-length epoch, shares above 100%) are refused on load; older data directories are refused.

### Transactions (v3 format)

Every transaction is one tagged format: sender key, nonce, fee cap, tip, then a kind
tag and that kind's fields. The kinds are Transfer, Bond, BeginUnbond and Unjail. The
signing domain is `qubit-tx/v3` and covers the chain id and the whole encoding
including the kind, so a signature for one kind cannot be replayed as another,
and an unknown kind is refused outright. The three staking kinds are valid only
from protocol version 2 on; a block under version 1 that carries one is
rejected on every path (mempool, proposal, apply), so a chain that has not
activated the open validator set behaves exactly as before.

### Staking registry

Keyed by validator public key, in key order, so there is one encoding per
state. Each entry holds the transport key, bonded stake, status (Pending,
Active, Jailed), the height a jail ends, a banned flag and withdrawals in
flight. The sender's key is the validator's identity. Bond registers a new key
(at least the minimum, 0.001% of current supply, never below 1) or adds to an
existing one (any amount, same transport key). BeginUnbond moves stake into a
withdrawal that returns to the account at a release height and stays slashable
until then; at most 16 are in flight per key and two in the same block merge.
Unjail returns a jailed key to Pending once its sentence is over. A banned key
stays in the registry after its stake is gone so it cannot register again.
Matured withdrawals are credited back at the start of each version 2 block.
Total supply counts account balances, the genesis bonds and everything locked
in the registry, and no staking operation changes it.

### Active set and epochs

An epoch is 1,000 blocks. The block at the end of each epoch (height divisible
by 1,000, version 2 and later) computes the set for the next epoch, which starts
one block later. The set is recomputed from the registry and the set in force:

1. Eligible means not banned, not jailed, and bonded at least the minimum.
2. Members of the old set that are still eligible stay.
3. Candidates are ranked by bonded stake, ties by public key bytes, and join in
   rank order. In a full set (100) a candidate must outrank the weakest member
   to take its place.
4. Voting power may grow by at most one third of the old set's total per
   epoch, and one budget covers everything that adds power. Members that top up
   their bond spend it first, in key order, and get a partial top-up when the
   budget runs short; the rest follows in later epochs. Joiners spend what is
   left: the first candidate that does not fit, and everyone ranked below it,
   waits for the next epoch (strict order, so a smaller stake cannot jump the
   queue). A member already held at the cap asks for nothing more, so a large
   stake the cap holds back does not use the budget every epoch. A set with
   nobody left from the old one is rebuilt without the limit.
5. Voting power is bonded stake. From 10 members on, powers are capped by
   water-filling so no member holds more than 20% of the total.

Power that goes away is not limited, because it cannot be: a member that
unbonds, is slashed, jailed or banned no longer has the stake that gave it the
power. So the limit is on power being added, not on the total moving. Without
the top-up rule, one of four equal members could raise its bond tenfold and
hold about 77% of the power one epoch later.

The state keeps the last two sets (the current one and the one before it), each
with its start height, in key order; a validator's position in its epoch's set
is its id for that epoch only. Each validator's registry status is updated at
the boundary (Active for members, Pending for the rest, Jailed unchanged).
Evidence against a validator that has left does not depend on this history,
because a withdrawing validator stays in the registry for the whole unbonding
period.

### Reading votes against the right validators

A vote names its validator by a number, which only means something together
with the set it was assigned in. So every check that reads votes first asks for
the view of the height in question: the signing keys and voting powers of that
height's validators. Under staking the view is the active set of the epoch
containing the height, with the powers fixed at the boundary; before staking it
is the fixed genesis set weighed by current bonds, exactly as before. A block's
commit certificate is read at the block's own height, and the previous block's
commit (carried in the next block) at the previous block's height, so a
certificate stays valid after the set changes. This closes the reviewer's R3-04.
Quorum and skip thresholds are computed from the same view. The engine finds
its own seat in the view by public key at the start of every height; a node
that is not in the epoch's set follows the chain but does not vote or propose,
and a late precommit for the previous block is read against the previous
block's set. Presence information recorded against one epoch's numbers is
dropped when the set changes.

### Activation

Version 2 starts with a working validator set. In the last version-1 block (or in the genesis block, when a network starts directly on version 2) every genesis validator with a bond becomes a registry entry, keyed by its validator key and carrying its transport key, and the first active set is chosen from them with no minimum bond and no join limit. A handover that would produce an empty set is refused. The old bond list stays as a legacy record, because the first version-2 block carries the last version-1 commit, which is still checked against it; once an active set exists the legacy bonds no longer count toward supply. A chain that never reaches a version-2 activation height is untouched.

### Nodes outside genesis

A node whose key is not in the genesis validator set starts with `--join`. It
syncs and verifies the chain like any other node, holds no seat, and neither
votes nor proposes. When the registry puts its key into an active set, it finds
its seat by key at the start of that epoch and begins to vote. Which peers may
deliver consensus messages follows the registry: the members of the newest two
active sets (the genesis validators until a first set exists). Validator
presence is tracked by key, because seat numbers are renumbered every epoch.
`--join` is refused for a key that is already a genesis validator, and a genesis
validator that does not match its row of the set is refused as before.

### Punishment under staking

**Double-signing.** Equivocation evidence carries the public key that signed
the two conflicting votes, next to the votes themselves. A vote only names a
seat number, and seat numbers stop meaning anything once the set changes, so
the key is what makes the evidence usable after the validator has left the
active set. Under staking the evidence is checked for two valid signatures by
that key on different blocks at the same height, round and vote type. The
signature domain covers the chain id, so evidence from another network does not
verify. A key that signs conflicting votes has incriminated itself whatever seat
it claimed, so no history of old validator sets is needed, and evidence stays
usable for as long as the stake is locked, which includes the whole unbonding
period.

The punishment lands on the key's registry entry: 5% of the stake it has bonded
and of every withdrawal still unbonding is burned, rounded down piece by piece,
and the key is banned for good. A banned key cannot bond again but can still
withdraw what is left. The validator keeps its seat until the next epoch
boundary, because powers are fixed per epoch; the boundary then leaves it out.
Evidence is refused, and not remembered, unless the key is in the registry and
not yet banned and the votes are from a height before the block that carries
it. Anyone can make a key and sign two conflicting votes for free, and every
accepted proof is kept for replay protection, so proof that punishes nobody
would be a free way to make the state grow. The same rule means a key is
punished once however many pieces of evidence exist. A proposer tries each
queued item on a scratch copy of the state first, so it never builds a block
that a node would refuse. Before staking the evidence also
names the signer, which must be the key the fixed validator set assigns to that
seat, and the punishment is the old one.

**Downtime.** Each registry entry counts the blocks of the current epoch whose
commit it did not sign while a member of the active set. A block's commit is
read against the set that signed it, and it is counted only if that is also the
set in force for the block carrying it; the single commit that straddles an
epoch boundary belongs to two windows and is counted in neither. At the epoch
boundary every counter goes back to zero. **Downtime is counted but not punished
in version 2.** The commit a proposer includes decides who looks absent, and a
penalty would give proposers a lever against honest validators. A penalty needs
proof of absence that no proposer can shape, and waits for one. Until then a
validator that is offline simply earns nothing for those blocks. The window is
one fixed epoch, not a rolling one, because that is exact and cheap to check on
every node.

Burned coins leave the supply for good, which is why the minimum bond, a
fraction of supply, follows it down.

Who proposes at a given height and round is drawn by voting power under
staking. Hash the domain `qubit/proposer/v1`, the chain id, the height and the
round; read the first 16 bytes of the hash as a number; take it modulo the
view's total power; and walk the seats in key order until the running total
passes that number. Every node computes the same answer from public data, a seat
is chosen about as often as its share of power, and a seat with no power is
never chosen. This is proportional in the long run, not an exact repeating
schedule: a small validator can propose twice in a row, and a large one can wait
a while. Before staking the proposer is still `(height + round) % count`, so
version 1 chains behave as before.

Numbers are protocol constants, not state. The unbonding period is 21 days of
blocks assuming a 6 second block. Nodes now pace blocks (`--min-block-seconds`,
default 6): the first-round proposer waits three engine ticks of two seconds
before proposing, so a measured four-node network finalizes one block about every
6 seconds. The pace is kept by honest proposers only. A proposer that ignores it
can go faster on its own turn; enforcing it needs block timestamps, which come
before mainnet. The constants stay a placeholder until then.

### Re-proposing a locked block, and early messages

A validator locked on a block proposes that block again when its turn comes.
The proposal is signed by the validator whose turn it is; the block's own
`proposer` field names whoever first built it, so it only has to be a member of
the validator set, not the signer. Requiring them to match meant a re-proposal
by anyone but the builder was always rejected, and validators locked on
different blocks could never converge.

Authenticated proposals and votes for a round up to 8 ahead of ours are kept
(one proposal per round, at most two distinct votes per validator and vote type
per round) and handled when we enter that round. Everything is cleared on a new
height. Without this, a proposer that moved on a moment before the rest had its
proposal dropped on arrival.

### Skipping ahead is weighted

A validator leaves its round for a later one only when validators holding more
than a third of the voting power (`skip_power()` = total / 3 + 1) have been seen
at a later round. It moves to the highest round that much weight has reached.
Counting validators instead would let many light ones outvote a few heavy ones,
and a validator with no voting power never moves anyone. The count-based
`skip_threshold` is gone.

### The node layer and set size

Peers are identified by a node id derived from the validator's own public key,
so the network layer never depended on the number of validators. The lookup
tables between validator id and node id, the connectivity tracking, the slash
watcher, and the health report (status RPC, metrics, logs) are now sized from
the validator set instead of four. The status encoding carries a validator
count, refused above `MAX_VALIDATORS`. A change of validator count is taken as
a new baseline by the slash watcher, not reported as a slash. An id outside the
set fails at startup with a clear error. An end-to-end test (`validator_count`)
runs seven node processes: they finalize, agree on a state root, keep going with
two stopped, and stop with three stopped.

### Catching up

A node learns of finalized blocks two ways: gossip, as each node that
finalizes relays the block, and sync, where a node that is behind pulls ranges
of blocks from its peers over RPC. Both end in the same checks. A block is
applied only if it links to the node's head, carries a valid supermajority
commit certificate, passes evidence and transaction checks, and reproduces its
state root. So no peer can make a node adopt a bad block, and peers are only
ever a question of liveness.

Review findings, fixed:

- The sync client trusted two lengths a peer sends. A batch reply claiming four
  billion blocks made the client reserve memory for all of them and abort the
  node; an error reply with a false text length made it panic. The batch count
  is now checked against what was asked for (never more, and the reservation
  follows the ask), and error text is read with bounds checks.
- A peer that accepted a connection and then sent nothing held the caller
  forever, and the caller is the maintenance thread that keeps the node
  syncing. Client connections now time out on read and write.
- A node holding its own proposal refused a gossiped finalized block that
  differed from it, even though the block carried a valid certificate, and
  waited for sync to hand it the same block. It now adopts the certified block;
  the certificate is what makes it final, not agreement with the local
  proposal. A block with a broken certificate is still refused.

### Attack simulation

`engine/sim_byzantine.rs` runs the real engine against a randomized attacker
that controls just under a third of the validators (1 of 4, 2 of 7). The
attacker's validators also run the honest engine, and on top of that, every
quarter second of virtual time, it signs two different votes for the same slot
and splits them between honest nodes, sends two different proposals for a round
it leads, replays old captured messages, and sends votes for heights and rounds
far from the live ones. The network under it drops, duplicates and reorders
messages and is partitioned and healed at random.

Two things are checked for every seed. Honest validators never finalize
different blocks, and no honest validator ever signs two different votes for
the same slot, both checked as messages flow. After the network heals, the chain
must reach four more heights while the attacker keeps going.

Under staking from genesis (what a launch uses) 40 seeds each at 4 and 7
validators pass. `QUBIT_SIM_SEEDS=<n>` runs the first n; CI runs 4.

Known gap, found by this test: on the older fixed validator set (before
protocol version 2) a slashed attacker's weight drops to zero at once, so a last
commit that carried its precommit can fall below today's quorum, and then no
honest proposal is valid again. Staking networks freeze power per epoch and do
not have this. The two fixed-set tests are `#[ignore]`d with that reason; fix
or retire that path before anyone runs a pre-v2 network for real.

`state/property_tests.rs` feeds random transaction streams (wrong nonces, fee
caps under the base fee, oversized amounts, bonds, unbonds, self-sends) to the
state machine and checks that an accepted transaction burns exactly the base
fee, a refused one changes nothing, a snapshot reloads to the same state root,
and the same stream always ends in the same root.

## Monetary parameters (decided, not yet implemented)

- Amounts have 18 decimals on 128-bit integers.
- Issuance per epoch (1,000 blocks) follows the bonded ratio of voting stake:
  3% a year at or above the target, 5% with nothing bonded, linear between.
  The target is 40% of voting-eligible supply at launch and rises 5 points a
  year to 60%, a ramp fixed at genesis.
- Non-voting (vesting) stake earns the same rate as voting stake, carries no
  voting weight, and is left out of the bonded ratio.
- Base fee is burned; the tip goes to the including validator. No hard cap.


## What a node reports about validators

The set changes every epoch, so nothing a node reports is keyed by seat.

- Health, logs and metrics name a validator by the first 8 bytes of its public key (16 hex characters). A seat number is only reported while the node is itself a member (`is_member`), because a follower's or outsider's seat means nothing.
- Stake, active, jailed and banned come from the registry, not from the genesis bond list, which never changes under staking.
- Counts (active, floor, quorum, absent) are 16 bits wide. A full set of 256 does not fit in 8 bits.
- Slash events come from the evidence in each finalized block and are checked against the registry: the key must now be banned. A mismatch is logged at WARN as `SLASH MISMATCH`. Downtime is not reported as a slash, because it is only counted.
- The `GetValidatorBond` RPC takes a seat in the set now in force and answers from the registry.

## Starting a network

A node with no stored state starts only from a genesis file (`--genesis`), which begins under staking at height 0. Without one it refuses to start, so a real node can never create a fixed-validator chain of its own. `--dev-keys` is the one exception and is for tests only. The older fixed-set rules still exist in the code for the dev harness and old stores, and are removed in a later step.

## Reachability is monitoring only (done 18 Dec 2026)

What a node can reach on its network no longer affects consensus at all. The "absent" and "halt floor" ideas from the early engine are now only a status display (`REACHABILITY LOW` in the logs, `halted` in health):

- A vote counts if the validator has voting power in the agreed set, whether or not this node has a direct connection to it. A validator reachable only through a relay is a full participant.
- The quorum is more than two thirds of the agreed power, always.
- Nothing stops voting, committing or starting a height because of reachability, and a node that comes back into contact does not restart a height.
- A proposer that never shows up costs one normal propose timeout. The old shortcut that skipped a proposer this node could not reach is gone, because each node's guess differs.
- There is no ceiling on the number of rounds at one height. The old ceiling (ten per validator) turned a long run of failed rounds into a permanent stop. A peer can still pull a node only 64 rounds ahead of its own.

Tested with every node holding a different wrong belief about who is gone (it kept finalizing; the old code stopped at height 0) and with a height continuing past round 40 on four validators.

Not done yet from the same review: proof-carrying lock recovery (proposals that show the two thirds of prevotes that justify moving off a lock), a signed-proposal journal, and a single gate that refuses to sign for a version this build does not support.

### What the chain id commits to (done 18 Dec 2026)

A network started from a genesis file gets its chain id from the whole launch, not only the name and signing keys: the network name, the five owner addresses, the launch supply, every validator's signing key **and** transport key, the protocol activation schedule, and every staking number (unbonding time, epoch length, caps, slash rate, minting and fee settings). The inputs are all chosen before block 1, so the id is not circular. Change any one and the id changes, so two launches that share a name and signing keys but differ in who owns the treasury, or in a rule, cannot replay each other's transactions or votes. The domain string is `qubit-chain-id/v3`; changing what the id covers means a new domain string. `genesis check` prints the id, and the ceremony compares it with everyone else's. The older networks built without a genesis file (development networks) keep the earlier name-and-keys id.

### Evidence must match the set it is about (done 18 Dec 2026)

Double-sign evidence is accepted only if (1) the signer's key was a member of the active set in force at the height of the offending votes, and (2) that set is still on record. Two consequences worth knowing. A key that bonded after the offence, or never held a seat, cannot be charged for votes it had no right to cast. And evidence has to arrive within about two epochs (`ACTIVE_SET_HISTORY` = 2 sets are kept), which is much shorter than the 21-day unbonding period. Keeping more history is a state-size cost, one validator-key list per epoch kept, and can be raised later with a protocol version; this is a decision to revisit before real value is at stake. Evidence found after the window is dropped, not applied.

### The pending-transaction pool is bounded (done 18 Dec 2026)

A node holds at most 10,000 waiting transactions and 32 MiB of them, and no sender may have more than 64 waiting. When the pool is full, a newcomer gets in only by paying a higher tip than the lowest one waiting, which is then dropped; otherwise it is refused with a "pool is full" error that says nothing about the transaction itself, so it can be sent again later. Transactions whose sender's nonce has moved past them are dropped after every finalized block. The list of hashes used to ignore repeats keeps the newest 100,000 and forgets older ones; a forgotten transaction sent again is checked like any other, and an applied one fails on its nonce. These limits are per node and are not consensus rules, so nodes may differ. Not yet bounded: how fast one peer may send us transactions (rate limiting belongs in the network layer).

### Proposals are journaled and one gate decides whether to sign (done 18 Dec 2026)

Votes were already written to disk before they were signed. Proposals now are too: a proposer records the block hash it is about to sign for a `(height, round)` in the same journal, and will never sign a different block for that round, even after a restart. A restarted proposer that rebuilds its block differently stays silent for that round and the round times out. Repeating a proposal (rebroadcast) only repeats the journaled block. One check, `may_sign`, sits in front of every vote and proposal: a node with no seat, or at a height whose protocol version this build does not implement, signs nothing. Tests: refusal after a journal failure, refusal of a second block, the restart case, and the unsupported-version case.

**Still not built from the R5-01 list:** the valid-round proof (a prevote proof carried with a re-proposal so a locked validator can safely move to a new block), and persisting the round number itself so it can never go backwards after a restart (today the lock and each vote are persisted, the round is re-learned from peers). Both change the wire format and need their own design.
