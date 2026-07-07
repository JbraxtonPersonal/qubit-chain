# Deterministic evidence-based slashing (Phase 1)

## Principle

Slashing-relevant state may only change while deterministically processing a
finalized block, using data contained in that block. A node must never mutate
bond state because of something it personally observed on the network.

## Block structure changes

Each `Block` now carries:

| Field | When set | Purpose |
|-------|----------|---------|
| `evidence: Vec<EquivocationEvidence>` | Proposal | Self-contained conflicting signed votes |
| `commit_participants: u8` | Finalize | Bitmask of validators whose precommit counted toward commit |
| `commit_precommits: Vec<SignedVote>` | Finalize | Signed precommit certificate proving `commit_participants` |

**Voting hash** (`proposal_hash`) covers header + transactions + evidence only.
It deliberately excludes both finalize-time fields: precommits sign
`proposal_hash`, so including them would be circular. The full `hash()` (chain
linkage) covers everything, including the certificate.

`commit_participants` is filled by the round proposer at finalize time and, on
its own, is only a *claim*. It is made trustworthy by the accompanying
`commit_precommits` certificate.

## Commit certificate (verifying `commit_participants`)

`commit_participants` directly drives downtime slashing, so it cannot be an
unverified proposer claim. Since it is excluded from `proposal_hash`, no vote
signature covers the bitmask itself. Instead, every block (except genesis)
carries `commit_precommits`: the actual signed precommits that justify the
commit. `StateMachine::verify_commit_certificate` runs on **every** node,
before any state mutation, and enforces identically:

- each precommit signature is valid for its claimed validator;
- each is a `Precommit` for this block's height and `proposal_hash`;
- no duplicate validators;
- every certified validator was active (bonded) at the moment the block is
  processed;
- `commit_participants` equals **exactly** the set derived from the
  certificate — a proposer cannot mark a validator present without a signature,
  nor mark a certified validator absent;
- the certificate meets the supermajority floor `ceil(2/3 · N)` — the same
  floor consensus uses to finalize, so it holds for any honestly finalized
  block.

This makes participation independently verifiable by any node, including
catch-up nodes replaying history from RPC/gossip — not a trusted claim. A block
whose bitmask disagrees with its certificate (or whose certificate is
malformed, under-signed, or forged) is rejected via
`CoreError::InvalidCommitCertificate`, and followers refuse to advance on it.

### Why a certificate instead of local re-observation

An alternative is having each follower compare the proposer's claim against its
own observed precommits. That reintroduces exactly the local-observation
nondeterminism this redesign removes: two honest nodes that committed via
different (but both valid) 2/3 subsets would disagree on whether to accept the
same finalized block, which can fork the chain. A signed certificate is
objective and yields an identical accept/reject decision on every node.

### Known residual (documented, bounded)

The certificate proves that everyone marked present did precommit, and that
noone was falsely marked absent. The one thing it cannot prove is
*completeness*: a proposer may **omit** a precommit it legitimately received
(marking a present validator absent by leaving it out of the certificate
entirely). This is bounded and non-critical in Phase 1:

- the certificate must still satisfy the `ceil(2/3 · N)` floor, so a proposer
  cannot omit enough validators to fabricate a quorum failure;
- downtime requires `DEV_DOWNTIME_WINDOW_BLOCKS` (5) *consecutive* absences
  while proposers rotate round-robin, so no single malicious proposer controls
  enough consecutive blocks to push an honest validator to the slash threshold.

Closing this fully (e.g. requiring the maximal observed precommit set, or
gossiping precommit certificates independently of the proposer) is deferred.

## Equivocation evidence

`EquivocationEvidence` contains two conflicting `SignedVote` values (same
validator, height, round, vote type; different block hashes). Every node
re-verifies both signatures and the conflict when processing the block.
Invalid evidence rejects the block. Replay is prevented by tracking applied
evidence hashes in state.

**Phase-1 cap:** `MAX_EVIDENCE_PER_BLOCK = 4` (see `qubit-core::evidence`).
This bounds block growth from evidence spam; richer anti-spam is deferred.

Local equivocation observation queues evidence for the next proposal; it does
not slash immediately.

## Downtime

Local per-round downtime counters are removed from the live consensus path.
Downtime is derived from finalized `commit_participants` history:

- Each finalized block records which validators precommitted for that block.
- If a validator is absent for `DEV_DOWNTIME_WINDOW_BLOCKS` (5) consecutive
  finalized blocks, downtime slashing is applied once during block processing.

All nodes compute the same outcome because finalization already established
agreement on participation data, and the commit certificate makes that data
independently verifiable rather than a trusted proposer claim.

The downtime check is ordered **check-then-update**: the slash decision reads
the absence counters accumulated by *prior* finalized blocks only, and then
folds the current block's participation into the counters for future blocks.
This ordering is what lets a proposer compute `state_root` at proposal time
(when the block's own `commit_participants` is still unknown / zero): the slash
decision never depends on the current block's participation, so preview and
real application reach an identical root.

## State root

Proposal `header.state_root` is the post-block root after simulating evidence +
transactions (with `commit_participants = 0` for preview). Downtime for the
current block depends only on prior finalized participation, so proposers can
compute the root before finalize metadata is known.

`apply_block` verifies the header root matches computed state after applying
evidence, transactions, and downtime rules.
