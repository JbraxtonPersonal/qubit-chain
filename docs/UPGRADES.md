# How upgrades work

The first live upgrade is in development. **No activation is scheduled for qubit-testnet-1.** It is an unaudited testnet and may still be reset. Operators have nothing to change now.

## Two kinds of release

**Compatible releases** fix bugs, close security holes, or make the node faster. They do not change what counts as a valid block. Old and new nodes keep agreeing, so each operator installs the release whenever they get to it. Nobody has to act at the same moment. Release notes say "compatible" and name what changed.

**Rule-changing releases** change what a valid block is: validation, fees, staking numbers, the layout of a vote. A node on the old rules and a node on the new rules disagree about the same block, so the chain would split if they ran side by side with no agreed switch-over point. These go behind an **activation height**.

## Activation heights

Every block header carries a protocol version. A node accepts a block only if its version is the one the node's schedule assigns to that block's height. A rule change is a new version with a first height, announced far enough ahead for validators to install the release before it.

A node that knows the schedule stops voting at a version it cannot execute. A legacy v2 binary has no entry for the first live upgrade. It will still expect v2 and may keep voting for v2 blocks. Operators must coordinate the first switch.

## First live upgrade

The launch schedule determines the chain ID. The schedule in each snapshot also contributes to that block's state root. Changing either at startup would invalidate existing commitments.

A future release can bind a first v3 height to the exact testnet chain ID. With 1,000 blocks per epoch, block 1,000 closes the first epoch and block 1,001 starts the next. The activation must be the first block of a later epoch. There is no local override or privileged node.

1. Replay through the last v2 block using the original schedule. The epoch closes under v2.
2. Propose and verify the next block as v3. Verify its parent commit against the previous validator set.
3. Record the v3 entry on a copy of the state before processing that block's transactions. The migration itself changes only the schedule. Normal block effects still apply.
4. Commit the copy only if the block passes all checks. A rejected block leaves the parent untouched.
5. On restart or checkpoint sync, require the schedule appropriate to the finalized height. A node replaying from an older snapshot executes the same transition.

This first migration preserves the snapshot format. Future changes to stored fields will need explicit decoders and migration tests. The release must retain the historical activation for replay.

## Notice

For a rule-changing release:

1. The release and its notes are published at least **14 days** before the activation height on a public network (the testnet may use less).
2. The notes give the activation height, the date it is expected (blocks come about every 6 seconds), what changes, and what operators must do.
3. Validators confirm in public that they are ready. Voting power is public, so anyone can add up how much is ready.
4. The activation height is not confirmed unless more than two-thirds of the voting power has said it is ready. Below that, the chain would stall or split at the switch-over.

Compatible releases need no notice period. Security fixes may ship at once and be explained afterwards.

## What nobody can do

No one can force a validator to upgrade. A permissionless network follows the rules that more than two-thirds of the voting power runs. Qubit Labs publishes releases and proposes activation heights, and it has no way to impose them.

## Before activation

Rehearse a rolling upgrade on a disposable network using separate test keys. Include an old validator, a late joiner, a restart on each side of the boundary, and a pruned peer. Verify matching finalized hashes, validator sets and balances. Check that insufficient upgraded stake cannot finalize the new version. Readiness is currently an operator check. There is no automatic cancellation if readiness falls after the release ships.

If operators lose quorum, stop and compare the last finalized height and hash before recovering. Never run a validator key on two machines or roll a signer back across a finalized upgrade. Preserve signing journals. Once v3 finalizes, recovery must follow that history.

On-chain proposals, stake-weighted readiness signals and later migrations are separate work. Any reset will be announced in advance.
