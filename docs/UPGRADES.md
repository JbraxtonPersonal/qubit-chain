# How upgrades work

Status: the policy is written. The mechanism for changing the rules of a running network is **not built yet** (see "What is missing").

## Two kinds of release

**Compatible releases** fix bugs, close security holes, or make the node faster. They do not change what counts as a valid block. Old and new nodes keep agreeing, so each operator installs the release whenever they get to it. Nobody has to act at the same moment. Release notes say "compatible" and name what changed.

**Rule-changing releases** change what a valid block is: validation, fees, staking numbers, the layout of a vote. A node on the old rules and a node on the new rules disagree about the same block, so the chain would split if they ran side by side with no agreed switch-over point. These go behind an **activation height**.

## Activation heights

Every block header carries a protocol version. A node accepts a block only if its version is the one the node's schedule assigns to that block's height. A rule change is a new version with a first height, announced far enough ahead for validators to install the release before it.

A node that reaches a version it does not implement halts. It does not guess at the new rules and does not vote on them. That makes a validator that missed the upgrade fail safe: it stops, and its stake is untouched (downtime is counted, not punished).

## Notice

For a rule-changing release:

1. The release and its notes are published at least **14 days** before the activation height on a public network (the testnet may use less).
2. The notes give the activation height, the date it is expected (blocks come about every 6 seconds), what changes, and what operators must do.
3. Validators confirm in public that they are ready. Voting power is public, so anyone can add up how much is ready.
4. The activation height is not confirmed unless more than two-thirds of the voting power has said it is ready. Below that, the chain would stall or split at the switch-over.

Compatible releases need no notice period. Security fixes may ship at once and be explained afterwards.

## What nobody can do

No one can force a validator to upgrade. A permissionless network follows the rules that more than two-thirds of the voting power runs. Qubit Labs publishes releases and proposes activation heights, and it has no way to impose them.

## What is missing

The activation schedule is fixed at genesis and is part of the chain id. A running chain cannot add a new entry to it. Today, changing the rules means a new genesis, which is acceptable for the testnet and is not acceptable for a network holding real value. Before mainnet we must decide and build how an activation gets added to a live chain, for example an on-chain proposal that stake votes on, or a schedule entry included in a release and bound to the chain by a rule validators already run. State migration at an activation height is also not built, because no second rule set that needs one exists yet.

Until that is built, the testnet may be reset with a new genesis and a new chain id when the rules change. Each reset is announced in advance.
