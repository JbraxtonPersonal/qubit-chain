# Qubit: a post-quantum proof-of-stake blockchain

Version 0.5, December 2026. Draft.

James Braxton, founder. Contact: jbraxton_professional@outlook.com

This document says what Qubit is today, what is built and tested, and what is not. Where something is designed but not built, it says so. Numbers are the current protocol parameters; the detailed specifications are linked at the end.

## 1. What Qubit is

Qubit is a Layer 1 blockchain written in Rust. Its signatures and key exchange use post-quantum algorithms, and its consensus is a Byzantine fault tolerant proof-of-stake protocol with finality: once a block is final, it is not reversed.

Anyone who bonds enough QBT, the native coin, can become a validator. The most-staked validators take part in consensus, vote in proportion to their stake, and earn newly minted QBT. The network does not depend on a fixed list of validators or a trusted operator.

Qubit is early. It runs as a four-validator test network that the founder operates. It has no independent audit and its coins have no economic value yet.

## 2. Why post-quantum signatures

Most blockchains sign with elliptic-curve schemes such as ECDSA or EdDSA. A large enough quantum computer running Shor's algorithm could derive a private key from the matching public key. Nobody can say when such a machine will exist. A chain that wants to be safe against it has to be built with other cryptography from the start, because changing the signature scheme of a live chain with funds on it is slow and risky.

Qubit uses the NIST-standardized schemes, with no classical fallback:

| Purpose | Algorithm | Standard |
| --- | --- | --- |
| Signatures (transactions, votes, proposals) | ML-DSA-65 | FIPS 204 |
| Key exchange between nodes | ML-KEM-768 | FIPS 203 |
| Hashing | SHA3 | FIPS 202 |
| Encrypted transport | ChaCha20-Poly1305, keyed from the ML-KEM exchange | |

The cost is size. An ML-DSA-65 signature is about 3.3 KB and a public key about 1.9 KB, many times larger than their elliptic-curve counterparts. Blocks, certificates and state are larger as a result, and the protocol is built with that in mind.

## 3. Consensus

Qubit uses a Tendermint-style protocol. Each height has rounds. In each round a proposer suggests a block, validators prevote, then precommit, and a block with precommits from more than two thirds of the voting power is final. Votes carry ML-DSA signatures, and a certificate of those signatures is the proof that a block is final.

**Safety.** The protocol does not finalize two different blocks at one height as long as validators holding less than one third of the voting power are faulty. A validator keeps a durable record of every vote and proposal it signs and refuses to sign anything that conflicts with it, including after a crash and restart.

**Liveness.** If a proposer is offline or slow, validators time out and move to the next round with a new proposer. If more than one third of the power is offline, the chain stops rather than risking a fork.

**Block interval.** Nodes pace blocks to about 6 seconds. This is kept by honest proposers; a proposer that ignores it can produce a block sooner on its own turn. Enforcing the interval needs block timestamps, which are not built.

**Launch identity.** The chain id is a hash of everything that defines the launch: the network name, the allocation owners, the opening supply, every genesis validator key, the protocol schedule and the staking parameters. A transaction signed for one network is invalid on any other, and two networks that differ in any launch input cannot be confused.

## 4. The validator set

Validator rules are written into the protocol and take effect at epoch boundaries. They are specified in `OPEN_VALIDATOR_SET.md`.

- **Joining.** A validator bonds at least the minimum, which is 0.001% of the current supply (about 10,000 QBT at launch), using a Bond transaction. The minimum is a floor against dust validators. Competition for a place in the active set, not the floor, sets the real cost of entry.
- **Active set.** The 100 validators with the most stake are active. The set is recomputed every 1,000 blocks and applies from the next block.
- **Voting power** equals bonded stake, capped at 20% of the total once the active set has at least 10 validators. Stake above the cap earns nothing extra and does not vote.
- **Change limits.** At most one third of the previous voting power may be added per epoch, and reductions share a budget of the same size, so the set cannot be replaced in one step. A banned validator is removed at once.
- **Leaving.** A validator asks to unbond. Its stake stays locked for 21 days and stays slashable during that time.
- **Proposers** are drawn by voting power, so a validator with twice the stake proposes about twice as often.

## 5. Punishment

If a validator signs two conflicting votes at the same height and round, a proposer who sees the two signed votes can include them in a block as evidence. The evidence is checked against the validator set at the height of the offence. The validator loses 5% of its bonded stake (burned), its key is banned permanently, and the rest returns after unbonding.

Downtime is counted per epoch and recorded in state but carries no penalty in version 2. A proposer chooses which votes appear in a certificate, so absence is not strong proof, and a penalty would let a proposer hurt honest validators. The penalty returns once absence can be proven in a way no proposer can shape.

## 6. The coin: QBT

The starting supply is 1 billion QBT with 18 decimals. There is no token sale, and the market sets the price. There is no hard cap.

**Issuance.** New QBT is minted at each epoch boundary and paid to validators in proportion to their frozen epoch stake. The annual rate moves between 3% and 5% depending on how much of the voting-eligible supply is bonded. The target is 40% bonded, rising 5 points a year to 60%. Below the target the rate rises toward 5%; above it, it falls toward 3%.

**Burn.** A base fee on every transaction is burned, so heavy use offsets issuance.

**Genesis allocation.**

| Bucket | Share | Terms |
| --- | --- | --- |
| Liquidity | 40% | Locked by protocol rule. 5% at launch, the rest released evenly over 4 years. No voting weight. |
| Treasury | 25% | Held by a Foundation under published release rules. No voting weight while locked. |
| Strategic | 25% | 10% validator program, 7.5% awards, 7.5% reserve, paid out over 2 to 4 years. |
| Founder | 10% | Vests over 4 years. Earns staking rewards. No voting weight while vesting. |

Locked and vesting coins can be bonded and earn issuance, but they carry no voting weight and do not count toward the bonded target. At launch the genesis validators hold 1 million QBT as ordinary bonded stake. The remaining 99 million of the validator program sits unlocked in the founder's account and is bonded gradually as independent validators join. The treasury release schedule, spending cap and signers are not yet decided. Details are in `QBT_TOKENOMICS.md`.

## 7. Other design points

- **Accounts.** An account model with an address derived from the ML-DSA public key, nonces for ordering and replay protection, and typed transactions: transfer, bond, begin-unbond and unjail.
- **Transaction pool.** Bounded in count, size and per-sender share. When full, a new transaction must outbid the lowest tip. Stale transactions are dropped after each block.
- **Storage.** A crash-safe embedded database. Finalized blocks and state snapshots are written together and the node recovers from a hard kill without losing finality.
- **Networking.** Encrypted peer-to-peer gossip. Each connection runs a mutually authenticated handshake with a fresh ML-KEM key, so a later key compromise does not expose earlier traffic.
- **Upgrades.** Protocol rules are versioned and a new version activates at a height the network agrees on, so old rules keep running until then. Validators install the upgrade themselves.

## 8. Status and limits

**Built and tested.** The cryptographic layer; the account and transaction state machine; the consensus engine with the open validator set, stake-weighted voting, proposer draw and epoch changes; staking, unbonding and slashing; issuance and burn; the vote and proposal journal; bounded transaction pool; persistence; encrypted networking; peer sync for new nodes; health and metrics reporting.

**Tested how.** Unit and integration tests; deterministic simulations with a hostile validator, delayed, dropped and duplicated messages, and randomized joins, leaves, double-signs and crashes with restarts, which must keep every node in agreement; multi-process runs; and a live four-server test network.

**Running now.** A test network of four genesis validators on four separate servers, all run by the founder. Because the founder runs every validator, the network is not yet decentralized.

**Known gaps.**

- No independent security audit. Review so far is by the founder's engineering process and several AI-assisted reviews; the intention is for the community to audit the code once it is public.
- Recovery after a validator locks on a block in an earlier round does not yet carry a proof with the re-proposal, and a validator's round number is not stored across restarts. Both need protocol work.
- Block timestamps, and with them an enforced minimum block interval, are not built.
- Downtime is not penalized. Delegation is not built. Governance is not built.
- There is no smart-contract layer. It is planned to be added progressively, not before it can be reviewed.
- Chain state (balances and stakes) grows with usage. Old blocks are deleted, and a new node starts from a recent state copy checked against a signed block. It learns which block to start from by comparing several peers its operator chose, or from the operator directly; it cannot derive that from the genesis file alone.

**Governance.** Not built. When it is, the weight will be bonded stake counted linearly, with the per-validator cap, a supermajority and a delay on changes. The genesis supply and the uncapped issuance design are not meant to be governable.

## 9. License and contact

Qubit is licensed under the Business Source License 1.1, which converts to Apache 2.0 four years after the code is published. The code is at the project's GitHub repository, and the specifications are in its `docs` folder.

Qubit is operated by its founder, James Braxton, as a sole proprietorship while it is only a coin. A Labs and Foundation structure is planned, but is not yet set up. For inquiries: jbraxton_professional@outlook.com.

## 10. Specifications

- `CONSENSUS_SPEC.md`: the consensus protocol, safety rules and what the chain id commits to.
- `OPEN_VALIDATOR_SET.md`: validator rules, epochs, limits and slashing.
- `QBT_TOKENOMICS.md`: supply, allocation, issuance and burn.
- `RUN_A_NODE.md` and `KEY_CEREMONY.md`: running a node, and generating genesis validator keys.

## Changelog

**v0.5 (December 2026).** Rewritten to describe the system as built. Removed the earlier drafts' second coin, stablecoin, virtual machine, ecosystem of affiliated companies, quantum networking sections and regulatory analysis. None of these is part of the protocol today, so none is described here. Removed an unverified executive-order citation and the team claims. Updated consensus, validator set, staking and issuance to the current design.
