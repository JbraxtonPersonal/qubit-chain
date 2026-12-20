# QBT genesis allocation and tokenomics

Dec 17, 2026 · @James

Replaces the Dec 16 version. Earlier tokenomics drafts (including the July 2026 issuance and burn model) are retired.

## Summary

QBT launches with no token sale and no set price: the market decides what it is worth. The starting supply is 1 billion QBT. At genesis, 40% goes to a locked liquidity pool, 25% to a Foundation treasury, 25% to a strategic pool for validators and contributors, and 10% to the founder on a 4-year vest.

New QBT is minted continuously and paid to stakers, at a rate that moves between 3% and 5% a year depending on how much voting stake is bonded. A base fee on every transaction is burned. There is no hard cap.

Decided means James has chosen it. Proposed means it is a working default and still open. Anything not marked is proposed.

## Allocation

| Bucket | Share | Coins | Who controls it | Voting weight |
| --- | --- | --- | --- | --- |
| Liquidity pool | 40% | 400M | Locked by the protocol, released on a schedule | Only through rule-based delegation to independent validators |
| Treasury | 25% | 250M | Foundation, under published rules | None |
| Strategic pool | 25% | 250M | Paid to independent validators, testnet participants and contributors | Yes, once staked |
| Founder | 10% | 100M | James Braxton, 4-year vest | None while vesting |
| **Total** | **100%** | **1,000,000,000** |  |  |

The four percentages are decided. The 1 billion total, the vesting lengths and the release schedules are proposed.

### How each bucket works

**Liquidity pool (40%).** The lock is a rule in the genesis state, not a smart contract, because the contract layer does not exist yet. **Release (decided 17 Dec 2026):** 5% (20M) is available at launch for the first trading pairs, and the other 380M unlocks evenly every epoch over 4 years, about 95M a year. The pool has no voting weight in version 2. Released coins go to a Foundation-controlled account; until the multisig exists that is a single key held by the founder, and this is disclosed on purpose.

**Delegation (decided 17 Dec 2026, built later):** delegation is not part of version 2, so no part of the pool is delegated yet. When it is built, the rule matches each independent validator's own bonded stake by a fixed multiple, up to the 20% per-validator cap, and only for validators with a minimum track record of uptime. It is not an equal share per validator, because anyone could start many minimum-bond validators and collect a share for each; matching cannot be gained by splitting stake.

**Treasury (25%).** Held by the non-profit Foundation. It is locked and released on a published schedule, with a published yearly spending cap, public grant announcements and a multisig wallet so no single key can move funds. It cannot vote while it is locked. Once coins are released they are ordinary coins and the code does not stop them being bonded, so the promise that the treasury does not vote rests on the Foundation's published policy and multisig custody, not on a rule in the chain.

**Strategic pool (25%).** A validator and contributor program: independent validators, testnet participants and builders, paid over 2 to 4 years. Split (decided 17 Dec 2026):

| Part | Coins | How it is paid |
| --- | --- | --- |
| Validator program | 100M | 1M seats the genesis validators (split evenly, bonded, voting from block 1, no extra lock); the other 99M is ordinary coins in the founder's account from block 1, bonded when and as the founder chooses or handed to validators who join |
| Testnet and contributor awards | 75M | Paid after the fact under published criteria, each award vesting over 2 years |
| Reserve | 75M | Released by Foundation rules over 4 years for later validators and contributors |

Changed 18 Dec 2026 at the founder's direction: the earlier design bonded and locked the whole 100M across the genesis validators for 3 years. Now genesis seats only a small opening stake, and the founder holds the rest and stakes it as validators join, so no one holds a controlling share on day one. A consequence to keep in view: coins the founder bonds from this pool vote in full, so the share of voting power the founder holds is whatever the founder chooses to bond, and a real network needs independent validators to hold enough stake that the founder could not finalize or halt alone. The locked-but-voting stake mechanism still exists in the code (used by tests and available if wanted) but the launch no longer uses it.
 It is not an investor round. Selling or granting coins to investors waits for securities counsel, and any later investor deal is a separate, counseled arrangement. This pool is also where genesis validator stake comes from.

**Founder (10%).** 100M QBT vesting monthly over 4 years, with no cliff (decided). Vesting coins can be staked but carry no voting weight. Staking rewards on them are newly minted coins and are spendable from day one. Only the original 100M stays subject to the vest.

## Minting and burning

**Dynamic minting.** Each epoch the protocol compares the voting stake that is bonded with a target. Below the target, the yearly issuance rate moves up toward 5%. Above it, the rate moves down toward 3%. The rate moves smoothly and is recalculated once per epoch (1,000 blocks). The floor, the ceiling and the target are protocol constants that the upgrade path can change. All of the minted coins go to stakers.

| Setting | Proposed value |
| --- | --- |
| Issuance floor and ceiling | 3% and 5% of supply per year |
| Target bonded ratio (decided) | 40% of voting-eligible supply at launch, rising to 60% on a fixed ramp of 5 points a year written into genesis, not changed by governance early on |
| Rate formula (decided) | 3% at or above the target, 5% with nothing bonded, a straight line between, recalculated each epoch |
| Smallest unit (decided) | 18 decimals, so 1 QBT is 10^18 base units. Amounts are 128-bit, which holds about 3.4 x 10^38, far above 1 billion QBT at 18 decimals even with uncapped minting. It matches ERC-20 tooling, so a wrapped QBT needs no conversion |

**Built (17 Dec 2026).** Minting runs at every epoch boundary once the open set exists. The rate follows the formula above in parts per billion, the target climbs 5 points a year from 40% to 60%, and the epoch's coins are split by bonded stake among the validators that held seats through the epoch and are neither jailed nor banned. Rewards go to the validator's account, spendable at once, and are not bonded automatically. Only the coins actually paid are created. A year is 5,256,000 blocks (a placeholder that assumes a 6 second block; nodes pace to about that, measured at one block per 6 seconds on four local nodes, and the pace is not yet enforced against a proposer that cheats). The numbers are part of the staking parameters committed in the state root (v5, snapshot schema 9). Vesting stake does not exist yet, so for now only bonded stake is paid.

**How the arithmetic works now (18 Dec 2026, after the reviewer's R5-04).** Two things were corrected so the code matches the rules above.

- *Pay follows the power a validator held through the epoch.* Rewards are split by the voting power each member had during the epoch, capped at the stake it still has bonded. A top-up in the last block earns nothing extra for that epoch, stake above the 20% cap earns nothing extra, and stake that is leaving earns nothing.
- *The target is measured against the supply that could vote.* Voting-eligible supply is everything except coins still locked in grants (liquidity, treasury, founder, awards, reserve), since locked grant coins never vote. The yearly amount minted is still the rate times the whole supply. A worked launch example, not a forecast: of 1B coins, about 880M are locked in grants, so about 120M can vote (the 20M opening liquidity, the 99M pool and the 1M seeded stake). Only the 1M seed is bonded at first, which is under 1% of the eligible supply and far below the 40% target, so the rate sits at its 5% ceiling, about 50M coins in the first year, until more stake is bonded. If the founder bonds the 99M pool, the bonded share goes to about 83% and the rate falls to its 3% floor. That mint is shared among voting stake and the locked grants that earn (treasury and founder), so early on the validators receive only a small share of it. As grants unlock, the eligible supply grows and the bonded share falls unless more stake is bonded.

**Bonded ratio.** The share of voting-eligible supply that is bonded as voting stake. Only voting stake counts toward the target. Non-voting stake (vesting founder coins) earns rewards at the same rate as everyone else (decided) but does not count toward the target and so cannot pull the rate down for other stakers, because it adds no security.

**What that pays the founder.** Each year's mint is split among everyone who stakes, in proportion to their stake, and the mint is 3% to 5% of total supply (30M to 50M QBT at 1B), not of the staked coins. So the founder's 100M earns the founder's share of all staked coins, times the mint. It is not 3% to 5% of 100M. Examples at 1B supply, counting the founder's 100M in the total:

| Other stake | Founder's share of stake | Founder's yearly reward at 5% issuance (50M) | At 3% issuance (30M) |
|---|---|---|---|
| none | 100% | 50M | 30M |
| 200M | 33% | 16.7M | 10M |
| 500M | 17% | 8.3M | 5M |

Everything the founder earns this way is newly minted and spendable from day one, and it is on top of the 100M that vests. With few other stakers at launch, the founder would receive most of the early mint. That is disclosed here on purpose, and it is a decision the founder owns: the alternatives are paying rewards only to voting stake, or setting a separate, published compensation budget for the founder. The founder chose to keep it as built (full rate, no yield ceiling) and to scale the founder's own staked position as total staking grows. Early yields are therefore high while little else is staked, and they fall as more coins are bonded.

**Yield.** A staker's yield is the minted amount divided by the amount staked. On 1B supply, 5% issuance is 50M QBT a year. If 300M QBT were staked, that is about 16.7% a year. If 500M were staked, it is 10%.

**Locked allocations, as built (17 Dec 2026).** The genesis state holds locked grants for the liquidity pool, treasury, founder, awards pool and reserve. Each has an owner, a total, an opening tranche, a start height and a length, and each block the part that has unlocked moves to the owner's balance by itself, so nothing needs claiming. Unlocking is continuous per block, not monthly. Liquidity opens with 5% and unlocks the rest over 4 years; the treasury (placeholder until the Foundation publishes its own), the founder (no cliff) and the reserve take 4 years; the awards pool takes 2. Only the treasury and founder grants earn issuance while locked, at the same rate as bonded stake and with no voting weight; they share each epoch's payout in proportion to their locked coins, and the rate itself still follows voting stake only. The 100M validator program is handled differently (changed 18 Dec 2026): 1M of it seats the genesis validators as ordinary bonded stake, voting from block 1 with no lock beyond the normal unbonding period, split evenly with any leftover base units going to the first validator, and the other 99M is a normal, unlocked balance in the founder's account that votes only once bonded. Not built yet: the key ceremony that assembles the real genesis from the ten validators' keys, per-award vesting for the awards pool, and delegation.

**Fees, as built (17 Dec 2026).** From protocol version 2 every transaction carries a `fee_cap` (the most the sender will pay) and a `tip`, both signed. The base fee in force is paid by every transaction and burned; the tip, trimmed so base plus tip never passes the cap, is credited to the account of the validator that proposed the block. A cap below the base fee is refused. Each block's base fee is fixed from the previous block: it moves by at most one eighth, up when a block holds more than 250 transactions (half the 500 maximum), down when it holds fewer, and it never goes below the flat minimum. That flat minimum is the floor under the self-adjusting fee: 0.001 coin on mainline numbers, so a quiet chain has a fixed price and spam always costs something. Before version 2 a transaction that offers any fee is invalid. Fees are per transaction, not per byte. The wallet reads the base fee from the node and sets the cap to twice that unless told otherwise (`--fee-cap`, `--tip`). The base fee is part of the state root.

**Base fee burn.** Every block has a base fee that rises when blocks are full and falls when they are empty. The base fee is burned. A separate tip goes to the validator that includes the transaction. When usage is high, burning can exceed minting and supply shrinks. When usage is low, supply grows 3% to 5% a year. Nothing forces either outcome.

**No hard cap** (decided). Supply is uncapped, so the chain keeps paying for security indefinitely.

**Who pays for staking rewards.** Everyone who does not stake is diluted by the minted rate. Treasury and founder coins would be diluted too if they could not stake, which is why vesting coins are allowed to stake with no voting weight (decided).

## Voting weight and decentralization

Qubit tolerates up to one third of voting weight being faulty or offline. A group above one third can halt the chain, and a group above two thirds controls it.

**Rules in code (proposed):**

- No single validator may carry more than 20% of voting weight.
- Treasury coins never vote while locked. After release they are ordinary coins; keeping them out of the validator set is a matter of Foundation policy and multisig custody, which the docs say plainly.
- Vesting founder coins never vote. Once vested, they follow the same rules and cap as any other coins.
- Quorum is two thirds of voting weight, not of validator count.

**Honest launch state.** If James runs all four starting validators, he holds 100% of voting weight at launch. That is normal for a young chain, but the docs should say so, and the plan is built to change it: at least 10 independent genesis validators, so no operator starts above about 10%. The strategic pool is how those operators get their stake.

## Validators and slashing (proposed)

| Setting | Value |
| --- | --- |
| Minimum bond | A fixed share of supply (0.001% to start), so the number holds up whatever the price is |
| Active validators | Top 100 by stake |
| Set changes | Take effect each epoch of 1,000 blocks |
| Unbonding (time to withdraw) | 21 days. Evidence stays valid at least that long. |
| Equivocation (two conflicting votes) | 5% of stake slashed, permanent ban |
| Downtime | 0.1% slashed, jailed, can rejoin |

Equivocation is 5% and not 100% because an honest mistake such as a key running on two machines is the most common cause. The old 100% value was a development placeholder.

## Vesting and treasury controls

Vesting schedules and lock schedules are written into the genesis state so anyone can verify them. The Foundation's budget, signers and rules go public before launch.

## Labs and Foundation

The Foundation is a non-profit with no owners. It holds the treasury, pays grants and stewards the protocol. Labs is a for-profit company that builds products on the chain and uses the network on the same terms as anyone else. Labs receives nothing from the treasury except grants and contracts the Foundation approves at normal terms. The Foundation only helps if it is independent in practice: several board members who are not the founder, published spending rules and no power for the founder to overrule the board. Counsel sets up both entities. James holds this as a sole proprietorship until they exist.

## Governance

Governance is not built. When it is, the weight is bonded stake, counted linearly, with the per-validator cap, a supermajority and a time delay on changes. Square-root weighting is rejected: without an identity check it rewards splitting stake across many validators. Genesis supply and the uncapped design are never governable.

## Open source and later upgrades

The code is released under the Business Source License 1.1 when the public testnet opens. Anyone can read, audit, modify and run it, including running validators on the Qubit network. The license does not allow launching a competing network from the code. Four years after each version is published, that version converts to Apache-2.0.

Adding QBG, USDQ or the private coin later takes a network upgrade that outside validators choose to install. Version 1 therefore carries a protocol version number and an activation height, the block height at which new rules switch on. The first use is the open validator set.

| Later launch | What it needs first |
| --- | --- |
| QBG | Its own mining rules added to the chain |
| USDQ | The contract layer and a licensed issuer |
| Private coin | A new transaction format, built and reviewed separately |

## Launching from a genesis file

A real network starts from one text file, not from flags or dev accounts. It
names the network, gives the five owner addresses (liquidity, treasury,
founder, awards, reserve) and lists the first validators' public keys. The
amounts, schedules, issuance and fee numbers are not in the file; they are
protocol rules, so no file can quietly hand anyone a different share.

- `qubit-node genesis check <file>` builds the launch and prints the chain id,
  genesis block hash and state root. Every operator runs it and compares the
  output before starting; matching output means matching chain.
- `qubit-node --genesis <file> --key-file <key> ...` starts a node from it.
- The file is refused if it has fewer than four validators, repeats a key,
  uses a public development key or account, or names a zero address.
- At launch 1M of the validator program is split evenly across the listed
  validators, bonded and voting from block 1 with no extra lock (the normal
  21-day unbonding applies), and the other 99M is ordinary coins in the
  founder's account. The other grants are created as described above, so total
  supply is exactly 1,000,000,000.

The key ceremony (each validator generating its own key on its own machine and
sending only the public line) is written up in `docs/KEY_CEREMONY.md`, with a
script, `scripts/ceremony/assemble-genesis.sh`, that builds the file. The owner
runs it once the first ten independent validators are recruited.

## Open questions

- [x] Non-voting stake earns the full reward rate but does not count toward the bonded-ratio target (decided 17 Dec 2026)
- [x] Target bonded ratio and rate formula (decided 17 Dec 2026)
- [x] Liquidity release schedule and the delegation rule (decided 17 Dec 2026)
- [x] Strategic pool split (decided 17 Dec 2026); who the first ten validators are is still open
- [ ] How testnet participation is measured and rewarded
- [ ] Securities counsel review of the founder, treasury and strategic holdings
- [ ] Treasury release schedule, yearly spending cap and multisig signers
- [x] Smallest unit: 18 decimals on 128-bit amounts (decided 17 Dec 2026)
- [ ] Ticker check: other projects already use QBT
- [ ] Where the Foundation is registered, and who sits on its board besides the founder
- [ ] Whether Labs is a new company or an existing entity
