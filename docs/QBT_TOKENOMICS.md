# QBT genesis allocation and tokenomics

Dec 16, 2026 · @James

## Summary

QBT launches with no token sale and no set price: the market decides what it is worth. At genesis, 10% of the starting supply goes to the founder on a 4-year vest, 25% to a treasury held by a non-profit Foundation, 25% to testnet participants and early validators, and 40% to a staking reward reserve. The founder’s and the treasury’s coins carry no voting weight, so control of consensus spreads out as outside validators join.

The total starting supply is not set yet. This document fixes the percentages, not the coin count.

## Allocation

| Bucket | Share of genesis supply | Who controls it | Voting weight |
| --- | --- | --- | --- |
| Founder | 10% | James Braxton | None until vested and staked |
| Treasury | 25% | Foundation, under published rules | None |
| Testnet participants and early validators | 25% | Earned by participants | Yes, once staked |
| Staking reward reserve | 40% | Protocol, paid out as block rewards | Yes, once paid out and staked |
| **Total** | **100%** |  |  |

These percentages are a first proposal and are not yet in the whitepaper.

## Voting weight

Qubit’s consensus tolerates up to one third of voting weight being faulty or offline. Anyone holding more than one third can halt the chain alone, and anyone above two thirds controls it. The founder’s staked share must therefore stay under 33% of total voting weight at all times.

To keep that true while few outsiders are staking:

- Treasury coins cannot be staked or vote.
- Unvested founder coins cannot be staked or vote.
- Testnet and reserve coins gain voting weight only when their holders stake them.

## Vesting and treasury controls

The founder’s 10% vests over 4 years. The vesting schedule is written into the genesis state, so anyone can verify it.

The treasury’s 25% is held by the Foundation and spent under written rules: a published budget, grants announced in public, and a multisig wallet so no single key moves funds. Buyers and lawyers will look first at who controls the treasury, so the Foundation’s rules go public before launch.

## Labs and Foundation

The project is split into two organizations. The Foundation is a non-profit with no owners. It holds the treasury, pays grants to developers, and stewards the protocol. Labs is a for-profit company that builds products on the chain, such as wallets and apps, and uses the network on the same terms as anyone else.

Labs receives nothing from the treasury except grants and contracts that the Foundation approves at normal terms. The founder’s 10% stays with the founder, on the 4-year vest.

The split only helps if the Foundation is independent in practice. It needs several board members who are not the founder, published spending rules, and no power for the founder to overrule the board. Counsel sets up both entities.

## Open source and later upgrades

The code is released under the Business Source License 1.1 when the public testnet opens. The source is public and anyone can read, audit, modify and run it, including running nodes and validators on the Qubit network. The one thing the license does not allow is launching a competing network from the code. Four years after each version is published, that version converts automatically to Apache-2.0. The network, the validators and the name are not part of the license either way.

Adding QBG, USDQ or the private coin later takes a network upgrade, and outside validators decide whether to install it. Version 1 therefore needs a protocol version number and a block height at which new rules switch on.

| Later launch | What it needs first |
| --- | --- |
| QBG | Its own mining rules added to the chain |
| USDQ | The contract layer and a licensed issuer |
| Private coin | A new transaction format, built and reviewed separately |

## Open questions

- [ ] Total genesis supply in coins, and whether it stays uncapped as the whitepaper describes
- [ ] Block reward schedule that pays out the 40% reserve, and over how many years
- [ ] How testnet participation is measured and rewarded
- [ ] Securities counsel review of the founder and treasury holdings (Phase 5 of the launch plan)
- [ ] Treasury multisig signers and the published budget
- [ ] Ticker check: other projects already use QBT

* [ ] Where the Foundation is registered, and who sits on its board besides the founder
* [ ] Whether Labs is a new company or an existing entity
