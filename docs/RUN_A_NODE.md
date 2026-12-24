# Run a Qubit testnet node

This is the simple path. It covers starting a testnet (the coordinator's steps) and joining one (everyone else's). It is for a testnet only: the coins have no value, the network may be reset at any time, and nothing here has been externally audited.

You need a Linux server with a public IP address, two open TCP ports (the gossip port, 9400 in the examples, and the RPC port, 10400), and the `qubit-node` program. Build it from this repository with `cargo build --release`.

## Join the public testnet (qubit-testnet-1)

The public testnet is already running. These are the values to join it:

| What | Value |
| --- | --- |
| Chain id | `af0b09beebb1567bc33bc6880b0dbb0f8a5950c063e7303d51e68ddda08d2fdc` |
| Seed 0 | `0@16.58.45.220:9400` |
| Seed 1 | `1@3.134.55.50:9400` |
| Seed 2 | `2@3.136.101.63:9400` |
| Seed 3 | `3@3.146.108.206:9400` |
| Launch file | [`networks/qubit-testnet-1/genesis.txt`](../networks/qubit-testnet-1/genesis.txt) |
| Ports to open to the world | 9400 (gossip) and 10400 (RPC) |

Open both ports inbound on your server and in any cloud firewall or security group in front of it. The RPC port is how your node downloads the chain and how wallets reach it, so a node with only 9400 open cannot be used by others.

Questions, or stuck on a step? Ask in the Discord: https://discord.gg/AtBUpzhDuM. Send your account address there (never your key file) to get testnet coins.

The short version:

```bash
mkdir -p ~/.qubit
curl -fsSL https://raw.githubusercontent.com/Qubit-Labs-Inc/qubit-chain/main/networks/qubit-testnet-1/genesis.txt -o ~/.qubit/genesis.txt
qubit-node genesis check ~/.qubit/genesis.txt   # the chain id must match the table above
scripts/testnet/qubit-testnet.sh init            # makes your key; back it up privately
scripts/testnet/qubit-testnet.sh start 4 0.0.0.0:9400 \
  0@16.58.45.220:9400,1@3.134.55.50:9400,2@3.136.101.63:9400,3@3.146.108.206:9400 --join
```

If the chain id printed by `genesis check` is not the one in the table, stop: you have the wrong file or the wrong network. Steps 4 to 6 of "Joining the testnet" below (get coins, bond, wait for the next epoch) finish the job. Use any seed's RPC address, for example `16.58.45.220:10400`, wherever a step asks for `<seed-rpc>`.

The testnet may be reset with a new genesis and a new chain id when the rules change (see [UPGRADES.md](UPGRADES.md)). If `genesis check` shows a different chain id from the one above, look for an announcement before you assume something is wrong.

All the commands below go through one script, `scripts/testnet/qubit-testnet.sh`, which keeps your files in `~/.qubit`:

| File | What it is |
| --- | --- |
| `validator.key` | Your private key. Never share it or copy it off the server. Back it up privately; nobody can recover it. |
| `genesis.txt` | The network's launch file, from the coordinator. |
| `data/` | The node's database. |

## Starting the testnet (coordinator)

A new network needs at least four validators in its launch file. Four is the smallest set that keeps running if one fails. If you run all four yourself, say so when you recruit: until others bond real stake, you control the network.

1. On each of the four servers, run `qubit-testnet.sh init`. It prints one public line and a short fingerprint. Collect the four lines into one folder as `v0.pub` to `v3.pub`, and confirm each fingerprint by reading it back to whoever made it.
2. Write an owners file with the five owner addresses (liquidity, treasury, founder, awards, reserve), one per line like `founder <64 hex characters>`. Get each address from that owner's own wallet.
3. Build the launch file: `scripts/ceremony/assemble-genesis.sh qubit-testnet-1 owners.txt pubdir genesis.txt qubit-node`. It prints the chain id, genesis block and state root. Publish those three values somewhere everyone can see them.
4. Put `genesis.txt` at `~/.qubit/genesis.txt` on all four servers and start them. Each server has its own number (0 to 3, the order of the lines in the launch file) and lists all four as peers:

   `qubit-testnet.sh start 0 0.0.0.0:9400 0@IP0:9400,1@IP1:9400,2@IP2:9400,3@IP3:9400`

   The four servers' public addresses are the seed addresses the network is joined through. Keep them stable.

The first 1M coins split evenly across the four validators as their opening stake. The other 99M of the validator program starts in the founder address, ready to bond or hand out.

Open two ports to the internet: the gossip port (9400 in these examples) and the RPC port, which is the gossip port plus 1000 (10400). Other nodes download the chain from RPC when they join or catch up, and wallets submit transactions through it, so a public network needs it open on every node, validators included. It is protected, not hidden: each address is limited to 16 requests at a time, and a transaction's signature is checked before the node takes the lock that consensus needs. A node whose peers have it closed still works: it notes the peer is unreachable and leaves it alone for 20 seconds before trying again.

Nodes wait `--min-block-seconds` (default 6) between blocks. Leave it alone unless you are testing; every node on a network should use the same value.

## Joining the testnet (everyone else)

1. Run `qubit-testnet.sh init`. Send the coordinator your account address, not your key. (The public line is only needed to be in the launch file, which joiners are not.)
2. Put the coordinator's `genesis.txt` at `~/.qubit/genesis.txt`. Run `qubit-node genesis check ~/.qubit/genesis.txt` and make sure the chain id matches the one the coordinator published.
3. Start the node as a follower. Pick a number that nobody else uses, starting from the number of genesis validators (4, 5, 6 and so on), and use the coordinator's seed addresses:

   `qubit-testnet.sh start 4 0.0.0.0:9400 0@IP0:9400,1@IP1:9400,2@IP2:9400,3@IP3:9400 --join`

   It catches up with the chain and follows it (see "What a node stores" below). It does not vote yet.
4. Ask the coordinator to send you coins. Check with `qubit-testnet.sh balance <seed-rpc>`.
5. Lock coins as stake: `qubit-testnet.sh bond 12000 <seed-rpc>`. Each coin is a whole number here; the script adds the zeros. The minimum is a little over 10,000 coins (0.001% of supply, and it creeps up as coins are minted), so bond a bit more than 10,000.
6. At the next epoch (a fixed number of blocks) your key is seated and your node starts voting. Check with `qubit-testnet.sh status <seed-rpc>`: it should say `active`.

Withdrawing stake takes the unbonding period, 21 days on the real settings.

## What a node stores, and how a new one catches up

Every node does the same job. There are no archive servers and no node the others rely on.

- **Blocks.** Each node keeps the newest 50,000 blocks (about three days) and deletes older ones. Post-quantum signatures are large, so with four validators that is a little under 1 GB, and it grows with the number of validators, not with time. The database file never shrinks, but the space inside it is reused.
- **State copies.** Every 5,000 blocks each node saves a copy of all balances and stakes, and keeps the last three.
- **Peers.** Nodes tell each other who they know and remember it in `data/peers`, so a node can come back even if every address you typed is gone.

A new node first tries to download the chain from the start. Once the first blocks are gone everywhere, it takes a state copy from any peer and downloads only the blocks after it. It checks the copy against the block's signed `state_root`, so a peer cannot alter a balance on the way.

What a copy cannot prove is that its block is on the real chain. So the node asks the peers **you listed** which block they have, and goes ahead only if at least two answer and none disagree. One honest peer in your list is enough to stop a false chain, so list several run by different people. Any node will do, not only the seeds above: write it as `<node id>@<ip>:9400`. A node prints its id when it starts.

To decide for yourself instead, get a checkpoint from sources you trust and pass it with `--checkpoint`:

```bash
qubit-node checkpoint 16.58.45.220:10400,3.134.55.50:10400   # prints height:hash if they agree
qubit-testnet.sh start ... --join --checkpoint <height:hash>
```

Copies are kept for about a day, so use a fresh checkpoint. If a node cannot catch up it logs `sync: cannot catch up yet` with the reason.

Anyone who wants the full history can keep it with `--keep-blocks all`. Nothing depends on them doing so.

## What is not here yet

- A public seed server, a block explorer and a faucet. Until they exist the coordinator sends coins by hand.
- Software updates: a rule change needs everyone to upgrade by an agreed block height, and the process for announcing one is not written.
- Backups and monitoring beyond the node's own health endpoint and logs.
