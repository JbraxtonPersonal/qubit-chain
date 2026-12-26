# JSON API

Every node serves a small read-only JSON API over HTTP, for explorers, dashboards and scripts. It cannot change anything.

By default it listens on `127.0.0.1` at the RPC port plus 2000, so `http://127.0.0.1:12400` on a normal testnet node. Only programs on that machine can reach it. To offer it to others, put it behind your own web server, or start the node with `--api-addr 0.0.0.0:12400` and open the port. One address may hold 8 connections at a time.

You can run your tool beside any node. All nodes give the same answers for the blocks they still have.

## Endpoints

| Request | Returns |
| --- | --- |
| `GET /v1/status` | Chain id, latest block, epoch, fee and supply |
| `GET /v1/blocks?limit=20&before=51000` | Blocks, newest first. Both values are optional. `limit` is at most 50; `before` pages back from that height |
| `GET /v1/blocks/<height>` | One block |
| `GET /v1/validators` | Everyone who has bonded stake |
| `GET /v1/accounts/<address>` | Balance and nonce. An address never used has a balance of 0 |

Every block returned is final. There are no reorganizations, so you never need to go back and correct one.

### Status

```json
{
  "chain_id": "af0b09be...",
  "height": 51597,
  "block_hash": "...",
  "oldest_block": 1598,
  "protocol_version": 2,
  "epoch_blocks": 1000,
  "next_epoch_height": 52000,
  "base_fee": "...",
  "min_bond": "...",
  "total_supply": "..."
}
```

### Block

```json
{
  "height": 50683,
  "hash": "...",
  "parent_hash": "...",
  "state_root": "...",
  "proposer_seat": 2,
  "proposer": "<address>",
  "proposer_id": "8c58e8bef811ef94",
  "signatures": 4,
  "transactions": [
    {
      "hash": "...",
      "type": "transfer",
      "from": "<address>",
      "to": "<address>",
      "amount": "101000000000000000000000",
      "nonce": 0,
      "fee_cap": "...",
      "tip": "0"
    }
  ]
}
```

`type` is `transfer`, `bond`, `unbond` or `unjail`. `to` is null except for transfers, and `amount` is null for `unjail`.

### Validator

```json
{
  "id": "40f18cd550f1b7e8",
  "address": "...",
  "status": "active",
  "seat": 1,
  "voting_power": "100000000000000000000000",
  "bonded": "100000000000000000000000",
  "unbonding": "0",
  "missed_blocks": 0,
  "public_key": "..."
}
```

`status` is `active`, `pending` (bonded, waiting for the next epoch), `jailed` or `banned`. `seat` is null unless active. `missed_blocks` counts the current epoch.

### Errors

A failed request returns `{"error": "<reason>"}` with code 400 (bad request), 404 (not found) or 500.

## Things to know before you build on it

- **Amounts are text, in base units.** One QBT is 10^18 base units. Use a big-integer type; a JavaScript number will round them.
- **Save the blocks you read.** Nodes delete blocks older than about 50,000. `oldest_block` is how far back this node can go. For a full history, start early and keep your own copy, or run your node with `--keep-blocks all` (it keeps what it still has and everything after).
- **Save the proposer too.** A block stores only a seat number, and seats are renumbered every epoch. The node can name the proposer for the current epoch and the one before; for older blocks `proposer` is null.
- **Identify validators by `address` or `id`, never by `seat`** or by the `--id` number a node was started with.
- **Blocks carry no clock time.** Record when you first saw a block. They come about every 5 to 6 seconds.
- **There is no search by transaction hash or address history.** Build that index from the blocks.
- **The testnet may be reset.** If `chain_id` changes, start over.
