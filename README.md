![Qubit](docs/assets/banner.jpg)

# qubit-chain

Post-quantum Layer-1 blockchain (Milestone 1).

**Community:** questions, node help and testnet news are in the [Discord](https://discord.gg/AtBUpzhDuM). Follow [@qubit_protocol](https://x.com/qubit_protocol) on X.

**Building something?** Every node serves a read-only [JSON API](docs/API.md) for explorers and tools.

## Join the testnet

`qubit-testnet-1` is live and open to new nodes. It is a testnet: the coins have no value, it may be reset, and the code has not been externally audited.

| What | Value |
| --- | --- |
| Chain id | `af0b09beebb1567bc33bc6880b0dbb0f8a5950c063e7303d51e68ddda08d2fdc` |
| Seeds | `0@16.58.45.220:9400`, `1@3.134.55.50:9400`, `2@3.136.101.63:9400`, `3@3.146.108.206:9400` |
| Launch file | [`networks/qubit-testnet-1/genesis.txt`](networks/qubit-testnet-1/genesis.txt) |
| Ports to open | 9400 (gossip) and 10400 (RPC), inbound from anywhere |

Step-by-step instructions, including how to get coins and bond stake, are in [docs/RUN_A_NODE.md](docs/RUN_A_NODE.md). Stuck on a step? Ask in the Discord: https://discord.gg/AtBUpzhDuM

## Crates

| Crate | Description |
|-------|-------------|
| `qubit-crypto` | ML-DSA-65, ML-KEM-768, SHA3, ChaCha20-Poly1305 session AEAD |
| `qubit-core` | Account model, transactions, state machine, evidence/slashing |
| `qubit-storage` | redb-backed crash-safe chain + snapshot persistence |
| `qubit-consensus` | BFT consensus with 4 fixed validators |
| `qubit-network` | Encrypted TCP gossip + peer discovery |
| `qubit-node` | Node binary wiring all components |

## Build & Test

```bash
cargo test --workspace
```

## Run a node

A node bootstraps from a small seed set of `id@addr` peers and discovers the
rest of the network via peer exchange:

```bash
cargo run -p qubit-node -- --id 0 --listen 127.0.0.1:9000 --bootstrap-peers 1@127.0.0.1:9001
```

Key options: `--bootstrap-peers <id@addr,...>` (seed peers; `id` is either a validator index like `1`, or a 64-hex node id for any node, which is how outside nodes are reached), `--max-peers <N>`
(connection cap, default 32), `--data-dir <path>` (durable state),
`--metrics-addr <addr>` (health/metrics endpoint, default `rpc port + 1000`),
`--key-file` / `--validator-set` (production keys; see [deploy/README.md](deploy/README.md)),
`--dev-keys` (CI/local tests only — deterministic keys from validator id).
The legacy `--peers <addr,...>` flag (positional validator ids) is still
accepted but deprecated in favor of `--bootstrap-peers`.

For a 4-validator testnet on separate real machines (systemd, firewall,
health-check script), see [deploy/README.md](deploy/README.md).

## Observability

Nodes emit structured, leveled logs via `tracing`. Control verbosity with
`QBT_LOG` (or the standard `RUST_LOG`); default is `info`, where all always-on
events live — block finalized, validator slashed, halt entered/cleared, peer
connect/disconnect, sync started/completed, and verification failures:

```bash
QBT_LOG=debug cargo run -p qubit-node -- --id 0 --listen 127.0.0.1:9000
```

Every node also exposes an always-on health surface (no shell access needed).
A single `NodeHealth` snapshot backs all of these, so they always agree:

- **`GET /metrics`** — Prometheus text exposition (finalized height, per
  validator bonded/active, peer count known vs. connected, sync status, halt
  state, finalization stall, slash tally).
- **`GET /healthz`** — `200 ok {LABEL}` while progressing; `503` when
  `halted` or `stalled` (bodies `halted` / `stalled`).
- **RPC `GetNodeHealth`** — the same snapshot as a typed response
  (`qubit_node::rpc::rpc_get_node_health`).

With default listen `127.0.0.1:9000`, RPC is `10000` and metrics is `11000`
(`rpc + 1000`):

```bash
curl 127.0.0.1:11000/metrics
curl 127.0.0.1:11000/healthz
```

Slash events are inferred from validator bond changes and classified by two
independent signals — in-block evidence and drop magnitude (100% equivocation
vs. 25% downtime) — that must agree; a disagreement is logged as a bug rather
than silently resolved.

## Design docs

Info docs and engineering writeups live under [`docs/`](docs/). Root `README.md` is the GitHub entry only.

| Doc | Role |
|-----|------|
| [`docs/QUBIT_WHITEPAPER.md`](docs/QUBIT_WHITEPAPER.md) | Whitepaper: what Qubit is, what is built, what is not |
| [`docs/API.md`](docs/API.md) | JSON API reference for explorers and tools |
| [`docs/slashing-evidence.md`](docs/slashing-evidence.md) | Phase 1 slashing evidence model (test/engineering writeup) |
| [`docs/oom-finalized-chain.md`](docs/oom-finalized-chain.md) | Full-chain RAM OOM writeup (test/engineering writeup) |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Outside contributors sign the [CLA](CLA.md) once; the CLA bot walks you through it on your first pull request.

## License

Business Source License 1.1 (see `LICENSE`). The source is public: you can read,
audit, modify and run it, and run nodes and validators on the Qubit network.
You may not use it to launch a competing network. Each version converts to
Apache License 2.0 four years after it is published. This is source-available,
not OSI open source, until that date.
