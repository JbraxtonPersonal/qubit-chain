# qubit-chain

Post-quantum Layer-1 blockchain (Milestone 1).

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
| [`docs/QUBIT_WHITEPAPER_V0_4.md`](docs/QUBIT_WHITEPAPER_V0_4.md) | Current whitepaper (v0.4.1 engineering sync) |
| [`docs/QBT_LAUNCH_PLAN.md`](docs/QBT_LAUNCH_PLAN.md) | Phase-gated engineering launch plan |
| [`docs/QBG_DESIGN_DOC.md`](docs/QBG_DESIGN_DOC.md) | QBG (store-of-value) design — not yet built |
| [`docs/QBT_GOVERNANCE_DESIGN_DOC.md`](docs/QBT_GOVERNANCE_DESIGN_DOC.md) | QBT governance scope — not yet built |
| [`docs/slashing-evidence.md`](docs/slashing-evidence.md) | Phase 1 slashing evidence model (test/engineering writeup) |
| [`docs/oom-finalized-chain.md`](docs/oom-finalized-chain.md) | Full-chain RAM OOM writeup (test/engineering writeup) |

## License

Business Source License 1.1 (see `LICENSE`). The source is public: you can read,
audit, modify and run it, and run nodes and validators on the Qubit network.
You may not use it to launch a competing network. Each version converts to
Apache License 2.0 four years after it is published. This is source-available,
not OSI open source, until that date.
