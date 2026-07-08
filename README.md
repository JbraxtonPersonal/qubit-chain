# qubit-chain

Post-quantum Layer-1 blockchain (Milestone 1).

## Crates

| Crate | Description |
|-------|-------------|
| `qubit-crypto` | ML-DSA-65 signatures, ML-KEM-768 KEM, SHA3 hashing |
| `qubit-core` | Account model, transactions, state machine |
| `qubit-consensus` | BFT consensus with 4 fixed validators |
| `qubit-network` | TCP gossip transport |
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

Key options: `--bootstrap-peers <id@addr,...>` (seed peers), `--max-peers <N>`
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

- **`GET /metrics`** — Prometheus text exposition (finalized height/root, per
  validator bonded/active, peer count known vs. connected, sync status, halt
  state, slash tally).
- **`GET /healthz`** — `200 ok` while progressing, `503` when halted.
- **RPC `GetNodeHealth`** — the same snapshot as a typed response
  (`qubit_node::rpc::rpc_get_node_health`).

```bash
curl 127.0.0.1:10000/metrics   # default metrics port for --rpc 127.0.0.1:9000+... 
curl 127.0.0.1:10000/healthz
```

Slash events are inferred from validator bond changes and classified by two
independent signals — in-block evidence and drop magnitude (100% equivocation
vs. 25% downtime) — that must agree; a disagreement is logged as a bug rather
than silently resolved.
