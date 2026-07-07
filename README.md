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
(connection cap, default 32), `--data-dir <path>` (durable state). The legacy
`--peers <addr,...>` flag (positional validator ids) is still accepted but
deprecated in favor of `--bootstrap-peers`.
