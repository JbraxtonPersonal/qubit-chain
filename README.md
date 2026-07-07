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

```bash
cargo run -p qubit-node -- --id 0 --listen 127.0.0.1:9000 --peers 127.0.0.1:9001,127.0.0.1:9002,127.0.0.1:9003
```
