# qubit-testnet-1

The launch file for the public testnet. It holds the five owner addresses and the four genesis validators' public keys. There are no private keys in it.

| What | Value |
| --- | --- |
| Chain id | `af0b09beebb1567bc33bc6880b0dbb0f8a5950c063e7303d51e68ddda08d2fdc` |
| Genesis block | `289545f9bfeed4905cd8c25283d5fe92663110c0ba6a3da61ab69e95d4998d38` |
| State root | `cbf623a1c3acfadc645e6ca2300d048abd2c78ac9a7f733c861bb531a2159d16` |

Check your copy with `qubit-node genesis check genesis.txt`. All three values must match exactly. If they differ, you have a different network. See [docs/RUN_A_NODE.md](../../docs/RUN_A_NODE.md) to join.
