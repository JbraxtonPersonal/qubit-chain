# Qubit testnet deployment (4 validators, separate machines)

Lightweight ops tooling to run the existing `qubit-node` binary as one
validator per real machine (cloud VM or physical, different providers), reachable
over real IPs instead of `127.0.0.1`. This is packaging and ops only — it does
**not** change consensus, network, or storage code.

Scope: a small, non-public testnet that you and your CTO operate. Not production
infrastructure for untrusted third parties. See
[Known limitations](#known-limitations-before-a-public-testnet) — one of them
(validator key derivation) **must** be closed before opening this up publicly.

```
deploy/
  env/
    validator.env.template     per-machine config (copy + fill in)
    validator-0.env.example    worked example with placeholder IPs
  systemd/
    qubit-node.service         long-lived service unit (journald logging)
  scripts/
    setup-firewall.sh          ufw rules: gossip peer-only, rpc/metrics admin-only
    health-check.sh            curl every node's /healthz + /metrics from one place
```

---

## 1. Topology

Four validators, ids `0`–`3`, one per machine. Every machine runs the same
binary and the same unit; only the env file differs.

| Role   | id | Example public IP |
| ------ | -- | ----------------- |
| v0     | 0  | 203.0.113.10      |
| v1     | 1  | 203.0.113.11      |
| v2     | 2  | 203.0.113.12      |
| v3     | 3  | 203.0.113.13      |

Validator **set membership stays fixed at 4** and is independent of peer
discovery — discovering a peer never grants it a vote. Adding/removing validators
is a separate, governed change, not part of this deployment.

## 2. Ports (read this — there is a real constraint)

Standard per-machine scheme, identical on all four machines:

| Plane            | Port | Exposure                         |
| ---------------- | ---- | -------------------------------- |
| gossip/consensus | 9000 | other 3 validators only          |
| RPC              | 9100 | admin IPs only (you + CTO)       |
| metrics/health   | 9200 | admin IPs only (you + CTO)       |

**Use the same port numbers on every machine.** The node derives each peer's RPC
port from its gossip port using this node's own offset:

```
peer_rpc_port = peer_gossip_port + (my_rpc_port - my_listen_port)
```

With the scheme above the offset is `100`, so a peer advertised as
`id@ip:9000` is reached for RPC catch-up at `ip:9100`. If machines used
different port offsets, the RPC catch-up/sync plane would target the wrong port.
Keeping ports uniform is the simplest way to satisfy this; the templates already
do. (This is an existing property of the binary, not something introduced here.)

Bind locally to `0.0.0.0`, **not** the public IP: on most cloud VMs the public
IP is NAT'd and never appears on an interface, so binding it fails. Reachability
is controlled by the firewall, not the bind address. Bootstrap peers, by
contrast, must reference each peer's **reachable** IP.

## 3. Build and install the binary

On a build host with the Rust toolchain (or build once and copy the artifact):

```bash
cargo build --release -p qubit-node
# copy target/release/qubit-node to each machine:
sudo install -m 0755 target/release/qubit-node /usr/local/bin/qubit-node
```

## 4. Per-machine setup

Run on each validator machine (Ubuntu/Debian assumed; adapt for other distros):

```bash
# 1. Dedicated unprivileged service user (no login, no home clutter).
sudo useradd --system --no-create-home --shell /usr/sbin/nologin qubit || true

# 2. Config directory + env file.
sudo mkdir -p /etc/qubit
sudo cp deploy/env/validator.env.template /etc/qubit/validator.env
sudo chown root:qubit /etc/qubit/validator.env
sudo chmod 0640 /etc/qubit/validator.env
sudoedit /etc/qubit/validator.env    # set QUBIT_ID and QUBIT_BOOTSTRAP for THIS machine

# 3. Install the service unit (creates /var/lib/qubit via StateDirectory).
sudo cp deploy/systemd/qubit-node.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now qubit-node

# 4. Watch it.
sudo systemctl status qubit-node
journalctl -u qubit-node -f
```

Fill `/etc/qubit/validator.env` per machine. Example for v0 (`deploy/env/validator-0.env.example`):

```ini
QUBIT_ID=0
QUBIT_LISTEN=0.0.0.0:9000
QUBIT_RPC=0.0.0.0:9100
QUBIT_METRICS=0.0.0.0:9200
QUBIT_BOOTSTRAP=1@203.0.113.11:9000,2@203.0.113.12:9000,3@203.0.113.13:9000
QUBIT_DATA_DIR=/var/lib/qubit
QBT_LOG=info
```

Each machine lists the **other three** validators in `QUBIT_BOOTSTRAP` (the peer
discovery work then fills in the rest transitively — for four nodes that is the
whole set). Logs go to journald and survive restarts (`journalctl -u qubit-node`).
The unit restarts the node on crash (`Restart=on-failure`).

## 5. Key handling

**Data directory (`/var/lib/qubit`).** This holds the durable chain state
(redb). It is created by systemd `StateDirectory=qubit` with mode `0700`, owned
by the `qubit` user. Do not commit it, do not copy it between machines (each node
maintains its own), and keep the `0700` permissions.

**Validator identity key — READ THIS.** There is an important gap today. The node
does **not** load a private key from a file. Each validator's ML-DSA-65 signing
key (and ML-KEM-768 transport key) is derived **deterministically from the
validator id** at runtime:

```rust
// crates/qubit-core/src/validator_keys.rs
pub fn validator_keypair(id: ValidatorId) -> DsaKeypair {
    DsaKeypair::from_seed([0xA0 | id; 32])
}
```

Consequences for separate machines:

- There is no per-machine private key file to generate, store, or protect —
  the key is a compile-time function of `--id`. So the requested "generate a key
  on each machine, never commit it, never transmit it" workflow **cannot be
  implemented as-is**, because there is no key material to move in the first
  place.
- Anyone who has the source (this repo) can derive **all four** validators'
  private keys from their ids and impersonate any validator. That is acceptable
  for a closed testnet run only by you and your CTO; it is **not** acceptable for
  a public testnet.

This is flagged rather than papered over. Closing it is a small consensus/crypto
change that is **out of scope for this ops-only step**: add a `--key-file` (or
`QUBIT_KEY_FILE`) path that loads an operator-supplied ML-DSA-65 key, have genesis
record the real public keys instead of the derived ones, and then this env/unit
layout already has the right shape to point at `/etc/qubit/validator.key`
(mode `0600`, owned by `qubit`, never committed). Until that lands, treat the
whole testnet as trusted-operator-only. See
[Known limitations](#known-limitations-before-a-public-testnet).

## 6. Firewall

Goal: gossip open only to the other three validators; RPC and metrics open only
to admin IPs; nothing else inbound. `deploy/scripts/setup-firewall.sh` applies
this with `ufw`. It refuses to run without admin IPs (so you cannot lock yourself
out of SSH) and without peer IPs (so consensus is not silently cut off).

On v0 (peers = v1/v2/v3, admin = your + CTO IPs):

```bash
sudo QUBIT_PEER_IPS="203.0.113.11 203.0.113.12 203.0.113.13" \
     QUBIT_ADMIN_IPS="198.51.100.5 198.51.100.6" \
     ./deploy/scripts/setup-firewall.sh
```

Ports default to `9000/9100/9200` and SSH `22`; override via
`QUBIT_GOSSIP_PORT` / `QUBIT_RPC_PORT` / `QUBIT_METRICS_PORT` / `QUBIT_SSH_PORT`
if you changed the scheme. RPC and metrics are **never** opened to the public
internet by this script.

## 7. Remote health check

`deploy/scripts/health-check.sh` curls every node's `/healthz` and `/metrics`
from one place and prints a table, so you can see the whole testnet without
SSHing into four machines. It builds directly on the Phase 1 observability
endpoints and reads the same metric names the node exports.

```bash
./deploy/scripts/health-check.sh \
    v0=203.0.113.10 v1=203.0.113.11 v2=203.0.113.12 v3=203.0.113.13
```

Output columns: node, endpoint, health (`/healthz`), finalized height, halted
flag, connected/known peers, syncing flag, total slash events. Run it from an
admin IP (the one allowed through the firewall to port 9200). It exits non-zero
if any node is unreachable or reports halted, so it is usable in a cron/CI check.

## Known limitations before a public testnet

- **Validator keys are derived from the validator id, not operator-supplied.**
  This is the blocker for going public — see [Key handling](#5-key-handling).
  Needs a `--key-file` load path and genesis carrying real public keys (a
  consensus/crypto change, deliberately out of scope for this ops step).
- Uniform ports across machines are required (see [Ports](#2-ports-read-this--there-is-a-real-constraint)).
- No TLS/auth on RPC or metrics — access is controlled purely by firewall IP
  allowlisting. Fine for an admin-only testnet, not for public exposure.
