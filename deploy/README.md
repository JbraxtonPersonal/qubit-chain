# Qubit testnet deployment (4 validators, separate machines)

Lightweight ops tooling to run the existing `qubit-node` binary as one
validator per real machine (cloud VM or physical, different providers), reachable
over real IPs instead of `127.0.0.1`. This is packaging and ops only — it does
**not** change consensus, network, or storage code.

Scope: a small, non-public testnet that you and your CTO operate. Not production
infrastructure for untrusted third parties.

```
deploy/
  env/
    validator.env.template     per-machine config (copy + fill in)
    validator-0.env.example    worked example with placeholder IPs
    validator-set.template       public-key registry for genesis ceremony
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

**Private key (`/etc/qubit/validator.key`).** Each machine holds its own
ML-DSA-65 + ML-KEM-768 seeds in a single binary key file (magic `QBTKEY01`).
The node loads it via `--key-file` / `QUBIT_KEY_FILE`. If the file does not
exist on first start, a **cryptographically random** keypair is generated and
written with mode `0600` (Unix). On load, permissions more open than `0600` are
rejected.

Generate explicitly (refuses to overwrite):

```bash
sudo -u qubit qubit-node key generate --key-file /etc/qubit/validator.key
sudo chmod 600 /etc/qubit/validator.key
sudo chown qubit:qubit /etc/qubit/validator.key
```

Never commit this file, never copy it between machines, never transmit it over
the network.

**Validator set (`/etc/qubit/validator-set`).** Genesis requires all four
validators' **public** keys before any node can start fresh. This file contains
public keys only — safe to distribute out-of-band (not safe to publish to the
public internet if you care about operator privacy, but it is not a private key).

**Genesis ceremony (do this once, before first block):**

1. On each machine: generate `/etc/qubit/validator.key` (or let the node create
   it on first dry run, then stop before genesis if peers aren't ready).
2. On each machine, export that validator's pubkey line:
   ```bash
   qubit-node key export-pubkey --key-file /etc/qubit/validator.key --id <N>
   ```
3. One coordinator assembles `deploy/env/validator-set.template` into
   `/etc/qubit/validator-set` with all four lines.
4. Copy `/etc/qubit/validator-set` to every machine (mode `0644` is fine).
5. Start all validators. Each node verifies its local pubkey matches its row in
   the validator-set file before applying genesis.

At genesis the validator set is written **into** the durable chain state, inside
the same atomic redb transaction as the genesis block and state snapshot. After
first genesis a node no longer depends on the external `/etc/qubit/validator-set`
file surviving on disk: on restart it loads the set from its own durable state.
If the file is still present it is cross-checked against the persisted set and
the node **refuses to start on any mismatch** (drift detection). Remove the file
to trust persisted genesis, or restore the correct one.

**Data directory (`/var/lib/qubit`).** Durable chain state (redb). Created by
systemd `StateDirectory=qubit` with mode `0700`. Do not copy between machines.

**No funded accounts at genesis.** A network started from generated keys begins
with an empty ledger. The eight dev accounts exist only with `--dev-keys`,
because their secret keys are derived from public constants and anyone could
spend them. A fresh-key network also gets its own chain id, so transactions
signed for the dev network cannot be replayed on it. Initial allocations are a
separate, deliberate step that is not built yet.

**Dev/CI only:** `--dev-keys` uses the old deterministic id-derived keys for
repeatable local tests. Never use on a real multi-machine testnet.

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

- Uniform ports across machines are required (see [Ports](#2-ports-read-this--there-is-a-real-constraint)).
- No TLS/auth on RPC or metrics — access is controlled purely by firewall IP
  allowlisting. Fine for an admin-only testnet, not for public exposure.
- The validator-set file is required only for the **first** (genesis) start; it is
  then embedded in durable chain state and re-read from there on every restart, so
  it no longer needs manual backup discipline once a node has valid genesis.
