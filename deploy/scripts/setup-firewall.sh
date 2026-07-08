#!/usr/bin/env bash
#
# setup-firewall.sh — restrict a validator host to the small testnet topology.
#
#   * gossip/consensus port  : reachable ONLY from the other 3 validators' IPs
#   * rpc + metrics ports     : reachable ONLY from admin (you + CTO) IPs
#   * ssh                     : reachable ONLY from admin IPs (avoids lockout)
#   * everything else inbound : denied
#
# This is Ubuntu/Debian ufw-based, matching the most common cloud-VM default.
# For a different OS, mirror these same rules in that firewall.
#
# Usage (values normally sourced from /etc/qubit/validator.env plus two lists):
#   QUBIT_PEER_IPS="203.0.113.11 203.0.113.12 203.0.113.13" \
#   QUBIT_ADMIN_IPS="198.51.100.5 198.51.100.6" \
#   ./setup-firewall.sh
#
# Ports default to the standard scheme; override via env if you changed them.
set -euo pipefail

GOSSIP_PORT="${QUBIT_GOSSIP_PORT:-9000}"
RPC_PORT="${QUBIT_RPC_PORT:-9100}"
METRICS_PORT="${QUBIT_METRICS_PORT:-9200}"
SSH_PORT="${QUBIT_SSH_PORT:-22}"

# Guard clauses: refuse to run without the inputs that keep you from being
# either locked out (admin) or cut off from consensus (peers).
if [[ -z "${QUBIT_ADMIN_IPS:-}" ]]; then
    echo "error: QUBIT_ADMIN_IPS is empty; refusing to run (would lock out ssh)." >&2
    exit 1
fi
if [[ -z "${QUBIT_PEER_IPS:-}" ]]; then
    echo "error: QUBIT_PEER_IPS is empty; refusing to run (no peers could connect)." >&2
    exit 1
fi
if ! command -v ufw >/dev/null 2>&1; then
    echo "error: ufw not found. Install it (apt-get install ufw) or port these" >&2
    echo "       rules to your host's firewall manually." >&2
    exit 1
fi

echo "Resetting ufw to a default-deny inbound posture..."
ufw --force reset
ufw default deny incoming
ufw default allow outgoing

# Admin-only planes: ssh, rpc, metrics.
for ip in ${QUBIT_ADMIN_IPS//,/ }; do
    echo "  admin ${ip}: ssh/${SSH_PORT}, rpc/${RPC_PORT}, metrics/${METRICS_PORT}"
    ufw allow from "${ip}" to any port "${SSH_PORT}" proto tcp
    ufw allow from "${ip}" to any port "${RPC_PORT}" proto tcp
    ufw allow from "${ip}" to any port "${METRICS_PORT}" proto tcp
done

# Peer-only plane: gossip/consensus.
for ip in ${QUBIT_PEER_IPS//,/ }; do
    echo "  peer  ${ip}: gossip/${GOSSIP_PORT}"
    ufw allow from "${ip}" to any port "${GOSSIP_PORT}" proto tcp
done

ufw --force enable
echo
ufw status verbose
echo
echo "Done. RPC/metrics are NOT open to the public internet; gossip is peer-only."
