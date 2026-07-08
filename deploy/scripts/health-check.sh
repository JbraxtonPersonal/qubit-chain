#!/usr/bin/env bash
#
# health-check.sh — poll every validator's /healthz and /metrics from one place,
# so the whole testnet's status is visible without SSHing into each machine.
#
# Builds directly on the Phase 1 observability endpoints:
#   GET /healthz  -> 200 "ok" when the metrics server is up
#   GET /metrics  -> Prometheus text (qubit_finalized_height, qubit_halted, ...)
#
# Usage:
#   ./health-check.sh v0=203.0.113.10 v1=203.0.113.11 v2=203.0.113.12 v3=203.0.113.13
# or set QUBIT_NODES:
#   QUBIT_NODES="v0=203.0.113.10 v1=203.0.113.11 ..." ./health-check.sh
#
# Metrics port defaults to 9200; override with QUBIT_METRICS_PORT.
set -uo pipefail

METRICS_PORT="${QUBIT_METRICS_PORT:-9200}"
TIMEOUT="${QUBIT_HTTP_TIMEOUT:-4}"

NODES=("$@")
if [[ ${#NODES[@]} -eq 0 ]]; then
    # shellcheck disable=SC2206
    NODES=(${QUBIT_NODES:-})
fi
if [[ ${#NODES[@]} -eq 0 ]]; then
    echo "usage: $0 v0=<ip> v1=<ip> v2=<ip> v3=<ip>   (or set QUBIT_NODES)" >&2
    exit 1
fi
if ! command -v curl >/dev/null 2>&1; then
    echo "error: curl not found." >&2
    exit 1
fi

# Pull a single Prometheus gauge value from a /metrics body.
metric() { awk -v k="$1" '$1==k {print $2; exit}' <<<"$2"; }

printf '%-6s %-18s %-7s %-8s %-9s %-7s %-6s %s\n' \
    NODE ENDPOINT HEALTH HEIGHT HALTED PEERS SYNC SLASHES

overall=0
for entry in "${NODES[@]}"; do
    name="${entry%%=*}"
    ip="${entry#*=}"
    base="http://${ip}:${METRICS_PORT}"

    health="$(curl -fsS --max-time "${TIMEOUT}" "${base}/healthz" 2>/dev/null)" \
        || health="DOWN"
    body="$(curl -fsS --max-time "${TIMEOUT}" "${base}/metrics" 2>/dev/null)" \
        || body=""

    if [[ -z "${body}" ]]; then
        printf '%-6s %-18s %-7s %-8s %-9s %-7s %-6s %s\n' \
            "${name}" "${ip}:${METRICS_PORT}" "${health:-DOWN}" "-" "-" "-" "-" "-"
        overall=1
        continue
    fi

    height="$(metric qubit_finalized_height "${body}")"
    halted="$(metric qubit_halted "${body}")"
    known="$(metric qubit_known_peers "${body}")"
    conn="$(metric qubit_connected_peers "${body}")"
    syncing="$(metric qubit_syncing "${body}")"
    slashes="$(metric qubit_slash_events_total "${body}")"

    printf '%-6s %-18s %-7s %-8s %-9s %-7s %-6s %s\n' \
        "${name}" "${ip}:${METRICS_PORT}" "${health:-ok}" \
        "${height:--}" "${halted:--}" \
        "${conn:--}/${known:--}" "${syncing:--}" "${slashes:--}"

    [[ "${halted:-0}" == "1" ]] && overall=1
done

echo
if [[ ${overall} -eq 0 ]]; then
    echo "All reachable nodes report healthy (not halted)."
else
    echo "One or more nodes are DOWN or halted — investigate above."
fi
exit ${overall}
