#!/usr/bin/env bash
# One script for running a validator on a Qubit testnet.
#
#   qubit-testnet.sh init                         make your key; prints what to send the coordinator
#   qubit-testnet.sh address                      print your account address (to receive coins)
#   qubit-testnet.sh balance <rpc>                your balance, in base units
#   qubit-testnet.sh bond <coins> <rpc>           lock whole coins as validator stake
#   qubit-testnet.sh start <id> <listen> <peers>  run the node (add --join if you are not in the genesis file)
#   qubit-testnet.sh status <rpc>                 your staking status
#
# Files live in $QUBIT_HOME (default ~/.qubit):
#   validator.key   your private key. Never share it, never copy it off this machine.
#   genesis.txt     the network's launch file, from the coordinator
#   data/           the node's database
#
# Run this on a Linux server: the key file is only locked down to its owner there.
set -euo pipefail

BIN=${QUBIT_BIN:-qubit-node}
HOME_DIR=${QUBIT_HOME:-$HOME/.qubit}
KEY=$HOME_DIR/validator.key
GENESIS=$HOME_DIR/genesis.txt

need_bin() {
  command -v "$BIN" >/dev/null 2>&1 || [ -x "$BIN" ] || {
    echo "cannot find the node program '$BIN'. Set QUBIT_BIN to its full path." >&2
    exit 1
  }
}

need_key() {
  [ -f "$KEY" ] || { echo "no key yet: run '$0 init' first" >&2; exit 1; }
}

cmd=${1:-}
[ "$#" -gt 0 ] && shift

case "$cmd" in
  init)
    need_bin
    [ "$(uname -s)" = "Linux" ] || { echo "run this on a Linux server (see the header of this script)" >&2; exit 1; }
    # Never overwrite: a replaced key is a different validator, and the old one is gone for good.
    [ ! -e "$KEY" ] || { echo "refusing to overwrite the key at $KEY" >&2; exit 1; }
    mkdir -p "$HOME_DIR" && chmod 700 "$HOME_DIR"
    "$BIN" key generate --key-file "$KEY" >/dev/null
    chmod 600 "$KEY"
    echo "Your key is at $KEY. Back it up somewhere private; nobody can recover it for you."
    echo
    echo "Send the coordinator the line below (it is public), and read them the fingerprint:"
    echo
    "$BIN" key export-pubkey --key-file "$KEY"
    echo
    echo "Your account address (where coins are sent to you):"
    "$BIN" wallet address --key-file "$KEY" | tail -1
    ;;

  address)
    need_bin; need_key
    "$BIN" wallet address --key-file "$KEY" | tail -1
    ;;

  balance)
    need_bin; need_key
    [ "$#" -eq 1 ] || { echo "usage: $0 balance <rpc host:port>" >&2; exit 2; }
    "$BIN" wallet balance --key-file "$KEY" --rpc "$1" | tail -1
    ;;

  bond)
    need_bin; need_key
    [ "$#" -eq 2 ] || { echo "usage: $0 bond <whole coins> <rpc host:port>" >&2; exit 2; }
    coins=$1
    # Whole coins only, so a typo cannot bond a thousand times too much.
    [[ "$coins" =~ ^[0-9]+$ ]] || { echo "give a whole number of coins, like 12000" >&2; exit 2; }
    # One coin is 10^18 base units.
    "$BIN" wallet bond --key-file "$KEY" --amount "${coins}000000000000000000" --rpc "$2"
    ;;

  start)
    need_bin; need_key
    [ -f "$GENESIS" ] || { echo "put the network's genesis file at $GENESIS first" >&2; exit 1; }
    [ "$#" -ge 3 ] || { echo "usage: $0 start <id> <listen host:port> <peers id@host:port,...> [--join]" >&2; exit 2; }
    id=$1 listen=$2 peers=$3
    shift 3
    "$BIN" genesis check "$GENESIS" | sed -n '1,4p'
    echo "Compare the chain id above with the coordinator's. If it differs, stop."
    exec "$BIN" --id "$id" --listen "$listen" --bootstrap-peers "$peers" \
      --data-dir "$HOME_DIR/data" --key-file "$KEY" --genesis "$GENESIS" "$@"
    ;;

  status)
    need_bin; need_key
    [ "$#" -eq 1 ] || { echo "usage: $0 status <rpc host:port>" >&2; exit 2; }
    "$BIN" wallet stake --key-file "$KEY" --rpc "$1"
    ;;

  *)
    sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
