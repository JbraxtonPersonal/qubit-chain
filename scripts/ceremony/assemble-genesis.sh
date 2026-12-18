#!/usr/bin/env bash
# Builds a genesis file from the public key lines the validators sent in.
#
# Only public keys go through this script. If a file you were sent contains a
# private key, stop: a key file is binary, a public line is one line of text.
#
# usage: assemble-genesis.sh <network> <owners-file> <pubkey-dir> <out-file> [node-binary]
#
#   network      lowercase letters, digits and '-' (becomes part of the chain id)
#   owners-file  five lines: "liquidity <64 hex>", "treasury ...", "founder ...",
#                "awards ...", "reserve ..."
#   pubkey-dir   one *.pub file per validator, each the single line printed by
#                `qubit-node key export-pubkey`
#   out-file     the genesis file to write (refused if it already exists)
set -euo pipefail

if [ "$#" -lt 4 ] || [ "$#" -gt 5 ]; then
  sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
fi
network=$1 owners=$2 pubdir=$3 out=$4 node=${5:-qubit-node}

[ -f "$owners" ] || { echo "owners file not found: $owners" >&2; exit 1; }
[ -d "$pubdir" ] || { echo "pubkey dir not found: $pubdir" >&2; exit 1; }
# Never overwrite: a genesis file that quietly changed is a different chain.
[ ! -e "$out" ] || { echo "refusing to overwrite $out" >&2; exit 1; }
command -v "$node" >/dev/null 2>&1 || [ -x "$node" ] || {
  echo "node binary not found: $node (pass its path as the 5th argument)" >&2; exit 1; }

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

printf 'network %s\n' "$network" >"$tmp"

# Owners: exactly the five names, each once.
for name in liquidity treasury founder awards reserve; do
  count=$(grep -c -E "^[[:space:]]*${name}[[:space:]]+[0-9a-fA-F]{64}[[:space:]]*(#.*)?$" "$owners" || true)
  [ "$count" -eq 1 ] || { echo "owners file: need exactly one valid '$name' line (64 hex characters), found $count" >&2; exit 1; }
  grep -E "^[[:space:]]*${name}[[:space:]]+[0-9a-fA-F]{64}" "$owners" \
    | sed -E 's/^[[:space:]]*([a-z]+)[[:space:]]+([0-9a-fA-F]{64}).*/owner \1 \2/' >>"$tmp"
done

# Validators: sorted by file name so the order is the same on every machine.
# The id inside each submitted line is discarded and reassigned 0..n-1.
id=0
shopt -s nullglob
files=("$pubdir"/*.pub)
[ "${#files[@]}" -ge 4 ] || { echo "need at least 4 *.pub files in $pubdir, found ${#files[@]}" >&2; exit 1; }
IFS=$'\n' sorted=($(printf '%s\n' "${files[@]}" | LC_ALL=C sort)); unset IFS
for f in "${sorted[@]}"; do
  lines=$(grep -v -E '^[[:space:]]*(#|$)' "$f" || true)
  [ "$(printf '%s\n' "$lines" | wc -l)" -eq 1 ] && [ -n "$lines" ] || {
    echo "$f: must hold exactly one public key line" >&2; exit 1; }
  printf '%s\n' "$lines" | grep -q -E '^[0-9]+[[:space:]]+dsa=[0-9a-fA-F]+[[:space:]]+kem=[0-9a-fA-F]+[[:space:]]*$' || {
    echo "$f: not a public key line (expected: <id> dsa=<hex> kem=<hex>)" >&2; exit 1; }
  rest=$(printf '%s\n' "$lines" | sed -E 's/^[0-9]+[[:space:]]+//')
  printf 'validator %s %s\n' "$id" "$rest" >>"$tmp"
  printf '%3s  %s\n' "$id" "$(basename "$f")"
  id=$((id + 1))
done

# The node does the real checking: key lengths, duplicates, development keys,
# development accounts, the zero address, the validator count.
"$node" genesis check "$tmp"
cp "$tmp" "$out"
echo
echo "wrote $out"
echo "Every operator must run:  qubit-node genesis check $out"
echo "and the chain id, genesis block and state root must match everyone's."
