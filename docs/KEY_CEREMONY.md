# Key ceremony: how the first validators and the genesis file are made

The key ceremony is the one-time process where the first validators each make
their own signing key and the network's starting file (the genesis file) is
built from their public keys. Genesis means "the beginning": the file fixes who
the first validators are and where the first coins go. After launch it cannot be
changed without starting a different chain.

The rule that matters most: **a private key is made on the machine that will use
it and never leaves that machine.** Only public keys and short fingerprints are
sent anywhere. Public keys are safe to share; a private key lets anyone sign as
that validator.

## Who does what

- **Coordinator** (the founder). Collects public keys, builds the genesis file,
  publishes it, and makes sure everyone checked it. The ten program validators
  must be independent of the founder, so the coordinator is not one of them.
- **Validators** (the first ten independent operators). Each makes their own
  key, sends the public line, confirms a fingerprint, and checks the final file.

## Before anything starts

Do not begin until all of these are true:

- [ ] The validators have agreed to take part (at least four; ten independent
      ones for a real network). Genesis seats each with a small opening stake:
      1M coins in total, split evenly, so ten validators get 100,000 each and
      four get 250,000 each. The other 99M of the 100M validator program goes
      to the founder address as ordinary coins, to be bonded or handed to
      validators later. Changing the opening total is a decision, not a
      ceremony detail.
- [ ] Each validator has a Linux server for the validator. See "Why Linux".
- [ ] The five owner addresses exist and are decided: liquidity, treasury,
      founder, awards, reserve. Each owner makes their own wallet on their own
      machine and sends only the address. The treasury address depends on the
      open decision about multisig signers.
- [ ] A network name is chosen (lowercase letters, digits and `-`, for example
      `qubit-mainnet-1`). It becomes part of the chain id, so a different name
      is a different chain.
- [ ] The node binary is built from one agreed commit, and every validator
      builds or receives that same commit. Write the commit hash in the launch
      message.

## Why Linux

On Linux the node writes the key file readable only by its owner and refuses to
load it if the permissions are looser. On Windows that lock-down does not
exist: the file is written with whatever access the folder already gives. So
validator keys are made on the Linux server that will run the validator, not on
a laptop. A laptop is fine for the coordinator's work (collecting public lines
and building the file) because none of that touches a private key.

## Step 1: each validator makes a key (on their own server)

```
qubit-node key generate --key-file /var/lib/qubit/validator.key
qubit-node key export-pubkey --key-file /var/lib/qubit/validator.key > yourname.pub
```

- `generate` refuses to overwrite an existing key. That is deliberate: a
  second run must never destroy the first key.
- `export-pubkey` prints one line of public keys to the file and prints a
  **fingerprint** on screen, like `2518-3e34-41d0-b621`. A fingerprint is a
  short name for the key, made by hashing it, so two people can confirm they
  hold the same key by comparing 16 characters instead of thousands.
- Check the permissions: `ls -l /var/lib/qubit/validator.key` should show
  `-rw-------`.
- **Back up the key file now**, offline (an encrypted USB stick kept somewhere
  safe, for example). If this file is lost, the validator cannot sign and the
  coins bonded to it cannot be moved. There is no recovery.

## Step 2: send the public line, confirm the fingerprint

- Send `yourname.pub` to the coordinator by any channel. It is one line of text.
- Separately, over a different channel (a call or a video chat), read the
  fingerprint to the coordinator. This catches a line that was changed on the
  way, since changing a key would change its fingerprint.
- Never send the key file itself. A key file is binary and exactly 104 bytes; a
  public line is one long readable line of text starting with a number and
  `dsa=`. If a file you were sent is not one line,
  stop and ask.

## Step 3: the coordinator builds the genesis file

Put each validator's `.pub` file in one folder and the five owner addresses in
an owners file:

```
liquidity <64 hex characters>
treasury  <64 hex characters>
founder   <64 hex characters>
awards    <64 hex characters>
reserve   <64 hex characters>
```

Then:

```
scripts/ceremony/assemble-genesis.sh qubit-mainnet-1 owners.txt pubkeys/ genesis.txt
```

The script orders validators by file name (so everyone gets the same order),
rewrites their ids as 0, 1, 2 and so on, builds the file, and runs the node's
own check. That check refuses fewer than four validators, a repeated key, a
public development key or account, and a zero address. It refuses to overwrite
an existing `genesis.txt`.

It prints the chain id, the genesis block hash, the state root, and one line per
validator with that validator's fingerprint.

Before publishing, read each fingerprint on that list against what the
validator read out in step 2. Every one must match.

## Step 4: everyone checks the same file

The coordinator sends `genesis.txt` to every validator and publishes the three
values (chain id, genesis block hash, state root) in two separate places, such
as the launch message and a call.

Each validator runs:

```
qubit-node genesis check genesis.txt
```

and confirms:

- [ ] chain id, genesis block and state root match the published values
      exactly;
- [ ] their own fingerprint appears on the validator list;
- [ ] the validator count is ten.

If anything differs, do not start. A different file is a different chain, and
a node on it will never agree with the others.

## Step 5: launch

```
qubit-node --genesis genesis.txt --key-file /var/lib/qubit/validator.key ...
```

The chain makes no blocks until enough validators are online to reach a
two-thirds quorum, so agree a start window in advance. A node started without a
genesis file and without stored state refuses to run, on purpose.

## After the ceremony

- Keep `genesis.txt` and the three published values forever. Anyone joining
  later needs the same file.
- Delete public lines you no longer need; they are harmless but there is no
  reason to keep copies scattered around.
- Do not rotate the founder's or any owner's address after launch by editing the
  file. Changing it creates a different chain.

## Things never to do

- Never generate, paste or send a real validator key through a chat, an email,
  a shared drive or an AI tool, including the assistant that wrote this
  document. Test the scripts with throwaway keys and delete them.
- Never reuse a key from a test network on the real one.
- Never start two nodes with the same key. Two nodes signing with one key look
  like a double-signer and the chain punishes that by burning part of the stake
  and banning the key.

## Open before the ceremony can run

- Who the ten independent validators are.
- Treasury release schedule, spending cap and multisig signers (decides the
  treasury address).
- Whether the founder address is a plain wallet or something stronger.
