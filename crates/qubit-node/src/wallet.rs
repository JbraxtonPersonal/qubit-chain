//! Wallet subcommands: address derivation, balance query, and signed transfer.

use std::env;
use std::net::SocketAddr;
use std::str::FromStr;

use qubit_core::account::Address;
use qubit_core::dev_keypair;
use qubit_core::transaction::{SignedTransaction, Transaction};

use qubit_node::rpc;

pub fn run_wallet() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        return Err("usage: qubit-node wallet <address|balance|send> ...".into());
    }

    match args[2].as_str() {
        "address" => wallet_address(&args[3..]),
        "balance" => wallet_balance(&args[3..]),
        "send" => wallet_send(&args[3..]),
        other => Err(format!("unknown wallet subcommand: {other}")),
    }
}

fn parse_seed_flag(args: &[String]) -> Result<u8, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--seed" {
            let raw = args.get(i + 1).ok_or("missing --seed value")?;
            return raw.parse().map_err(|_| "invalid --seed".into());
        }
        i += 1;
    }
    Err("missing --seed".into())
}

fn parse_rpc_flag(args: &[String]) -> Result<SocketAddr, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--rpc" {
            let raw = args.get(i + 1).ok_or("missing --rpc value")?;
            return SocketAddr::from_str(raw).map_err(|e| format!("invalid --rpc: {e}"));
        }
        i += 1;
    }
    Err("missing --rpc".into())
}

fn wallet_address(args: &[String]) -> Result<(), String> {
    let seed = parse_seed_flag(args)?;
    let kp = dev_keypair(seed);
    let addr = Address::from_public_key(&kp.public.0);
    println!("{}", addr.to_hex());
    Ok(())
}

fn wallet_balance(args: &[String]) -> Result<(), String> {
    let seed = parse_seed_flag(args)?;
    let rpc = parse_rpc_flag(args)?;
    let kp = dev_keypair(seed);
    let addr = Address::from_public_key(&kp.public.0);
    let balance = rpc::rpc_get_balance(rpc, addr)?;
    println!("{balance}");
    Ok(())
}

fn wallet_send(args: &[String]) -> Result<(), String> {
    let mut seed = None;
    let mut to_hex = None;
    let mut value = None;
    let mut rpc_addr = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seed" => {
                i += 1;
                seed = Some(
                    args.get(i)
                        .ok_or("missing --seed value")?
                        .parse()
                        .map_err(|_| "invalid --seed")?,
                );
            }
            "--to" => {
                i += 1;
                to_hex = Some(args.get(i).ok_or("missing --to value")?.clone());
            }
            "--value" => {
                i += 1;
                value = Some(
                    args.get(i)
                        .ok_or("missing --value value")?
                        .parse()
                        .map_err(|_| "invalid --value")?,
                );
            }
            "--rpc" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --rpc value")?;
                rpc_addr =
                    Some(SocketAddr::from_str(raw).map_err(|e| format!("invalid --rpc: {e}"))?);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }

    let seed = seed.ok_or("missing --seed")?;
    let to_hex = to_hex.ok_or("missing --to")?;
    let value = value.ok_or("missing --value")?;
    let rpc_addr = rpc_addr.ok_or("missing --rpc")?;

    let kp = dev_keypair(seed);
    let sender_addr = Address::from_public_key(&kp.public.0);
    let recipient = Address::from_hex(&to_hex).map_err(|_| "invalid --to hex address")?;

    let (_, nonce) = rpc::rpc_get_account(rpc_addr, sender_addr)?;

    let tx_body = Transaction {
        sender: kp.public.0,
        recipient,
        value,
        nonce,
    };
    let sig = kp.sign(&tx_body.signing_bytes(&qubit_core::dev_chain_id()));
    let signed = SignedTransaction {
        tx: tx_body,
        signature: sig.0,
    };

    rpc::rpc_submit_tx(rpc_addr, &signed)?;
    println!("submitted tx hash={}", hex_encode(&signed.hash()));
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
