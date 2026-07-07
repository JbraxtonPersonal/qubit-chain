//! qubit-chain node — wires crypto, core state, BFT consensus, and TCP gossip.



use qubit_node::rpc;



use std::env;

use std::net::SocketAddr;

use std::str::FromStr;

use std::sync::mpsc;

use std::sync::{Arc, Mutex};

use std::thread;

use std::time::{Duration, Instant};



use qubit_consensus::engine::{ConsensusEngine, ConsensusEvent};

use qubit_consensus::validator::ValidatorSet;

use qubit_core::account::Address;

use qubit_core::dev_genesis;

use qubit_core::dev_keypair;

use qubit_core::transaction::{SignedTransaction, Transaction};

use qubit_network::{GossipNode, NetworkMessage};



const TICK_INTERVAL: Duration = Duration::from_secs(2);

const LOOP_IDLE: Duration = Duration::from_millis(50);

const REBROADCAST_EVERY: u32 = 4;



struct NodeConfig {

    validator_id: u8,

    listen: SocketAddr,

    rpc: SocketAddr,

    peers: Vec<SocketAddr>,

}



fn parse_node_config() -> Result<NodeConfig, String> {

    let mut validator_id = 0u8;

    let mut listen = "127.0.0.1:9000".to_string();

    let mut rpc: Option<SocketAddr> = None;

    let mut peers = Vec::new();



    let args: Vec<String> = env::args().collect();

    let mut i = 1;

    while i < args.len() {

        match args[i].as_str() {

            "--id" => {

                i += 1;

                validator_id = args

                    .get(i)

                    .ok_or("missing --id value")?

                    .parse()

                    .map_err(|_| "invalid --id")?;

            }

            "--listen" => {

                i += 1;

                listen = args.get(i).ok_or("missing --listen value")?.clone();

            }

            "--rpc" => {

                i += 1;

                let raw = args.get(i).ok_or("missing --rpc value")?;

                rpc = Some(

                    SocketAddr::from_str(raw).map_err(|e| format!("invalid --rpc: {e}"))?,

                );

            }

            "--peers" => {

                i += 1;

                let raw = args.get(i).ok_or("missing --peers value")?;

                for p in raw.split(',') {

                    if !p.is_empty() {

                        peers.push(

                            SocketAddr::from_str(p.trim())

                                .map_err(|e| format!("invalid peer {p}: {e}"))?,

                        );

                    }

                }

            }

            "--help" | "-h" => {

                print_node_help();

                std::process::exit(0);

            }

            other => return Err(format!("unknown argument: {other}")),

        }

        i += 1;

    }



    if !ValidatorSet::is_valid(validator_id) {

        return Err(format!("validator id must be 0..3, got {validator_id}"));

    }



    let listen = SocketAddr::from_str(&listen).map_err(|e| format!("invalid listen: {e}"))?;

    let rpc = rpc.unwrap_or_else(|| {

        SocketAddr::new(

            listen.ip(),

            listen.port().saturating_add(1000),

        )

    });



    Ok(NodeConfig {

        validator_id,

        listen,

        rpc,

        peers,

    })

}



fn print_node_help() {

    eprintln!(

        "qubit-node — post-quantum Layer-1 node (Milestone 1)\n\n\

         Usage:\n  \

         qubit-node --id <0-3> --listen <addr> [--rpc <addr>] --peers <addr,addr,...>\n  \

         qubit-node wallet <subcommand> [options]\n\n\

         Node options:\n  \

         --id       Validator index (0-3)\n  \

         --listen   TCP gossip listen address (default 127.0.0.1:9000)\n  \

         --rpc      TCP RPC listen address (default listen port + 1000)\n  \

         --peers    Comma-separated peer gossip addresses\n\n\

         Wallet subcommands:\n  \

         wallet address --seed <N>\n  \

         wallet balance --seed <N> --rpc <ADDR>\n  \

         wallet send --seed <N> --to <HEX> --value <V> --rpc <ADDR>\n  \

         --help     Show this help"

    );

}



fn run_wallet() -> Result<(), String> {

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

                rpc_addr = Some(

                    SocketAddr::from_str(raw).map_err(|e| format!("invalid --rpc: {e}"))?,

                );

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

    let sig = kp.sign(&tx_body.signing_bytes());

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



fn dispatch_events(gossip: &GossipNode, events: Vec<ConsensusEvent>) {

    for event in events {

        match event {

            ConsensusEvent::Broadcast(msg) => gossip.broadcast_consensus(&msg),

            ConsensusEvent::Finalized { height, block } => {

                eprintln!(

                    "finalized block height={} hash={:02x}{:02x}{:02x}{:02x}...",

                    height,

                    block.hash()[0],

                    block.hash()[1],

                    block.hash()[2],

                    block.hash()[3]

                );

            }

            ConsensusEvent::EnterRound { height, round } => {

                eprintln!("consensus height={height} round={round}");

            }

        }

    }

}



fn run_node() {

    let config = match parse_node_config() {

        Ok(c) => c,

        Err(e) => {

            eprintln!("error: {e}");

            print_node_help();

            std::process::exit(1);

        }

    };



    eprintln!(

        "qubit-node starting validator={} listen={} rpc={} peers={}",

        config.validator_id,

        config.listen,

        config.rpc,

        config.peers.len()

    );



    let gossip = match GossipNode::bind(config.listen, config.peers) {

        Ok(g) => g,

        Err(e) => {

            eprintln!("failed to bind network: {e:?}");

            std::process::exit(1);

        }

    };

    let (tx_outbound, tx_inbound) = mpsc::channel();



    let (state, genesis_block) = dev_genesis();

    let consensus = Arc::new(Mutex::new(ConsensusEngine::with_genesis(

        config.validator_id,

        state,

        &genesis_block,

    )));



    rpc::spawn_rpc_server(config.rpc, Arc::clone(&consensus), tx_outbound);



    if !gossip.wait_for_peers(1, Duration::from_secs(8)) {

        eprintln!(

            "warning: no gossip peers connected yet (have {})",

            gossip.connected_peer_count()

        );

    }

    thread::sleep(Duration::from_millis(500));



    let start_events = consensus.lock().unwrap().start_height(1);

    dispatch_events(&gossip, start_events);



    let mut last_tick = Instant::now();

    let mut tick_count: u32 = 0;



    loop {

        while let Ok(tx) = tx_inbound.try_recv() {

            gossip.broadcast_transaction(&tx);

        }



        while let Some(msg) = gossip.try_recv() {

            match msg {

                NetworkMessage::Consensus(cm) => {

                    let mut engine = consensus.lock().unwrap();

                    let events = engine.handle_message(cm);

                    drop(engine);

                    dispatch_events(&gossip, events);

                }

                NetworkMessage::Transaction(tx) => {

                    let mut accepted = false;

                    let mut events = Vec::new();

                    {

                        let mut engine = consensus.lock().unwrap();

                        if let Ok(ev) = engine.ingest_transaction(tx.clone()) {

                            accepted = true;

                            events = ev;

                        }

                    }

                    if accepted {

                        gossip.broadcast_transaction(&tx);

                    }

                    dispatch_events(&gossip, events);

                }

                NetworkMessage::Ping => gossip.broadcast(&NetworkMessage::Pong),

                NetworkMessage::Pong => {}

            }

        }



        if last_tick.elapsed() >= TICK_INTERVAL {

            tick_count = tick_count.wrapping_add(1);

            let mut engine = consensus.lock().unwrap();

            let mut events = engine.periodic_tick();

            if tick_count % REBROADCAST_EVERY == 0 {

                events.extend(engine.rebroadcast_pending());

            }

            drop(engine);

            dispatch_events(&gossip, events);

            last_tick = Instant::now();

        }



        thread::sleep(LOOP_IDLE);

    }

}



fn main() {

    let args: Vec<String> = env::args().collect();

    if args.len() >= 2 && args[1] == "wallet" {

        if let Err(e) = run_wallet() {

            eprintln!("error: {e}");

            std::process::exit(1);

        }

        return;

    }

    run_node();

}

