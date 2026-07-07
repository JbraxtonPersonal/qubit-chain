//! Node event loop: wires gossip, consensus, RPC tx intake, and periodic maintenance.

use std::net::SocketAddr;
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use qubit_consensus::engine::{ConsensusEngine, ConsensusEvent};
use qubit_network::{GossipNode, NetworkMessage};

use crate::rpc::{sync_from_peer_rpcs, OutboundMsg};

const TICK_INTERVAL: Duration = Duration::from_secs(2);
const LOOP_IDLE: Duration = Duration::from_millis(50);
const REBROADCAST_EVERY: u32 = 4;

pub struct NodeRuntime {
    pub gossip: GossipNode,
    pub consensus: Arc<Mutex<ConsensusEngine>>,
    pub peer_rpcs: Vec<SocketAddr>,
    outbound: Receiver<OutboundMsg>,
    tick_count: std::cell::Cell<u32>,
}

impl NodeRuntime {
    pub fn new(
        gossip: GossipNode,
        consensus: Arc<Mutex<ConsensusEngine>>,
        peer_rpcs: Vec<SocketAddr>,
        outbound: Receiver<OutboundMsg>,
    ) -> Self {
        Self {
            gossip,
            consensus,
            peer_rpcs,
            outbound,
            tick_count: std::cell::Cell::new(0),
        }
    }

    pub fn run(self) {
        let mut last_tick = Instant::now();

        // Catch up blocks missed while offline before joining live consensus.
        let startup_events = crate::rpc::sync_from_peer_rpcs(&self.consensus, &self.peer_rpcs);
        dispatch_events(&self.gossip, startup_events);

        let start_events = {
            let mut engine = self.consensus.lock().unwrap();
            let next = engine.finalized_height() + 1;
            engine.start_height(next)
        };
        dispatch_events(&self.gossip, start_events);

        loop {
            self.drain_outbound();
            self.drain_gossip();

            if last_tick.elapsed() >= TICK_INTERVAL {
                self.periodic_maintenance();
                last_tick = Instant::now();
            }

            std::thread::sleep(LOOP_IDLE);
        }
    }

    fn drain_outbound(&self) {
        while let Ok(msg) = self.outbound.try_recv() {
            match msg {
                OutboundMsg::LocalSubmit((tx, events)) => {
                    dispatch_events(&self.gossip, events);
                    self.gossip.broadcast_transaction(&tx);
                }
                OutboundMsg::IngestEvents(events) => {
                    dispatch_events(&self.gossip, events);
                }
            }
        }
    }

    fn drain_gossip(&self) {
        while let Some(msg) = self.gossip.try_recv() {
            match msg {
                NetworkMessage::Consensus(cm) => {
                    let mut engine = self.consensus.lock().unwrap();
                    let events = engine.handle_message(cm);
                    drop(engine);
                    dispatch_events(&self.gossip, events);
                }
                NetworkMessage::Transaction(tx) => {
                    let mut events = Vec::new();
                    let mut accepted = false;
                    {
                        let mut engine = self.consensus.lock().unwrap();
                        match engine.ingest_transaction(tx.clone()) {
                            Ok(mut ev) => {
                                accepted = true;
                                events.append(&mut ev);
                            }
                            Err(_) => {}
                        }
                    }
                    if accepted {
                        self.gossip.broadcast_transaction(&tx);
                    }
                    dispatch_events(&self.gossip, events);
                }
                NetworkMessage::Finalized(_block) => {
                    // Live validators finalize through consensus votes, not gossip catch-up.
                    // Restarted nodes catch up via sync_from_peer_rpcs() at startup.
                }
                NetworkMessage::Ping => self.gossip.broadcast(&NetworkMessage::Pong),
                NetworkMessage::Pong => {}
            }
        }
    }

    fn periodic_maintenance(&self) {
        let tick = self.tick_count.get().wrapping_add(1);
        self.tick_count.set(tick);

        let mut engine = self.consensus.lock().unwrap();
        let mut events = engine.periodic_tick();
        if tick % REBROADCAST_EVERY == 0 {
            events.extend(engine.rebroadcast_pending());
        }
        drop(engine);

        dispatch_events(&self.gossip, events);
    }
}

pub fn dispatch_events(gossip: &GossipNode, events: Vec<ConsensusEvent>) {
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
                gossip.broadcast_finalized(&block);
            }
            ConsensusEvent::EnterRound { height, round } => {
                eprintln!("consensus height={height} round={round}");
            }
        }
    }
}
