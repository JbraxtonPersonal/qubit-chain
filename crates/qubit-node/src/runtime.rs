//! Node event loop: wires gossip, consensus, RPC tx intake, and periodic maintenance.

use std::net::SocketAddr;
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use qubit_consensus::engine::{ConsensusEngine, ConsensusEvent};
use qubit_network::{GossipNode, NetworkMessage};
use qubit_storage::ChainStore;

use crate::persistence::persist_finalized;
use crate::rpc::OutboundMsg;

const TICK_INTERVAL: Duration = Duration::from_secs(2);
const LOOP_IDLE: Duration = Duration::from_millis(50);
const REBROADCAST_EVERY: u32 = 4;
const ABSENCE_FAILURE_THRESHOLD: u8 = 3;

pub struct NodeRuntime {
    pub gossip: GossipNode,
    pub consensus: Arc<Mutex<ConsensusEngine>>,
    pub peer_rpcs: Vec<SocketAddr>,
    /// Durable chain store. The node — not the consensus engine — owns
    /// persistence: finalized blocks and their snapshots are written here.
    store: ChainStore,
    outbound: Receiver<OutboundMsg>,
    tick_count: std::cell::Cell<u32>,
    peer_rpc_failures: std::cell::RefCell<Vec<u8>>,
}

impl NodeRuntime {
    pub fn new(
        gossip: GossipNode,
        consensus: Arc<Mutex<ConsensusEngine>>,
        peer_rpcs: Vec<SocketAddr>,
        store: ChainStore,
        outbound: Receiver<OutboundMsg>,
    ) -> Self {
        Self {
            gossip,
            consensus,
            peer_rpcs: peer_rpcs.clone(),
            store,
            outbound,
            tick_count: std::cell::Cell::new(0),
            peer_rpc_failures: std::cell::RefCell::new(vec![0; peer_rpcs.len()]),
        }
    }

    pub fn run(self) {
        let mut last_tick = Instant::now();

        // Catch up blocks missed while offline before joining live consensus.
        let startup_events =
            crate::rpc::sync_from_peer_rpcs(&self.consensus, &self.peer_rpcs, &self.store);
        dispatch_events(&self.gossip, &self.peer_rpcs, &self.store, startup_events);

        let start_events = {
            let mut engine = self.consensus.lock().unwrap();
            let next = engine.finalized_height() + 1;
            engine.start_height(next)
        };
        dispatch_events(&self.gossip, &self.peer_rpcs, &self.store, start_events);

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
                    dispatch_events(&self.gossip, &self.peer_rpcs, &self.store, events);
                    self.gossip.broadcast_transaction(&tx);
                }
                OutboundMsg::IngestEvents(events) => {
                    dispatch_events(&self.gossip, &self.peer_rpcs, &self.store, events);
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
                    dispatch_events(&self.gossip, &self.peer_rpcs, &self.store, events);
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
                    dispatch_events(&self.gossip, &self.peer_rpcs, &self.store, events);
                }
                NetworkMessage::Finalized(block) => {
                    let mut engine = self.consensus.lock().unwrap();
                    let events = engine.try_apply_gossip_finalized(block);
                    drop(engine);
                    dispatch_events(&self.gossip, &self.peer_rpcs, &self.store, events);
                }
                NetworkMessage::Ping => self.gossip.broadcast(&NetworkMessage::Pong),
                NetworkMessage::Pong => {}
                // Consumed by the network discovery layer; should not reach the app.
                NetworkMessage::PeerAnnounce(_) => {}
            }
        }
    }

    fn periodic_maintenance(&self) {
        let tick = self.tick_count.get().wrapping_add(1);
        self.tick_count.set(tick);

        let mut events =
            crate::rpc::sync_from_peer_rpcs(&self.consensus, &self.peer_rpcs, &self.store);

        if tick % REBROADCAST_EVERY == 0 {
            events.extend(self.converge_rounds_with_peers());
        }

        self.probe_absent_peers(&mut events);

        let mut engine = self.consensus.lock().unwrap();
        events.append(&mut engine.periodic_tick());

        let has_mempool = !engine.mempool().is_empty();
        let is_proposer = engine.is_current_proposer();
        drop(engine);

        if has_mempool && is_proposer || tick % REBROADCAST_EVERY == 0 {
            let engine = self.consensus.lock().unwrap();
            events.extend(engine.rebroadcast_pending());
        }

        dispatch_events(&self.gossip, &self.peer_rpcs, &self.store, events);
    }

    /// Pull lagging validators up to the maximum round observed at the same live height.
    fn converge_rounds_with_peers(&self) -> Vec<ConsensusEvent> {
        let (live_height, local_round) = {
            let engine = self.consensus.lock().unwrap();
            (engine.height(), engine.round())
        };

        let mut rounds = vec![local_round];
        for peer in &self.peer_rpcs {
            if let Ok(d) = crate::rpc::rpc_get_consensus_debug(*peer) {
                if d.live_height == live_height {
                    rounds.push(d.round);
                }
            }
        }

        let max_round = *rounds.iter().max().unwrap_or(&local_round);

        if local_round >= max_round {
            return Vec::new();
        }

        let mut engine = self.consensus.lock().unwrap();
        if engine.height() != live_height {
            return Vec::new();
        }
        engine.sync_to_round(max_round)
    }

    /// Mark peers absent only after repeated RPC failures (avoids transient false positives).
    fn probe_absent_peers(&self, events: &mut Vec<ConsensusEvent>) {
        let our_id = self.consensus.lock().unwrap().validator_id();
        let peer_validator_ids: Vec<u8> = (0..4u8).filter(|&id| id != our_id).collect();
        let mut failures = self.peer_rpc_failures.borrow_mut();
        for (idx, peer) in self.peer_rpcs.iter().enumerate() {
            if crate::rpc::rpc_get_status(*peer).is_ok() {
                failures[idx] = 0;
                if let Some(&vid) = peer_validator_ids.get(idx) {
                    events.extend(self.consensus.lock().unwrap().mark_validator_present(vid));
                }
            } else {
                failures[idx] = failures[idx].saturating_add(1);
                if failures[idx] >= ABSENCE_FAILURE_THRESHOLD {
                    if let Some(&vid) = peer_validator_ids.get(idx) {
                        events.extend(self.consensus.lock().unwrap().mark_validator_absent(vid));
                    }
                }
            }
        }
    }
}

pub fn dispatch_events(
    gossip: &GossipNode,
    peer_rpcs: &[SocketAddr],
    store: &ChainStore,
    events: Vec<ConsensusEvent>,
) {
    for event in events {
        match event {
            ConsensusEvent::Broadcast(msg) => {
                gossip.broadcast_consensus(&msg);
                crate::rpc::relay_consensus_to_peers(peer_rpcs, &msg);
            }
            ConsensusEvent::Finalized { height, block, snapshot } => {
                // Persist before broadcasting: durability of our own finalized
                // head should not depend on peers receiving the gossip.
                persist_finalized(store, &block, &snapshot);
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
