//! Node event loop: wires gossip, consensus, RPC tx intake, and periodic maintenance.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use qubit_consensus::engine::{ConsensusEngine, ConsensusEvent};
use qubit_core::VALIDATOR_COUNT;
use qubit_network::{GossipNode, NetworkMessage, NodeId};
use qubit_storage::ChainStore;

use crate::observe::registry::HealthRegistry;
use crate::observe::{self, NodeHealth};
use crate::persistence::persist_finalized;
use crate::rpc::OutboundMsg;

const TICK_INTERVAL: Duration = Duration::from_secs(2);
const LOOP_IDLE: Duration = Duration::from_millis(50);
const REBROADCAST_EVERY: u32 = 4;
const ABSENCE_FAILURE_THRESHOLD: u8 = 3;
/// Emit a full structured health line every N ticks (~every 20s at 2s ticks) so
/// a log-only operator has a continuous heartbeat without noise every tick.
const HEALTH_LOG_EVERY: u32 = 10;

pub struct NodeRuntime {
    pub gossip: GossipNode,
    pub consensus: Arc<Mutex<ConsensusEngine>>,
    pub peer_rpcs: Vec<SocketAddr>,
    /// Durable chain store. The node — not the consensus engine — owns
    /// persistence: finalized blocks and their snapshots are written here.
    /// Shared with the RPC server so GetBlock/GetBlockRange read history from
    /// disk instead of an in-memory full-chain copy.
    store: Arc<ChainStore>,
    /// Shared observability handle (peer counts, sync target, slash tally).
    registry: Arc<HealthRegistry>,
    outbound: Receiver<OutboundMsg>,
    tick_count: std::cell::Cell<u32>,
    peer_connect_failures: std::cell::RefCell<[u8; VALIDATOR_COUNT]>,
    /// Network identity of each validator, by validator id. Gossip knows peers
    /// by node id; consensus knows them by validator id; this is the bridge.
    validator_nodes: [NodeId; VALIDATOR_COUNT],
}

impl NodeRuntime {
    pub fn new(
        gossip: GossipNode,
        consensus: Arc<Mutex<ConsensusEngine>>,
        peer_rpcs: Vec<SocketAddr>,
        store: Arc<ChainStore>,
        registry: Arc<HealthRegistry>,
        outbound: Receiver<OutboundMsg>,
        validator_nodes: [NodeId; VALIDATOR_COUNT],
    ) -> Self {
        Self {
            gossip,
            consensus,
            peer_rpcs: peer_rpcs.clone(),
            store,
            registry,
            outbound,
            tick_count: std::cell::Cell::new(0),
            peer_connect_failures: std::cell::RefCell::new([0; VALIDATOR_COUNT]),
            validator_nodes,
        }
    }

    pub fn run(self) {
        let mut last_tick = Instant::now();
        tracing::info!(peer_rpcs = ?self.peer_rpcs, "runtime peer-rpc targets initialized");

        // Catch up blocks missed while offline before joining live consensus.
        let startup_events =
            crate::rpc::sync_from_peer_rpcs(&self.consensus, &self.peer_rpcs, &self.store);
        dispatch_events(
            &self.gossip,
            &self.peer_rpcs,
            &self.store,
            &self.registry,
            startup_events,
        );

        let start_events = {
            let mut engine = self.consensus.lock().unwrap();
            let next = engine.finalized_height() + 1;
            engine.start_height(next)
        };
        dispatch_events(
            &self.gossip,
            &self.peer_rpcs,
            &self.store,
            &self.registry,
            start_events,
        );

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
                    self.dispatch(events);
                    self.gossip.broadcast_transaction(&tx);
                }
                OutboundMsg::IngestEvents(events) => {
                    self.dispatch(events);
                }
            }
        }
    }

    /// Dispatch helper binding the runtime's shared context.
    fn dispatch(&self, events: Vec<ConsensusEvent>) {
        dispatch_events(
            &self.gossip,
            &self.peer_rpcs,
            &self.store,
            &self.registry,
            events,
        );
    }

    fn drain_gossip(&self) {
        while let Some(msg) = self.gossip.try_recv() {
            match msg {
                NetworkMessage::Consensus(cm) => {
                    match &cm {
                        qubit_consensus::message::ConsensusMessage::Proposal(p) => tracing::debug!(
                            height = p.height,
                            round = p.round,
                            proposer = p.proposer,
                            "consensus msg recv: proposal"
                        ),
                        qubit_consensus::message::ConsensusMessage::Vote(v) => tracing::debug!(
                            height = v.vote.height,
                            round = v.vote.round,
                            validator = v.vote.validator,
                            vote_type = ?v.vote.vote_type,
                            "consensus msg recv: vote"
                        ),
                    }
                    let mut engine = self.consensus.lock().unwrap();
                    let events = engine.handle_message(cm);
                    drop(engine);
                    self.dispatch(events);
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
                    self.dispatch(events);
                }
                NetworkMessage::Finalized(block) => {
                    let mut engine = self.consensus.lock().unwrap();
                    let events = engine.try_apply_gossip_finalized(block);
                    drop(engine);
                    self.dispatch(events);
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

        self.dispatch(events);
        self.publish_observability(tick);
    }

    /// Refresh the shared observability registry (peer connectivity, sync target)
    /// and emit a periodic structured health heartbeat. The registry is the sole
    /// source the RPC/metrics/log surfaces read, so they stay in agreement.
    fn publish_observability(&self, tick: u32) {
        self.registry.set_peer_counts(
            self.gossip.connected_peer_count(),
            self.gossip.known_peer_count(),
        );
        self.registry
            .set_peer_max_height(crate::rpc::max_peer_finalized_height(&self.peer_rpcs));

        if tick % HEALTH_LOG_EVERY == 0 {
            let h: NodeHealth = observe::snapshot(&self.consensus, &self.registry);
            observe::logging::log_health_snapshot(&h);
        }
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

    /// Mark validators absent/present from encrypted gossip connectivity, not RPC.
    ///
    /// Consensus messages travel on gossip; tying validator presence to RPC
    /// reachability can false-halt consensus when gossip is healthy but peer RPC
    /// addresses are wrong/unreachable (e.g. real deployments with heterogeneous
    /// rpc/listen port mappings).
    ///
    /// This aligns with the deployment security model in `deploy/scripts/setup-firewall.sh`:
    /// validator-to-validator gossip is allowed, while RPC/metrics are admin-only.
    /// Validators must not depend on peer-RPC reachability for consensus liveness.
    fn probe_absent_peers(&self, events: &mut Vec<ConsensusEvent>) {
        let our_id = self.consensus.lock().unwrap().validator_id();
        let connected_nodes: HashSet<NodeId> =
            self.gossip.connected_peer_ids().into_iter().collect();
        let connected: HashSet<u8> = (0..VALIDATOR_COUNT as u8)
            .filter(|&v| connected_nodes.contains(&self.validator_nodes[v as usize]))
            .collect();
        let mut failures = self.peer_connect_failures.borrow_mut();
        for vid in (0..VALIDATOR_COUNT as u8).filter(|&id| id != our_id) {
            if connected.contains(&vid) {
                failures[vid as usize] = 0;
                events.extend(self.consensus.lock().unwrap().mark_validator_present(vid));
            } else {
                failures[vid as usize] = failures[vid as usize].saturating_add(1);
                tracing::debug!(
                    validator = vid,
                    connected = false,
                    failures = failures[vid as usize],
                    threshold = ABSENCE_FAILURE_THRESHOLD,
                    connected_peer_ids = ?connected,
                    "validator connectivity miss"
                );
                if failures[vid as usize] >= ABSENCE_FAILURE_THRESHOLD {
                    tracing::warn!(
                        validator = vid,
                        failures = failures[vid as usize],
                        threshold = ABSENCE_FAILURE_THRESHOLD,
                        "marking validator absent due to gossip disconnection"
                    );
                    events.extend(self.consensus.lock().unwrap().mark_validator_absent(vid));
                }
            }
        }
    }
}

pub fn dispatch_events(
    gossip: &GossipNode,
    peer_rpcs: &[SocketAddr],
    store: &ChainStore,
    registry: &HealthRegistry,
    events: Vec<ConsensusEvent>,
) {
    for event in events {
        match event {
            ConsensusEvent::Broadcast(msg) => {
                match &msg {
                    qubit_consensus::message::ConsensusMessage::Proposal(p) => tracing::debug!(
                        height = p.height,
                        round = p.round,
                        proposer = p.proposer,
                        "consensus msg send: proposal"
                    ),
                    qubit_consensus::message::ConsensusMessage::Vote(v) => tracing::debug!(
                        height = v.vote.height,
                        round = v.vote.round,
                        validator = v.vote.validator,
                        vote_type = ?v.vote.vote_type,
                        "consensus msg send: vote"
                    ),
                }
                gossip.broadcast_consensus(&msg);
                crate::rpc::relay_consensus_to_peers(peer_rpcs, &msg);
            }
            ConsensusEvent::Finalized {
                height,
                block,
                snapshot,
            } => {
                // Persist before broadcasting: durability of our own finalized
                // head should not depend on peers receiving the gossip.
                persist_finalized(store, &block, &snapshot);
                tracing::info!(
                    height,
                    hash = %hex4(&block.hash()),
                    txs = block.transactions.len(),
                    "block finalized"
                );
                record_slashing(registry, height, &block, &snapshot);
                gossip.broadcast_finalized(&block);
            }
            ConsensusEvent::EnterRound { height, round } => {
                tracing::debug!(height, round, "entered round");
            }
        }
    }
}

/// Feed a finalized block to the slash watcher and log any inferred events. A
/// two-signal disagreement (evidence vs. magnitude) is logged at WARN because it
/// indicates a real inconsistency between this layer and the slashing rules.
fn record_slashing(
    registry: &HealthRegistry,
    height: u64,
    block: &qubit_core::block::Block,
    snapshot: &qubit_core::snapshot::ChainSnapshot,
) {
    let evidence_validators: Vec<u8> = block.evidence.iter().map(|e| e.validator()).collect();
    let events = registry.record_finalized(
        height,
        &evidence_validators,
        &snapshot.state.validator_bonds,
    );
    for e in events {
        if e.consistent {
            tracing::warn!(
                validator = e.validator,
                reason = e.reason.as_str(),
                height = e.height,
                prev_bond = e.prev_bond,
                new_bond = e.new_bond,
                "validator slashed"
            );
        } else {
            tracing::warn!(
                validator = e.validator,
                evidence_reason = e.evidence_reason.as_str(),
                magnitude_reason = e.magnitude_reason.as_str(),
                drop_bps = e.drop_bps,
                height = e.height,
                "SLASH INFERENCE MISMATCH: evidence and magnitude signals disagree (possible bug)"
            );
        }
    }
}

/// First 4 bytes of a 32-byte hash/root as hex, for compact log fields.
fn hex4(bytes: &[u8; 32]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    )
}
