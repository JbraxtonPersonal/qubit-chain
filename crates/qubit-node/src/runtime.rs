//! Node event loop: wires gossip, consensus, RPC tx intake, and periodic maintenance.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use qubit_consensus::engine::{ConsensusEngine, ConsensusEvent};
use qubit_core::Checkpoint;
use qubit_crypto::DsaPublicKey;
use qubit_network::{GossipNode, NetworkMessage, NodeId};
use qubit_storage::ChainStore;

use crate::observe::registry::HealthRegistry;
use crate::observe::{self, NodeHealth};
use crate::peer_file::PeerFile;
use crate::persistence::persist_finalized;
use crate::rpc::{OutboundMsg, SyncPeers};

const TICK_INTERVAL: Duration = Duration::from_secs(2);
const LOOP_IDLE: Duration = Duration::from_millis(50);
const REBROADCAST_EVERY: u32 = 4;
const ABSENCE_FAILURE_THRESHOLD: u8 = 3;
/// Emit a full structured health line every N ticks (~every 20s at 2s ticks) so
/// a log-only operator has a continuous heartbeat without noise every tick.
const HEALTH_LOG_EVERY: u32 = 10;

/// While no block is being finalized here, look for one beyond the operator's
/// listed peers every N ticks (~16s): those may be the ones that are gone.
const ASK_EVERYONE_EVERY: u32 = 8;
/// Most discovered peers asked for blocks at once.
const MAX_DISCOVERED_SYNC: usize = 16;

/// How this node catches up, from its command line.
pub struct CatchUp {
    /// RPC addresses of the peers the operator named.
    pub listed: Vec<SocketAddr>,
    /// RPC port minus gossip port. Peers announce only the gossip one.
    pub rpc_offset: u16,
    pub checkpoint: Option<Checkpoint>,
    pub peer_file: PeerFile,
}

pub struct NodeRuntime {
    pub gossip: GossipNode,
    pub consensus: Arc<Mutex<ConsensusEngine>>,
    pub peer_rpcs: Vec<SocketAddr>,
    catch_up: CatchUp,
    /// Durable chain store. The node — not the consensus engine — owns
    /// persistence: finalized blocks and their snapshots are written here.
    /// Shared with the RPC server so GetBlock/GetBlockRange read history from
    /// disk instead of an in-memory full-chain copy.
    store: Arc<ChainStore>,
    /// Shared observability handle (peer counts, sync target, slash tally).
    registry: Arc<HealthRegistry>,
    outbound: Receiver<OutboundMsg>,
    tick_count: std::cell::Cell<u32>,
    /// Consecutive ticks each validator key has gone without a connection.
    /// Keyed by key, not seat: seats are renumbered every epoch.
    peer_connect_failures: std::cell::RefCell<HashMap<[u8; qubit_crypto::DSA_PUBKEY_LEN], u8>>,
}

impl NodeRuntime {
    pub fn new(
        gossip: GossipNode,
        consensus: Arc<Mutex<ConsensusEngine>>,
        catch_up: CatchUp,
        store: Arc<ChainStore>,
        registry: Arc<HealthRegistry>,
        outbound: Receiver<OutboundMsg>,
    ) -> Self {
        Self {
            gossip,
            consensus,
            peer_rpcs: catch_up.listed.clone(),
            catch_up,
            store,
            registry,
            outbound,
            tick_count: std::cell::Cell::new(0),
            peer_connect_failures: std::cell::RefCell::new(HashMap::new()),
        }
    }

    pub fn run(self) {
        let mut last_tick = Instant::now();
        tracing::info!(peer_rpcs = ?self.peer_rpcs, "runtime peer-rpc targets initialized");

        // Catch up blocks missed while offline before joining live consensus.
        let startup_events = self.catch_up(true);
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

    fn catch_up(&self, ask_everyone: bool) -> Vec<ConsensusEvent> {
        let discovered: Vec<SocketAddr> = self
            .gossip
            .known_peers()
            .iter()
            .map(|p| {
                let port = p.addr.port().saturating_add(self.catch_up.rpc_offset);
                SocketAddr::new(p.addr.ip(), port)
            })
            .filter(|rpc| !self.catch_up.listed.contains(rpc))
            .take(MAX_DISCOVERED_SYNC)
            .collect();
        let peers = SyncPeers {
            listed: &self.catch_up.listed,
            discovered: &discovered,
            ask_everyone,
            checkpoint: self.catch_up.checkpoint,
        };
        crate::rpc::sync_from_peers(&self.consensus, peers, &self.store)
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
                    // Only a transaction that is new to us is passed on. The
                    // engine answers a known transaction with `Ok`, so treating
                    // `Ok` as "new" made every node re-broadcast every
                    // transaction forever, and the signature checks for that
                    // traffic kept this loop too busy to persist blocks.
                    let accepted = {
                        let mut engine = self.consensus.lock().unwrap();
                        ingest_new_transaction(&mut engine, tx.clone())
                    };
                    if let Some(events) = accepted {
                        self.gossip.broadcast_transaction(&tx);
                        self.dispatch(events);
                    }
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

        // A chain that never started here is not counted as stalled.
        let stuck = self.registry.is_finalization_stalled()
            || self.consensus.lock().unwrap().finalized_height() == 0;
        let ask_everyone = tick % ASK_EVERYONE_EVERY == 0 && stuck;
        let mut events = self.catch_up(ask_everyone);
        self.catch_up.peer_file.save(&self.gossip.known_peers());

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
        // Who the validators are right now, read fresh: the set changes by epoch.
        let (our_id, keys, participants) = {
            let engine = self.consensus.lock().unwrap();
            (
                engine.validator_id(),
                engine.view_keys(),
                engine.consensus_participants(),
            )
        };
        // Consensus messages are only worth reading from validators of the
        // current and previous epoch. This follows the registry as it changes.
        self.gossip.set_consensus_senders(
            participants
                .iter()
                .map(|key| NodeId::from_public_key(&DsaPublicKey(*key)))
                .collect(),
        );

        let connected_nodes: HashSet<NodeId> =
            self.gossip.connected_peer_ids().into_iter().collect();
        let mut failures = self.peer_connect_failures.borrow_mut();
        // Forget keys that left the set, so the table cannot grow without bound.
        failures.retain(|key, _| keys.contains(key));
        // Counted as usize and converted per seat: a set of 256 has a count
        // that does not fit in a validator id.
        for (seat, key) in keys.iter().enumerate() {
            let vid = seat as u8;
            if vid == our_id {
                continue;
            }
            let node = NodeId::from_public_key(&DsaPublicKey(*key));
            let misses = failures.entry(*key).or_insert(0);
            if connected_nodes.contains(&node) {
                *misses = 0;
                events.extend(self.consensus.lock().unwrap().mark_validator_present(vid));
            } else {
                *misses = misses.saturating_add(1);
                tracing::debug!(
                    validator = vid,
                    connected = false,
                    failures = *misses,
                    threshold = ABSENCE_FAILURE_THRESHOLD,
                    "validator connectivity miss"
                );
                if *misses >= ABSENCE_FAILURE_THRESHOLD {
                    tracing::warn!(
                        validator = vid,
                        failures = *misses,
                        threshold = ABSENCE_FAILURE_THRESHOLD,
                        "validator has no direct connection to this node (monitoring only; its votes still count)"
                    );
                    events.extend(self.consensus.lock().unwrap().mark_validator_absent(vid));
                }
            }
        }
    }
}

/// Add a gossiped transaction to the mempool. Returns its follow-up events only
/// when the transaction was new and valid, so the caller knows whether to relay
/// it. A transaction we already hold is skipped before its signature is checked.
fn ingest_new_transaction(
    engine: &mut ConsensusEngine,
    tx: qubit_core::transaction::SignedTransaction,
) -> Option<Vec<ConsensusEvent>> {
    if engine.has_tx(&tx.hash()) {
        return None;
    }
    engine.ingest_transaction(tx).ok()
}

/// Put every finalized block ahead of the messages produced with it.
///
/// Finalizing a block also starts the next height, so the engine returns the
/// next height's votes before the finalized event. Handled in that order, the
/// node would tell peers how it voted at H+1 while block H was still unsaved,
/// and a crash in that gap leaves disk behind what peers have seen from us.
fn finalized_first(events: Vec<ConsensusEvent>) -> Vec<ConsensusEvent> {
    let (finalized, rest): (Vec<_>, Vec<_>) = events
        .into_iter()
        .partition(|event| matches!(event, ConsensusEvent::Finalized { .. }));
    finalized.into_iter().chain(rest).collect()
}

pub fn dispatch_events(
    gossip: &GossipNode,
    peer_rpcs: &[SocketAddr],
    store: &ChainStore,
    registry: &HealthRegistry,
    events: Vec<ConsensusEvent>,
) {
    for event in finalized_first(events) {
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
                if let Err(e) = persist_finalized(store, &block, &snapshot) {
                    crate::persistence::halt_after_storage_failure(&e);
                }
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

/// Find the slashes in a finalized block, tally them and log each. Evidence in
/// a finalized block that the registry does not show as punished is logged at
/// WARN: it means this layer and the slashing rules disagree.
fn record_slashing(
    registry: &HealthRegistry,
    height: u64,
    block: &qubit_core::block::Block,
    snapshot: &qubit_core::snapshot::ChainSnapshot,
) {
    let signers: Vec<_> = block.evidence.iter().map(|e| e.signer).collect();
    let staking =
        snapshot.state.protocol.version_at(height) >= qubit_core::protocol::STAKING_VERSION;
    let events = crate::observe::slashing::events_in_block(
        height,
        &signers,
        staking.then_some(&snapshot.state.registry),
        snapshot.state.staking.equivocation_slash_bps,
    );
    for e in registry.record_finalized(height, events) {
        let who = crate::observe::slashing::short_hex(&e.validator);
        if e.consistent {
            tracing::warn!(
                validator = %who,
                height = e.height,
                slash_bps = e.slash_bps,
                remaining = e.remaining,
                "validator slashed for equivocation"
            );
        } else {
            tracing::warn!(
                validator = %who,
                height = e.height,
                "SLASH MISMATCH: a finalized block carries evidence but the registry does not show the key banned (possible bug)"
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

#[cfg(test)]
mod tests {
    use super::*;
    use qubit_consensus::engine::ConsensusEngine;
    use qubit_core::dev_genesis;

    fn finalized_event() -> ConsensusEvent {
        let (state, genesis) = dev_genesis();
        let engine = ConsensusEngine::with_dev_genesis(0, state, &genesis);
        ConsensusEvent::Finalized {
            height: 1,
            block: genesis,
            snapshot: engine.chain_snapshot(),
        }
    }

    fn transfer(nonce: u64) -> qubit_core::transaction::SignedTransaction {
        use qubit_core::account::Address;
        use qubit_core::transaction::{SignedTransaction, Transaction};
        let sender = qubit_core::dev_keypair(0);
        let body = Transaction::transfer(
            sender.public.0,
            Address::from_public_key(&qubit_core::dev_keypair(1).public.0),
            1,
            nonce,
        );
        let signature = sender.sign(&body.signing_bytes(&qubit_core::dev_chain_id()));
        SignedTransaction {
            tx: body,
            signature: signature.0,
        }
    }

    fn engine() -> ConsensusEngine {
        let (state, genesis) = dev_genesis();
        ConsensusEngine::with_dev_genesis(0, state, &genesis)
    }

    #[test]
    fn a_new_transaction_is_accepted_once_and_a_repeat_is_not_relayed() {
        let mut engine = engine();
        let tx = transfer(0);
        assert!(ingest_new_transaction(&mut engine, tx.clone()).is_some());
        assert!(
            ingest_new_transaction(&mut engine, tx).is_none(),
            "a known transaction must not be relayed again"
        );
    }

    #[test]
    fn an_invalid_transaction_is_not_relayed() {
        let mut engine = engine();
        assert!(ingest_new_transaction(&mut engine, transfer(99)).is_none());
    }

    fn label(event: &ConsensusEvent) -> &'static str {
        match event {
            ConsensusEvent::Finalized { .. } => "finalized",
            ConsensusEvent::EnterRound { .. } => "round",
            ConsensusEvent::Broadcast(_) => "broadcast",
        }
    }

    #[test]
    fn finalized_blocks_are_handled_before_the_next_height_messages() {
        // The engine returns the next height's events first, finalized last.
        let events = vec![
            ConsensusEvent::EnterRound {
                height: 2,
                round: 0,
            },
            finalized_event(),
        ];
        let order: Vec<_> = finalized_first(events).iter().map(label).collect();
        assert_eq!(order, vec!["finalized", "round"]);
    }

    #[test]
    fn events_without_a_finalized_block_keep_their_order() {
        let events = vec![
            ConsensusEvent::EnterRound {
                height: 2,
                round: 0,
            },
            ConsensusEvent::EnterRound {
                height: 2,
                round: 1,
            },
        ];
        let kept = finalized_first(events);
        assert_eq!(kept.len(), 2);
        assert!(matches!(
            kept[1],
            ConsensusEvent::EnterRound { round: 1, .. }
        ));
    }
}
