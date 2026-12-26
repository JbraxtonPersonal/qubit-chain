//! Read-only JSON over HTTP, for explorers and other tools that should not
//! have to speak the node's binary RPC. `docs/API.md` is its reference.
//!
//! Every node serves it, on this machine only unless `--api-addr` says
//! otherwise, so a tool can run beside any node and depends on nobody else's.

mod json;

use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread;

use qubit_consensus::engine::ConsensusEngine;
use qubit_core::account::Address;
use qubit_core::registry::{ValidatorKey, ValidatorStatus};
use qubit_core::{Block, SignedTransaction, StateMachine, TxBody};
use qubit_storage::{ChainStore, StorageError};

use crate::http::{answer, Response};
use crate::limits::{ConcurrencyLimit, PerIpLimit};
use json::{object, Json};

const MAX_CONCURRENT: usize = 32;
/// Of those, how many one address may hold.
const MAX_PER_IP: usize = 8;
const DEFAULT_BLOCKS: u64 = 20;
const MAX_BLOCKS: u64 = 50;

/// What a request can be told apart from success by.
enum Failure {
    BadRequest(&'static str),
    NotFound(&'static str),
    Internal(String),
}

impl From<StorageError> for Failure {
    fn from(e: StorageError) -> Self {
        Failure::Internal(e.to_string())
    }
}

#[derive(Clone)]
struct Api {
    consensus: Arc<Mutex<ConsensusEngine>>,
    store: Arc<ChainStore>,
}

/// Serve the API on `addr`. A port that cannot be opened is logged and the node
/// carries on: following the chain does not depend on this.
pub fn spawn(addr: SocketAddr, consensus: Arc<Mutex<ConsensusEngine>>, store: Arc<ChainStore>) {
    match TcpListener::bind(addr) {
        Ok(listener) => {
            tracing::info!(%addr, "json api listening (/v1/status)");
            serve(listener, consensus, store);
        }
        Err(error) => tracing::warn!(%addr, %error, "json api disabled: bind failed"),
    }
}

/// Serve on a listener that is already bound, so tests can pick a free port.
pub fn serve(
    listener: TcpListener,
    consensus: Arc<Mutex<ConsensusEngine>>,
    store: Arc<ChainStore>,
) {
    let api = Api { consensus, store };
    thread::spawn(move || {
        let limit = ConcurrencyLimit::new(MAX_CONCURRENT);
        let per_ip = PerIpLimit::new(MAX_PER_IP);
        for stream in listener.incoming().flatten() {
            let Ok(peer) = stream.peer_addr() else {
                continue;
            };
            let (Some(ip_permit), Some(permit)) =
                (per_ip.try_acquire(peer.ip()), limit.try_acquire())
            else {
                continue;
            };
            let api = api.clone();
            thread::spawn(move || {
                let _permits = (ip_permit, permit);
                if let Err(error) = answer(stream, |target| api.respond(target)) {
                    tracing::debug!(%error, "json api client error");
                }
            });
        }
    });
}

impl Api {
    fn respond(&self, target: &str) -> Response {
        let (code, body) = match self.route(target) {
            Ok(json) => (200, json),
            Err(Failure::BadRequest(why)) => (400, error(why)),
            Err(Failure::NotFound(what)) => (404, error(what)),
            Err(Failure::Internal(why)) => {
                tracing::warn!(error = %why, target, "json api request failed");
                (500, error("internal error"))
            }
        };
        Response {
            code,
            content_type: "application/json",
            body: body.into_string(),
        }
    }

    fn route(&self, target: &str) -> Result<Json, Failure> {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
        match parts.as_slice() {
            ["v1", "status"] => self.status(),
            ["v1", "blocks"] => self.blocks(query),
            ["v1", "blocks", height] => self.block(height),
            ["v1", "validators"] => Ok(self.validators()),
            ["v1", "accounts", address] => self.account(address),
            _ => Err(Failure::NotFound("no such endpoint")),
        }
    }

    fn status(&self) -> Result<Json, Failure> {
        let oldest_block = self.store.history_info()?.oldest_block;
        let engine = self.consensus.lock().unwrap();
        let state = engine.state();
        let height = engine.finalized_height();
        let epoch_blocks = state.staking_params().epoch_blocks;
        let supply = state.total_supply().map(Json::amount);
        let min_bond = state.min_bond().ok().map(Json::amount);
        Ok(object([
            ("chain_id", Json::hex(state.chain_id())),
            ("height", height.into()),
            ("block_hash", Json::hex(&engine.last_finalized_hash())),
            ("oldest_block", oldest_block.into()),
            (
                "protocol_version",
                u64::from(state.protocol_version_at(height + 1)).into(),
            ),
            ("epoch_blocks", epoch_blocks.into()),
            (
                "next_epoch_height",
                ((height / epoch_blocks + 1) * epoch_blocks).into(),
            ),
            ("base_fee", Json::amount(state.base_fee())),
            ("min_bond", min_bond.unwrap_or_else(Json::null)),
            ("total_supply", supply.unwrap_or_else(Json::null)),
        ]))
    }

    /// Newest first, so an explorer's front page is one request.
    fn blocks(&self, query: &str) -> Result<Json, Failure> {
        let mut limit = DEFAULT_BLOCKS;
        let mut newest = self.consensus.lock().unwrap().finalized_height();
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value: u64 = value
                .parse()
                .map_err(|_| Failure::BadRequest("query values must be whole numbers"))?;
            match name {
                "limit" => limit = value.clamp(1, MAX_BLOCKS),
                "before" => newest = newest.min(value.saturating_sub(1)),
                _ => return Err(Failure::BadRequest("known query names: limit, before")),
            }
        }
        let mut blocks = Vec::new();
        for height in (newest.saturating_sub(limit - 1)..=newest).rev() {
            // The oldest blocks are deleted, so a page may end early.
            let Some(block) = self.store.load_block(height)? else {
                break;
            };
            blocks.push(self.block_json(&block));
        }
        Ok(object([("blocks", Json::list(blocks))]))
    }

    fn block(&self, height: &str) -> Result<Json, Failure> {
        let height: u64 = height
            .parse()
            .map_err(|_| Failure::BadRequest("block height must be a whole number"))?;
        match self.store.load_block(height)? {
            Some(block) => Ok(self.block_json(&block)),
            None => Err(Failure::NotFound(
                "no such block here: not produced yet, or older than this node keeps",
            )),
        }
    }

    fn block_json(&self, block: &Block) -> Json {
        let header = &block.header;
        let proposer = {
            let engine = self.consensus.lock().unwrap();
            validator_at(engine.state(), header.height, header.proposer)
        };
        let known = |json: fn(&ValidatorKey) -> Json| proposer.as_ref().map(json);
        object([
            ("height", header.height.into()),
            ("hash", Json::hex(&block.hash())),
            ("parent_hash", Json::hex(&header.prev_hash)),
            ("state_root", Json::hex(&header.state_root)),
            ("proposer_seat", u64::from(header.proposer).into()),
            ("proposer", known(address_json).into()),
            ("proposer_id", known(id_json).into()),
            ("signatures", (block.commit_precommits.len() as u64).into()),
            (
                "transactions",
                Json::list(block.transactions.iter().map(transaction_json)),
            ),
        ])
    }

    fn validators(&self) -> Json {
        let engine = self.consensus.lock().unwrap();
        let state = engine.state();
        let next = engine.finalized_height() + 1;
        let active = state.active_set_at(next);
        let list = state.registry().iter().map(|(key, entry)| {
            let seat = active.and_then(|set| set.members.iter().position(|m| m.key == *key));
            let power = seat.and_then(|seat| Some(active?.members[seat].power));
            let unbonding = entry
                .unbonding
                .iter()
                .fold(0u128, |sum, u| sum.saturating_add(u.amount));
            let status = match entry.status {
                _ if entry.banned => "banned",
                ValidatorStatus::Pending => "pending",
                ValidatorStatus::Active => "active",
                ValidatorStatus::Jailed => "jailed",
            };
            object([
                ("id", id_json(key)),
                ("address", address_json(key)),
                ("status", status.into()),
                ("seat", seat.map(|s| s as u64).into()),
                ("voting_power", Json::amount(power.unwrap_or(0))),
                ("bonded", Json::amount(entry.bonded)),
                ("unbonding", Json::amount(unbonding)),
                ("missed_blocks", u64::from(entry.missed_blocks).into()),
                ("public_key", Json::hex(key)),
            ])
        });
        object([("validators", Json::list(list))])
    }

    fn account(&self, address: &str) -> Result<Json, Failure> {
        let address = Address::from_hex(address)
            .map_err(|_| Failure::BadRequest("an address is 64 hex characters"))?;
        let engine = self.consensus.lock().unwrap();
        // An address nobody has paid yet is a valid address with nothing in it.
        let account = engine
            .state()
            .account(&address)
            .cloned()
            .unwrap_or_default();
        Ok(object([
            ("address", Json::hex(&address.0)),
            ("balance", Json::amount(account.balance)),
            ("nonce", account.nonce.into()),
        ]))
    }
}

fn error(why: &str) -> Json {
    object([("error", why.into())])
}

/// Who held `seat` at `height`. A block records only the seat number, and the
/// node remembers who sat there for the current epoch and the one before.
fn validator_at(state: &StateMachine, height: u64, seat: u8) -> Option<ValidatorKey> {
    if height == 0 {
        return None;
    }
    let set = state.active_set_at(height)?;
    set.members.get(seat as usize).map(|m| m.key)
}

fn address_json(key: &ValidatorKey) -> Json {
    Json::hex(&Address::from_public_key(key).0)
}

/// The short form the node's own logs and metrics use for a validator.
fn id_json(key: &ValidatorKey) -> Json {
    Json::hex(&crate::observe::slashing::short_key(key))
}

fn transaction_json(signed: &SignedTransaction) -> Json {
    let tx = &signed.tx;
    let (kind, to, amount) = match &tx.body {
        TxBody::Transfer { recipient, value } => ("transfer", Some(recipient), Some(*value)),
        TxBody::Bond { amount, .. } => ("bond", None, Some(*amount)),
        TxBody::BeginUnbond { amount } => ("unbond", None, Some(*amount)),
        TxBody::Unjail => ("unjail", None, None),
    };
    object([
        ("hash", Json::hex(&signed.hash())),
        ("type", kind.into()),
        ("from", address_json(&tx.sender)),
        ("to", to.map(|a| Json::hex(&a.0)).into()),
        ("amount", amount.map(Json::amount).into()),
        ("nonce", tx.nonce.into()),
        ("fee_cap", Json::amount(tx.fee_cap)),
        ("tip", Json::amount(tx.tip)),
    ])
}
