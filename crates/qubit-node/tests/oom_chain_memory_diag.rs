//! Diagnostic: measure RSS growth from keeping the full finalized chain in RAM.
//!
//! Reproduces the allocation pattern behind the validator-0 OOM crash loop:
//! old `bootstrap` → `ChainStore::load_chain(height)` → engine `finalized_chain`.
//!
//! Run:
//!   cargo test -p qubit-node --test oom_chain_memory_diag -- --nocapture --ignored
//!
//! Optional: OOM_DIAG_HEIGHT=20000 (default 5000; use larger only with enough RAM).

use std::time::Instant;

use qubit_core::block::{Block, BlockHeader};
use qubit_core::codec::Encode;
use qubit_core::consensus_vote::{SignedVote, Vote, VoteType};
use qubit_core::snapshot::ChainSnapshot;
use qubit_core::{dev_genesis, StateMachine, ValidatorSetKeys};
use qubit_crypto::DSA_SIG_LEN;
use qubit_storage::ChainStore;

fn typical_finalized_block(height: u64, prev: [u8; 32], n_precommits: usize) -> Block {
    let header = BlockHeader {
        protocol_version: 1,
        height,
        prev_hash: prev,
        state_root: [0x11; 32],
        proposer: (height % 4) as u8,
        timestamp: height,
    };
    let proposal_hash = {
        let b = Block {
            header: header.clone(),
            transactions: Vec::new(),
            evidence: Vec::new(),
            last_commit_precommits: Vec::new(),
            commit_participants: Default::default(),
            commit_precommits: Vec::new(),
        };
        b.proposal_hash()
    };
    let mut commit_precommits = Vec::with_capacity(n_precommits);
    let mut mask = qubit_core::ValidatorBitmap::empty(4);
    for v in 0..n_precommits {
        let vote = Vote {
            vote_type: VoteType::Precommit,
            height,
            round: 0,
            block_hash: proposal_hash,
            validator: v as u8,
        };
        commit_precommits.push(SignedVote {
            vote,
            signature: [0xAB; DSA_SIG_LEN],
        });
        mask.set(v as usize);
    }
    Block {
        header,
        transactions: Vec::new(),
        evidence: Vec::new(),
        last_commit_precommits: Vec::new(),
        commit_participants: mask,
        commit_precommits,
    }
}

#[cfg(windows)]
fn process_working_set_bytes() -> Option<u64> {
    use std::mem::MaybeUninit;
    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
    }
    #[link(name = "psapi")]
    extern "system" {
        fn GetProcessMemoryInfo(
            process: *mut std::ffi::c_void,
            ppsmem_counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }
    unsafe {
        let mut pmc = MaybeUninit::<ProcessMemoryCounters>::zeroed();
        let ptr = pmc.as_mut_ptr();
        (*ptr).cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
        if GetProcessMemoryInfo(GetCurrentProcess(), ptr, (*ptr).cb) == 0 {
            return None;
        }
        Some(pmc.assume_init().working_set_size as u64)
    }
}

#[cfg(target_os = "linux")]
fn process_working_set_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

#[cfg(not(any(windows, target_os = "linux")))]
fn process_working_set_bytes() -> Option<u64> {
    None
}

fn fmt_mib(bytes: u64) -> String {
    format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
}

/// Sample RSS while materializing a full in-memory chain the way *old* bootstrap did.
#[test]
#[ignore]
fn measure_finalized_chain_rss_ramp() {
    let target: u64 = std::env::var("OOM_DIAG_HEIGHT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5_000);

    for n_precommits in [3usize, 4] {
        eprintln!("\n=== OLD PATH n_precommits={n_precommits} target_height={target} ===");
        let sample = typical_finalized_block(1, [0u8; 32], n_precommits);
        let mut enc = Vec::new();
        sample.encode(&mut enc);
        let encoded = enc.len();
        let sig_bytes = n_precommits * DSA_SIG_LEN;
        eprintln!(
            "per-block encoded={} B (~{:.1} KiB); sig payload alone={} B",
            encoded,
            encoded as f64 / 1024.0,
            sig_bytes
        );
        eprintln!(
            "extrapolate to height 98000: encoded ≈ {}, sigs ≈ {}",
            fmt_mib(encoded as u64 * 98_000),
            fmt_mib(sig_bytes as u64 * 98_000)
        );

        let baseline = process_working_set_bytes().unwrap_or(0);
        eprintln!("baseline RSS {}", fmt_mib(baseline));

        let mut chain: Vec<Block> = Vec::with_capacity(target as usize + 1);
        let mut prev = [0u8; 32];
        let t0 = Instant::now();
        let sample_every = (target / 10).max(1);

        for h in 0..=target {
            let block = typical_finalized_block(h, prev, n_precommits);
            prev = block.hash();
            chain.push(block);

            if h % sample_every == 0 || h == target {
                let rss = process_working_set_bytes().unwrap_or(0);
                let delta = rss.saturating_sub(baseline);
                eprintln!(
                    "  h={h:>6} chain_len={} RSS={} (+{}) elapsed={:.1}s",
                    chain.len(),
                    fmt_mib(rss),
                    fmt_mib(delta),
                    t0.elapsed().as_secs_f64()
                );
            }
        }

        assert_eq!(chain.len() as u64, target + 1);
        let final_rss = process_working_set_bytes().unwrap_or(0);
        let per_block = final_rss.saturating_sub(baseline) as f64 / (target as f64 + 1.0);
        eprintln!(
            "implied ~{per_block:.0} B RSS / block; at h=98000 ≈ {}",
            fmt_mib((per_block * 98_000.0) as u64)
        );
        drop(chain);
    }
}

/// Fixed path: persist many blocks to redb, resume from snapshot+tip only,
/// serve history via `load_block` — RSS must stay near-constant vs height.
#[test]
#[ignore]
fn measure_store_backed_resume_rss_flat() {
    let target: u64 = std::env::var("OOM_DIAG_HEIGHT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2_000);

    let dir = std::env::temp_dir().join(format!(
        "qubit-oom-store-{}-{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("v0.redb");

    let (state, genesis) = dev_genesis();
    let set = ValidatorSetKeys::dev_derived();
    let store = ChainStore::open(&db_path).unwrap();
    let snap0 = ChainSnapshot::new(
        0,
        genesis.hash(),
        state.export_snapshot(),
        Vec::new(),
        Vec::new(),
    );
    store.commit_genesis(&genesis, &snap0, &set).unwrap();

    let mut prev = genesis.hash();
    let sm = StateMachine::from_snapshot(set.clone(), state.export_snapshot()).unwrap();
    for h in 1..=target {
        let block = typical_finalized_block(h, prev, 3);
        prev = block.hash();
        let snap = ChainSnapshot::new(h, prev, sm.export_snapshot(), Vec::new(), Vec::new());
        store.commit_block(&block, &snap).unwrap();
        if h % (target / 5).max(1) == 0 {
            eprintln!("  committed height {h}");
        }
    }

    let baseline = process_working_set_bytes().unwrap_or(0);
    eprintln!(
        "\n=== FIXED PATH: tip-only resume at height {target}; baseline RSS {} ===",
        fmt_mib(baseline)
    );

    let snapshot = store.load_snapshot().unwrap().unwrap();
    assert_eq!(snapshot.finalized_height, target);
    let tip = store.load_block(target).unwrap().unwrap();
    assert_eq!(tip.hash(), snapshot.last_finalized_hash);

    let engine = qubit_consensus::engine::ConsensusEngine::from_snapshot(
        0,
        snapshot,
        qubit_core::validator_keys::dev_validator_keypair(0),
        set,
    )
    .unwrap();
    assert_eq!(engine.finalized_height(), target);

    let after = process_working_set_bytes().unwrap_or(0);
    eprintln!(
        "after tip-only resume: RSS {} (delta {})",
        fmt_mib(after),
        fmt_mib(after.saturating_sub(baseline))
    );

    let mut batch = Vec::new();
    let start = target.saturating_sub(63);
    for h in start..=target {
        batch.push(store.load_block(h).unwrap().unwrap());
    }
    assert_eq!(batch.len(), (target - start + 1) as usize);
    let after_batch = process_working_set_bytes().unwrap_or(0);
    eprintln!(
        "after serving {}-block range from store: RSS {} (delta from baseline {})",
        batch.len(),
        fmt_mib(after_batch),
        fmt_mib(after_batch.saturating_sub(baseline))
    );

    let delta = after_batch.saturating_sub(baseline);
    assert!(
        delta < 64 * 1024 * 1024,
        "fixed path RSS grew too much: {}",
        fmt_mib(delta)
    );

    drop(engine);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
