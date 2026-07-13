# Validator-0 OOM crash loop (full finalized chain in RAM)

**Date:** 2026-07-12  
**Symptom:** `qubit-validator-0` systemd crash-loop — kernel OOM-kill (~every
25–40s after start), anon-rss ≈ **1.75 GiB** every time, no panic / little
application log. Cluster tip ≈ **height 98 000**. Another validator logged
`HALTED` around the same time (`active_validators` below `min_active_floor`).

---

## 1. What was diagnosed first

| Check | Finding |
|-------|---------|
| Sync gap / unbounded `GetBlockRange` | **Not the crash-loop cause.** Server clamps to **64** blocks (`MAX_BLOCKS_PER_RANGE`); client asks for 64 (`FETCH_BATCH`). One peer drained at a time; no aggregate multi-peer in-flight batch buffer. |
| Catch-up from far behind | Would log `sync started` / height progress if it got that far. Crash timing (25–40s from start, same RSS ceiling every restart) fits **startup materialization**, not a slow sync leak. |
| Startup path | **Smoking gun:** `bootstrap_engine` called `ChainStore::load_chain(height)` and stuffed the result into `ConsensusEngine::finalized_chain`. Live finalization also `push`ed every block into that `Vec` forever. |

HALTED on a peer is consistent with validator-0 disappearing (connectivity /
absence / downtime pressure), not with a separate sync bug.

---

## 2. Root cause (with numbers)

Each finalized block carries a **commit certificate** of 3–4 ML-DSA-65
precommits (`DSA_SIG_LEN = 3309` bytes each). Empty-ish blocks therefore encode
to roughly:

| Precommits | Encoded size | Extrapolated at h=98 000 |
|------------|--------------|---------------------------|
| 3 | ≈ 10.2 KiB | ≈ **949 MiB** encoded |
| 4 | ≈ 13.2 KiB | ≈ **1263 MiB** encoded |

Measured RSS ramp (`cargo test -p qubit-node --test oom_chain_memory_diag measure_finalized_chain_rss_ramp -- --ignored --nocapture`, height 3000, debug):

- 3 precommits → ~9.5 KiB RSS/block → **~892 MiB** at h=98 000  
- 4 precommits → ~13.6 KiB RSS/block → **~1275 MiB** at h=98 000  

During `load_chain`, redb pages + decoded `Vec<Block>` peak together — that
matches the observed **~1.75 GiB** kill ceiling. Pattern is a **linear ramp**
(unbounded retention), not a single corrupt-length spike.

Allocation site:

1. `crates/qubit-node/src/bootstrap.rs` — `store.load_chain(height)`  
2. `ConsensusEngine::from_snapshot(..., chain, ...)` — assigns `finalized_chain`  
3. `finalize.rs` — `finalized_chain.push(block.clone())` on every commit  

RPC `GetBlock` / `GetBlockRange` previously cloned out of that in-memory vec.

---

## 3. Fix

- Engine keeps **tip only** (`finalized_height` + `last_finalized_hash` + state).
  No `finalized_chain`.
- Resume loads **snapshot + tip integrity check** (`load_block(height)` hash
  match). Does **not** call `load_chain`.
- `GetBlock` / `GetBlockRange` read from `Arc<ChainStore>` (still capped at 64).
- `load_chain` remains for diagnostics/tests only; documented as unsafe for
  production startup.

This is **not** raising the systemd memory limit or adding swap.

---

## 4. Verification

| Check | Result |
|-------|--------|
| Old-path RSS ramp | Linear; extrapolates to ~0.9–1.3 GiB+ at h=98k (see diag above) |
| Fixed-path diag | `measure_store_backed_resume_rss_flat` — tip-only resume + 64-block store range; RSS delta gated &lt; 64 MiB at height 2000 |
| Unit / integration | Consensus + node tests after removing in-memory chain; catch-up still verifies per block and persists via store |

**Deploy expectation:** rebuild binary, restart validator-0 against its existing
redb (near tip or behind). Process must stay under prior OOM ceiling, log
`resuming from durable state` at its local height, then either join live
consensus or `sync started` → advance to network tip without dying.

---

## 5. Out of scope / residual

- Documents PDF regeneration unrelated.
- Sybil / Option B networking unchanged.
- `load_chain` still exists for offline diagnostics — do not wire back into
  bootstrap.
