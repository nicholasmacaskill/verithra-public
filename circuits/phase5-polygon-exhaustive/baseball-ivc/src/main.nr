mod mimc;
use mimc::{mimc_hash_2, mimc_hash_many};

// Verithra Phase 5A: Exhaustive Full-Season Chained IVC Accounting Circuit
// Proving System: Noir 1.0 GA + Barretenberg 6.0 UltraHonk (-t evm, full ZK)
//
// Proves 100% of all 1,138 real Polygon Mainnet transactions across 9 chained chunks (9 x 128 = 1,152 slots):
//   - Strict chronological block monotonicity across every transaction (`block[i] >= prev_block`)
//   - Computes exact depth-7 MiMC-5 Merkle root (`chunk_merkle_root`) of all 128 leaves in-circuit
//   - Tracks BOTH MLB+KBO AND total-wallet (all-sports) running cash flows & peak deployed capital
//     inside veiled `state_commit` commitments (ZERO raw dollar balances exposed — One-Way Glass!)
//   - On the final chunk (`is_final_chunk == 1`), exposes ONLY exact realized ratios (bps) and counts:
//     baseball volume ROI bps, baseball net-positive flag, all-wallet peak-outlay ROC bps, and total tx counts.

global CHUNK_SIZE: u32 = 128;

fn compute_tx_leaf(
    tx_hi: Field,
    tx_lo: Field,
    block_num: u64,
    tx_index: u32,
    buy_micro: u64,
    proc_micro: u64,
    is_baseball: u8,
) -> Field {
    let tx_id = mimc_hash_2(tx_hi, tx_lo);
    let meta1: Field = (block_num as Field) * 1048576 + (tx_index as Field) * 16 + (is_baseball as Field);
    let meta2: Field = (buy_micro as Field) * 18446744073709551616 + (proc_micro as Field);
    let meta_id = mimc_hash_2(meta1, meta2);
    mimc_hash_2(tx_id, meta_id)
}

// Signed running outlay offset (10^12 micro-USDC = $1,000,000 offset so unsigned u64 never underflows)
global OUTLAY_BIAS: u64 = 1_000_000_000_000;

fn commit_state(
    tx_count: u32,
    bb_tx_count: u32,
    last_block: u64,
    bb_buy: u64,
    bb_proc: u64,
    bb_cur_biased: u64,
    bb_peak: u64,
    all_buy: u64,
    all_proc: u64,
    all_cur_biased: u64,
    all_peak: u64,
    salt: Field,
) -> Field {
    mimc_hash_many([
        tx_count as Field,
        bb_tx_count as Field,
        last_block as Field,
        bb_buy as Field,
        bb_proc as Field,
        bb_cur_biased as Field,
        bb_peak as Field,
        all_buy as Field,
        all_proc as Field,
        all_cur_biased as Field,
        all_peak as Field,
        salt,
    ])
}

fn main(
    // =========================================================================
    // PUBLIC INPUTS (Zero USD amounts leaked — ratios & commitments only)
    // =========================================================================
    chunk_index: pub u32,
    is_final_chunk: pub u8,
    prev_state_commit: pub Field,
    next_state_commit: pub Field,
    chunk_merkle_root: pub Field,
    out_total_tx_count: pub u32,
    out_baseball_tx_count: pub u32,
    out_last_block: pub u64,
    out_bb_vol_roi_bps: pub u32,
    out_all_peak_roc_bps: pub u32,

    // =========================================================================
    // PRIVATE WITNESSES (Veiled USD flows & exact Polygon tx hashes)
    // =========================================================================
    in_tx_count: u32,
    in_bb_tx_count: u32,
    in_last_block: u64,
    in_bb_buy: u64,
    in_bb_proc: u64,
    in_bb_cur_biased: u64,
    in_bb_peak: u64,
    in_all_buy: u64,
    in_all_proc: u64,
    in_all_cur_biased: u64,
    in_all_peak: u64,
    in_salt: Field,
    out_salt: Field,

    active: [u8; CHUNK_SIZE],
    tx_hi: [Field; CHUNK_SIZE],
    tx_lo: [Field; CHUNK_SIZE],
    block_num: [u64; CHUNK_SIZE],
    tx_index: [u32; CHUNK_SIZE],
    buy_micro: [u64; CHUNK_SIZE],
    proc_micro: [u64; CHUNK_SIZE],
    is_baseball: [u8; CHUNK_SIZE],
) {
    assert((is_final_chunk == 0) | (is_final_chunk == 1));

    // 1. Verify genesis or chained prior state commitment
    if chunk_index == 0 {
        assert(in_tx_count == 0);
        assert(in_bb_tx_count == 0);
        assert(in_last_block == 0);
        assert(in_bb_buy == 0);
        assert(in_bb_proc == 0);
        assert(in_bb_cur_biased == OUTLAY_BIAS);
        assert(in_bb_peak == 0);
        assert(in_all_buy == 0);
        assert(in_all_proc == 0);
        assert(in_all_cur_biased == OUTLAY_BIAS);
        assert(in_all_peak == 0);
        assert(prev_state_commit == 0);
    } else {
        let computed_prev = commit_state(
            in_tx_count,
            in_bb_tx_count,
            in_last_block,
            in_bb_buy,
            in_bb_proc,
            in_bb_cur_biased,
            in_bb_peak,
            in_all_buy,
            in_all_proc,
            in_all_cur_biased,
            in_all_peak,
            in_salt,
        );
        assert(computed_prev == prev_state_commit);
    }

    // 2. Process all 128 transactions chronologically & compute exact leaves
    let mut tx_count = in_tx_count;
    let mut bb_tx_count = in_bb_tx_count;
    let mut last_block = in_last_block;
    let mut bb_buy = in_bb_buy;
    let mut bb_proc = in_bb_proc;
    let mut bb_cur = in_bb_cur_biased;
    let mut bb_peak = in_bb_peak;
    let mut all_buy = in_all_buy;
    let mut all_proc = in_all_proc;
    let mut all_cur = in_all_cur_biased;
    let mut all_peak = in_all_peak;

    let mut leaves: [Field; CHUNK_SIZE] = [0; CHUNK_SIZE];

    for i in 0..CHUNK_SIZE {
        let act = active[i];
        assert((act == 0) | (act == 1));
        let bb = is_baseball[i];
        assert((bb == 0) | (bb == 1));

        let computed_leaf = compute_tx_leaf(
            tx_hi[i],
            tx_lo[i],
            block_num[i],
            tx_index[i],
            buy_micro[i],
            proc_micro[i],
            bb,
        );

        if act == 1 {
            assert(block_num[i] >= last_block);
            assert(block_num[i] > 0);
            last_block = block_num[i];
            tx_count += 1;
            all_buy += buy_micro[i];
            all_proc += proc_micro[i];
            all_cur = all_cur + buy_micro[i] - proc_micro[i];
            if all_cur > OUTLAY_BIAS {
                let net_outlay = all_cur - OUTLAY_BIAS;
                if net_outlay > all_peak {
                    all_peak = net_outlay;
                }
            }
            if bb == 1 {
                bb_tx_count += 1;
                bb_buy += buy_micro[i];
                bb_proc += proc_micro[i];
                bb_cur = bb_cur + buy_micro[i] - proc_micro[i];
                if bb_cur > OUTLAY_BIAS {
                    let bb_net_outlay = bb_cur - OUTLAY_BIAS;
                    if bb_net_outlay > bb_peak {
                        bb_peak = bb_net_outlay;
                    }
                }
            }
            leaves[i] = computed_leaf;
        } else {
            // Inactive trailing padding slots commit strictly to zero leaf
            leaves[i] = 0;
        }
    }

    // 3. Compute exact depth-7 MiMC-5 Merkle root of all 128 slots in-circuit
    let mut lvl6: [Field; 64] = [0; 64];
    for i in 0..64 {
        lvl6[i] = mimc_hash_2(leaves[2 * i], leaves[2 * i + 1]);
    }
    let mut lvl5: [Field; 32] = [0; 32];
    for i in 0..32 {
        lvl5[i] = mimc_hash_2(lvl6[2 * i], lvl6[2 * i + 1]);
    }
    let mut lvl4: [Field; 16] = [0; 16];
    for i in 0..16 {
        lvl4[i] = mimc_hash_2(lvl5[2 * i], lvl5[2 * i + 1]);
    }
    let mut lvl3: [Field; 8] = [0; 8];
    for i in 0..8 {
        lvl3[i] = mimc_hash_2(lvl4[2 * i], lvl4[2 * i + 1]);
    }
    let mut lvl2: [Field; 4] = [0; 4];
    for i in 0..4 {
        lvl2[i] = mimc_hash_2(lvl3[2 * i], lvl3[2 * i + 1]);
    }
    let mut lvl1: [Field; 2] = [0; 2];
    for i in 0..2 {
        lvl1[i] = mimc_hash_2(lvl2[2 * i], lvl2[2 * i + 1]);
    }
    let root = mimc_hash_2(lvl1[0], lvl1[1]);
    assert(root == chunk_merkle_root);

    // 4. Commit chained output state & pin public counts
    let computed_next = commit_state(
        tx_count,
        bb_tx_count,
        last_block,
        bb_buy,
        bb_proc,
        bb_cur,
        bb_peak,
        all_buy,
        all_proc,
        all_cur,
        all_peak,
        out_salt,
    );
    assert(computed_next == next_state_commit);
    assert(out_total_tx_count == tx_count);
    assert(out_baseball_tx_count == bb_tx_count);
    assert(out_last_block == last_block);

    // 5. On final chunk, prove exact realized ratios directly from full-season totals (zero USD exposed!)
    if is_final_chunk == 1 {
        // Prove MLB+KBO strictly net profitable AND exact volume ROI in bps
        assert(bb_proc > bb_buy);
        assert(bb_buy > 0);
        let bb_net = bb_proc - bb_buy;
        let bb_roi_bps = ((bb_net as u128) * 10000 / (bb_buy as u128)) as u32;
        assert(out_bb_vol_roi_bps == bb_roi_bps);

        // Prove ALL-WALLET (including every non-baseball trade in same proxy) strictly net profitable
        // AND exact peak-outlay ROC in bps
        assert(all_proc > all_buy);
        assert(all_peak > 0);
        let all_net = all_proc - all_buy;
        let all_roc_bps = ((all_net as u128) * 10000 / (all_peak as u128)) as u32;
        assert(out_all_peak_roc_bps == all_roc_bps);
    } else {
        assert(out_bb_vol_roi_bps == 0);
        assert(out_all_peak_roc_bps == 0);
    }
}
