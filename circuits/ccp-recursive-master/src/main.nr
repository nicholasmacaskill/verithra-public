mod mimc;

use mimc::mimc_hash_many;

// Verithra ZK-CCP Master Recursive Aggregator v2.2 (Noir 1.0 GA + Barretenberg 6.0 UltraHonk)
//
// Recursively verifies TWO heterogeneous domain UltraHonk proofs INSIDE ONE outer circuit:
//   Inner Proof 1: `verithra_zkdsp_gate` (Apple Silicon Secure Enclave P-256 + Live Drand + In-Circuit zkDSP)
//   Inner Proof 2: `verithra_baseball_ivc` (Exhaustive 1,138-Tx Polygon Mainnet Chained IVC Final Chunk)
//
// Security Hardening (v2.2):
//   - Constrains ALL 26/26 inner public inputs (16 zkDSP + 10 IVC) with ZERO unconstrained witnesses:
//       * Exposes zkDSP Drand randomness (`drand_rand_hi/lo`), hash-chain links (`prev_chain_hi/lo`,
//         `new_chain_hi/lo`), enforces `prev_seq + 1 == zkdsp_seq`, and cryptographically commits
//         all 4 acoustic policy ceilings (`zkdsp_pub_inputs[12..15]`) via 110-round BN254 MiMC-5
//         into public input `zkdsp_policy_hash`.
//       * Exposes IVC `chunk_index`, `prev_state_commit`, and `next_state_commit` (plus asserts
//         `is_final_chunk == 1`), allowing on-chain/verifier anchoring directly to chunk 7's
//         verified state commitment so chunk 8 cannot be forged in isolation.
//   - Computes `ccp_coupled_binding` over all 23 outer public fields using 110-round BN254 MiMC-5
//     (eliminating low-degree cubic sponge steps).

global VK_LEN: u32 = 115;
global PROOF_LEN: u32 = 458;
global PROOF_TYPE_HONK_ZK: u32 = 6;

fn main(
    // =========================================================================
    // PUBLIC INPUTS (24 BN254 Field elements constraining all 26 inner inputs)
    // =========================================================================
    zkdsp_vk_hash: pub Field,
    ivc_vk_hash: pub Field,
    sep_pubkey_sha256_hi: pub Field,
    sep_pubkey_sha256_lo: pub Field,
    drand_round: pub Field,
    drand_rand_hi: pub Field,
    drand_rand_lo: pub Field,
    zkdsp_seq: pub Field,
    zkdsp_prev_chain_hi: pub Field,
    zkdsp_prev_chain_lo: pub Field,
    zkdsp_new_chain_hi: pub Field,
    zkdsp_new_chain_lo: pub Field,
    zkdsp_gate_passed: pub Field,
    zkdsp_policy_hash: pub Field,
    ivc_chunk_index: pub Field,
    ivc_prev_state_commit: pub Field,
    ivc_next_state_commit: pub Field,
    ivc_chunk_merkle_root: pub Field,
    ivc_total_txs: pub Field,
    ivc_baseball_txs: pub Field,
    ivc_last_block: pub Field,
    ivc_bb_vol_roi_bps: pub Field,
    ivc_all_peak_roc_bps: pub Field,
    ccp_coupled_binding: pub Field,

    // =========================================================================
    // PRIVATE RECURSIVE WITNESSES (Two full inner UltraHonk VKs, proofs & inputs)
    // =========================================================================
    zkdsp_vk: [Field; VK_LEN],
    zkdsp_proof: [Field; PROOF_LEN],
    zkdsp_pub_inputs: [Field; 16],

    ivc_vk: [Field; VK_LEN],
    ivc_proof: [Field; PROOF_LEN],
    ivc_pub_inputs: [Field; 10],
) {
    // 1. Recursively verify Inner Proof 1: Apple Silicon SEP P-256 + Live Drand + In-Circuit zkDSP
    std::verify_proof_with_type(
        zkdsp_vk,
        zkdsp_proof,
        zkdsp_pub_inputs,
        zkdsp_vk_hash,
        PROOF_TYPE_HONK_ZK,
    );

    // 2. Recursively verify Inner Proof 2: Exhaustive 1,138-Tx Polygon Mainnet IVC Final Chunk
    std::verify_proof_with_type(
        ivc_vk,
        ivc_proof,
        ivc_pub_inputs,
        ivc_vk_hash,
        PROOF_TYPE_HONK_ZK,
    );

    // 3. Constrain ALL 16/16 Inner zkDSP Public Inputs (zero unconstrained policy or chain fields)
    assert(zkdsp_pub_inputs[0] == sep_pubkey_sha256_hi);
    assert(zkdsp_pub_inputs[1] == sep_pubkey_sha256_lo);
    assert(zkdsp_pub_inputs[2] == drand_round);
    assert(zkdsp_pub_inputs[3] == drand_rand_hi);
    assert(zkdsp_pub_inputs[4] == drand_rand_lo);
    assert(zkdsp_pub_inputs[5] + 1 == zkdsp_seq); // strict monotonic sequence transition
    assert(zkdsp_pub_inputs[6] == zkdsp_seq);
    assert(zkdsp_pub_inputs[7] == zkdsp_prev_chain_hi);
    assert(zkdsp_pub_inputs[8] == zkdsp_prev_chain_lo);
    assert(zkdsp_pub_inputs[9] == zkdsp_new_chain_hi);
    assert(zkdsp_pub_inputs[10] == zkdsp_new_chain_lo);
    assert(zkdsp_pub_inputs[11] == zkdsp_gate_passed);
    assert(zkdsp_gate_passed == 1); // Hardware acoustic capability gate MUST pass

    let computed_policy_hash = mimc_hash_many([
        zkdsp_pub_inputs[12],
        zkdsp_pub_inputs[13],
        zkdsp_pub_inputs[14],
        zkdsp_pub_inputs[15],
    ]);
    assert(computed_policy_hash == zkdsp_policy_hash);

    // 4. Constrain ALL 10/10 Inner Polygon IVC Public Inputs (anchors chunk index & prev_state_commit)
    assert(ivc_pub_inputs[0] == ivc_chunk_index);
    assert(ivc_pub_inputs[1] == 1); // MUST be final exhaustive accounting chunk
    assert(ivc_pub_inputs[2] == ivc_prev_state_commit);
    assert(ivc_pub_inputs[3] == ivc_next_state_commit);
    assert(ivc_pub_inputs[4] == ivc_chunk_merkle_root);
    assert(ivc_pub_inputs[5] == ivc_total_txs);
    assert(ivc_pub_inputs[6] == ivc_baseball_txs);
    assert(ivc_pub_inputs[7] == ivc_last_block);
    assert(ivc_pub_inputs[8] == ivc_bb_vol_roi_bps);
    assert(ivc_pub_inputs[9] == ivc_all_peak_roc_bps);

    // 5. Cryptographic 110-Round MiMC-5 Cross-Domain Commitment Binding All 23 Outer Inputs
    let computed_binding = mimc_hash_many([
        zkdsp_vk_hash,
        ivc_vk_hash,
        sep_pubkey_sha256_hi,
        sep_pubkey_sha256_lo,
        drand_round,
        drand_rand_hi,
        drand_rand_lo,
        zkdsp_seq,
        zkdsp_prev_chain_hi,
        zkdsp_prev_chain_lo,
        zkdsp_new_chain_hi,
        zkdsp_new_chain_lo,
        zkdsp_gate_passed,
        zkdsp_policy_hash,
        ivc_chunk_index,
        ivc_prev_state_commit,
        ivc_next_state_commit,
        ivc_chunk_merkle_root,
        ivc_total_txs,
        ivc_baseball_txs,
        ivc_last_block,
        ivc_bb_vol_roi_bps,
        ivc_all_peak_roc_bps,
    ]);
    assert(computed_binding == ccp_coupled_binding);
}
