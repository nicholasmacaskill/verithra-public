use keccak256::keccak256;

// Verithra Phase 3A: Polygon Mainnet On-Chain Receipt-MPT & Veiled-Wallet State-MPT Proof
// Proving System: Noir 1.0 + Barretenberg UltraHonk (Transparent / Universal - Zero Local Toxic Waste)
//
// Proves without exposing the live Polygon wallet address, transaction hashes, or exact fill blocks:
//   1. Single Veiled Wallet Pre-Registration Commitment: keccak256(veiled_wallet || salt) == wallet_commitment
//   2. Finalized Head Account-State MPT Proof (eth_getProof, 9 real Keccak-256 MPT hops up to Polygon stateRoot)
//      confirming the veiled address is a deployed smart contract (codeHash != EMPTY_CODE_HASH)
//      and binding keccak256(veiled_wallet) key-suffix nibbles directly to the leaf.
//   3. Four Multi-Month Finalized Polygon Receipt MPT Proofs (March, April, May, June 2026):
//      - Each block header proves private membership in a 64-block public Polygon Anonymity-Set Merkle Root
//        (4 fill blocks blended with 60 real neighboring blocks; GitHub Actions verifies all 64 live on Polygon RPC)
//      - Strict chronological monotonicity across the season (block[0] < block[1] < block[2] < block[3])
//      - Full 3-level Keccak-256 Receipt MPT chain (receiptsRoot -> branch0 -> branch1 -> full RLP receipt leaf)
//      - Verified EIP-1559 succeeded receipt containing an official Polymarket CTF / Exchange log
//        (0x94 || exchange_addr) with an indexed topic (0xa0 || 12x0x00 || veiled_wallet) inside the same log.

global STATE_DEPTH: u32 = 9;
global MAX_BRANCH_LEN: u32 = 560;
global MAX_LEAF_LEN: u32 = 2880;
global NUM_RECEIPTS: u32 = 4;
global ANON_DEPTH: u32 = 6; // 2^6 = 64 public Polygon blocks

fn assert_embedded_hash(parent: [u8; MAX_BRANCH_LEN], parent_len: u32, offset: u32, child_hash: [u8; 32]) {
    assert(offset + 33 <= parent_len);
    assert(parent[offset] == 0xa0); // RLP 32-byte string tag
    for j in 0..32 {
        assert(parent[offset + 1 + j] == child_hash[j]);
    }
}

fn compute_block_leaf(
    block_hash: [u8; 32],
    receipts_root: [u8; 32],
    state_root: [u8; 32],
    block_number: u64,
) -> [u8; 32] {
    let mut preimage: [u8; 104] = [0; 104];
    for i in 0..32 {
        preimage[i] = block_hash[i];
        preimage[32 + i] = receipts_root[i];
        preimage[64 + i] = state_root[i];
    }
    let bn_bytes: [u8; 8] = (block_number as Field).to_be_bytes();
    for i in 0..8 {
        preimage[96 + i] = bn_bytes[i];
    }
    keccak256(preimage, 104)
}

fn verify_header_merkle(
    leaf: [u8; 32],
    siblings: [[u8; 32]; ANON_DEPTH],
    index_bits: [u1; ANON_DEPTH],
    expected_root: [u8; 32],
) {
    let mut cur = leaf;
    for d in 0..ANON_DEPTH {
        let mut pair: [u8; 64] = [0; 64];
        if index_bits[d] == 1 {
            for j in 0..32 {
                pair[j] = siblings[d][j];
                pair[32 + j] = cur[j];
            }
        } else {
            for j in 0..32 {
                pair[j] = cur[j];
                pair[32 + j] = siblings[d][j];
            }
        }
        cur = keccak256(pair, 64);
    }
    assert(cur == expected_root);
}

fn main(
    // =========================================================================
    // PUBLIC INPUTS (Independently verified live on Polygon RPCs in GitHub CI)
    // =========================================================================
    header_merkle_root: pub [u8; 32],
    finalized_state_root: pub [u8; 32],
    finalized_block_number: pub u64,
    wallet_commitment: pub [u8; 32],
    exchange_1: pub [u8; 20],
    exchange_2: pub [u8; 20],

    // =========================================================================
    // PRIVATE WITNESSES (Strictly veiled - NEVER published)
    // =========================================================================
    veiled_wallet: [u8; 20],
    wallet_salt: [u8; 32],

    // Part 1: Finalized Polygon Head Account-State MPT Proof (depth 9)
    state_nodes: [[u8; MAX_BRANCH_LEN]; STATE_DEPTH],
    state_node_lens: [u32; STATE_DEPTH],
    state_child_offsets: [u32; STATE_DEPTH - 1],
    state_key_tail_offset: u32,
    state_code_hash_offset: u32,

    // Part 2: Four Multi-Month Polygon Mainnet Polymarket Receipt MPT Proofs
    rec_block_numbers: [u64; NUM_RECEIPTS],
    rec_block_hashes: [[u8; 32]; NUM_RECEIPTS],
    rec_receipts_roots: [[u8; 32]; NUM_RECEIPTS],
    rec_state_roots: [[u8; 32]; NUM_RECEIPTS],
    rec_header_siblings: [[[u8; 32]; ANON_DEPTH]; NUM_RECEIPTS],
    rec_header_index_bits: [[u1; ANON_DEPTH]; NUM_RECEIPTS],

    rec_n0: [[u8; MAX_BRANCH_LEN]; NUM_RECEIPTS],
    rec_n0_len: [u32; NUM_RECEIPTS],
    rec_n0_child_off: [u32; NUM_RECEIPTS],

    rec_n1: [[u8; MAX_BRANCH_LEN]; NUM_RECEIPTS],
    rec_n1_len: [u32; NUM_RECEIPTS],
    rec_n1_child_off: [u32; NUM_RECEIPTS],

    rec_leaf: [[u8; MAX_LEAF_LEN]; NUM_RECEIPTS],
    rec_leaf_len: [u32; NUM_RECEIPTS],
    rec_status_off: [u32; NUM_RECEIPTS],
    rec_addr_off: [u32; NUM_RECEIPTS],
    rec_topic_off: [u32; NUM_RECEIPTS],
    rec_exchange_sel: [u1; NUM_RECEIPTS],
) {
    // 1. Pre-Registration Single-Wallet Commitment
    let mut commit_in: [u8; 52] = [0; 52];
    for i in 0..20 {
        commit_in[i] = veiled_wallet[i];
    }
    for i in 0..32 {
        commit_in[20 + i] = wallet_salt[i];
    }
    assert(keccak256(commit_in, 52) == wallet_commitment);

    // 2. Finalized Head Account-State MPT Verification (eth_getProof -> stateRoot)
    let account_key = keccak256(veiled_wallet, 20);
    let mut prev_hash = keccak256(state_nodes[0], state_node_lens[0]);
    assert(prev_hash == finalized_state_root);

    for d in 1..STATE_DEPTH {
        let cur_hash = keccak256(state_nodes[d], state_node_lens[d]);
        assert_embedded_hash(
            state_nodes[d - 1],
            state_node_lens[d - 1],
            state_child_offsets[d - 1],
            cur_hash,
        );
        prev_hash = cur_hash;
    }

    // Bind leaf hex-prefix key tail to trailing 24 bytes of keccak256(veiled_wallet)
    let state_leaf = state_nodes[STATE_DEPTH - 1];
    let state_leaf_len = state_node_lens[STATE_DEPTH - 1];
    assert(state_key_tail_offset + 24 <= state_leaf_len);
    for j in 0..24 {
        assert(state_leaf[state_key_tail_offset + j] == account_key[8 + j]);
    }

    // Verify deployed Polymarket proxy contract (codeHash != keccak256(""))
    let empty_code_hash: [u8; 32] = [
        0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c,
        0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
        0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b,
        0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
    ];
    assert(state_code_hash_offset + 33 <= state_leaf_len);
    assert(state_leaf[state_code_hash_offset] == 0xa0);
    let mut diff_bytes: u32 = 0;
    for j in 0..32 {
        if state_leaf[state_code_hash_offset + 1 + j] != empty_code_hash[j] {
            diff_bytes += 1;
        }
    }
    assert(diff_bytes > 0);

    // 3. Four Multi-Month Polygon Receipt MPT Proofs (March -> April -> May -> June 2026)
    for i in 0..NUM_RECEIPTS {
        // Strict chronological sequence before finalized head
        assert(rec_block_numbers[i] < finalized_block_number);
        if i > 0 {
            assert(rec_block_numbers[i] > rec_block_numbers[i - 1]);
        }

        // Anonymous inclusion inside 64-block public Polygon Checkpoint Merkle Tree
        let blk_leaf = compute_block_leaf(
            rec_block_hashes[i],
            rec_receipts_roots[i],
            rec_state_roots[i],
            rec_block_numbers[i],
        );
        verify_header_merkle(
            blk_leaf,
            rec_header_siblings[i],
            rec_header_index_bits[i],
            header_merkle_root,
        );

        // Full 3-level Keccak-256 Receipt MPT verification (receiptsRoot -> n0 -> n1 -> leaf)
        let n0 = rec_n0[i];
        let n1 = rec_n1[i];
        let leaf = rec_leaf[i];
        let l_len = rec_leaf_len[i];

        let h0 = keccak256(n0, rec_n0_len[i]);
        assert(h0 == rec_receipts_roots[i]);

        let h1 = keccak256(n1, rec_n1_len[i]);
        assert_embedded_hash(n0, rec_n0_len[i], rec_n0_child_off[i], h1);

        let h_leaf = keccak256(leaf, l_len);
        assert_embedded_hash(n1, rec_n1_len[i], rec_n1_child_off[i], h_leaf);

        // Verify EIP-1559 succeeded receipt (0x02 type prefix + RLP list + 0x01 status)
        let s_off = rec_status_off[i];
        assert(s_off + 5 <= l_len);
        assert(leaf[s_off] == 0x02);
        // RLP list prefix for >55-byte receipt payload is 0xf9 (2-byte length) or 0xf8 (1-byte length)
        let list_tag = leaf[s_off + 1];
        assert((list_tag == 0xf9) | (list_tag == 0xf8));
        let status_byte = if list_tag == 0xf9 {
            leaf[s_off + 4]
        } else {
            leaf[s_off + 3]
        };
        assert(status_byte == 0x01);

        // Verify Polymarket Exchange / CTF contract emitter (RLP 0x94 || 20-byte contract)
        let a_off = rec_addr_off[i];
        assert(a_off > s_off + 4);
        assert(a_off + 21 <= l_len);
        assert(leaf[a_off] == 0x94);
        let expected_ex = if rec_exchange_sel[i] == 0 { exchange_1 } else { exchange_2 };
        for j in 0..20 {
            assert(leaf[a_off + 1 + j] == expected_ex[j]);
        }

        // Verify same veiled wallet appears as indexed 32-byte log topic (0xa0 || 12x0x00 || wallet)
        // strictly inside the same log's topic header (within 140 bytes after contract address)
        let t_off = rec_topic_off[i];
        assert(t_off > a_off + 21);
        assert(t_off <= a_off + 161);
        assert(t_off + 33 <= l_len);
        assert(leaf[t_off] == 0xa0);
        for j in 0..12 {
            assert(leaf[t_off + 1 + j] == 0);
        }
        for j in 0..20 {
            assert(leaf[t_off + 13 + j] == veiled_wallet[j]);
        }
    }
}
