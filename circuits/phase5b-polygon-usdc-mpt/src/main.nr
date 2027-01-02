use keccak256::keccak256;

// Verithra Phase 5B: Polygon Mainnet USDC.e Account + Storage-MPT Finalized Balance Proof
// Proving System: Noir 1.0 GA + Barretenberg 6.0 UltraHonk (-t evm, full ZK)
//
// Proves cryptographically against a live finalized Polygon Mainnet `stateRoot` (with ZERO
// wallet address leakage and FULL in-circuit RLP nibble-index parsing - zero untrusted offsets):
//   1. Veiled Wallet Pre-Registration Binding:
//        keccak256(veiled_wallet || wallet_salt) == wallet_commitment
//      (binds identically to Phase 3A Receipt-MPT & Phase 5A Exhaustive 1,138-Tx IVC)
//   2. Veiled Proxy Account State-MPT (9 Keccak-256 hops):
//      Proves `veiled_wallet` is a deployed smart contract (`codeHash != EMPTY_CODE_HASH`)
//      directly under `finalized_state_root` via full RLP branch-nibble indexing + HP leaf matching.
//   3. USDC.e Contract Account State-MPT (9 Keccak-256 hops):
//      Proves `usdc_contract` (`0x2791Bca1f2de4661ED88A30C99A7a9449Aa84174`) directly under the
//      exact same `finalized_state_root` and extracts its canonical RLP `storageRoot`.
//   4. USDC.e `balanceOf[veiled_wallet]` Storage-MPT (up to 10 Keccak-256 hops):
//      Computes `slot = keccak256(abi.encode(veiled_wallet, 0))` and `storage_key = keccak256(slot)`
//      INSIDE the circuit, walks every RLP branch node indexed by exact nibbles of `storage_key`,
//      and proves either:
//        - Exact zero-balance MPT exclusion (terminal branch nibble slot == 0x80) when balance == 0
//        - Exact non-zero RLP storage leaf value == `proven_usdc_balance_micro` when balance > 0.

global MAX_NODE_LEN: u32 = 560;
global ACCT_DEPTH: u32 = 9;
global MAX_STOR_DEPTH: u32 = 10;

fn get_nibble(hash: [u8; 32], idx: u32) -> u8 {
    let b = hash[idx / 2];
    if (idx % 2) == 0 {
        (b >> 4) & 0x0f
    } else {
        b & 0x0f
    }
}

fn rlp_item_len(node: [u8; MAX_NODE_LEN], pos: u32) -> u32 {
    let b = node[pos];
    if b < 0x80 {
        1
    } else if b <= 0xb7 {
        1 + (b as u32 - 0x80)
    } else if b <= 0xbf {
        let ll = b as u32 - 0xb7;
        assert((ll == 1) | (ll == 2));
        let payload = if ll == 1 {
            node[pos + 1] as u32
        } else {
            (node[pos + 1] as u32) * 256 + (node[pos + 2] as u32)
        };
        1 + ll + payload
    } else if b <= 0xf7 {
        1 + (b as u32 - 0xc0)
    } else {
        let ll = b as u32 - 0xf7;
        assert((ll == 1) | (ll == 2));
        let payload = if ll == 1 {
            node[pos + 1] as u32
        } else {
            (node[pos + 1] as u32) * 256 + (node[pos + 2] as u32)
        };
        1 + ll + payload
    }
}

fn rlp_list_payload_start(node: [u8; MAX_NODE_LEN]) -> u32 {
    let b = node[0];
    assert(b >= 0xc0);
    if b >= 0xf8 {
        let ll = b as u32 - 0xf7;
        assert((ll == 1) | (ll == 2));
        1 + ll
    } else {
        1
    }
}

fn rlp_branch_slot_offset(node: [u8; MAX_NODE_LEN], node_len: u32, target_nibble: u8) -> u32 {
    assert(target_nibble < 16);
    let mut pos = rlp_list_payload_start(node);
    let mut found_pos: u32 = 0;
    for k in 0..16 {
        if (k as u8) == target_nibble {
            found_pos = pos;
        }
        pos += rlp_item_len(node, pos);
    }
    assert(found_pos < node_len);
    assert(pos < node_len);
    found_pos
}

fn verify_branch_child(
    node: [u8; MAX_NODE_LEN],
    node_len: u32,
    target_nibble: u8,
    child_hash: [u8; 32],
) {
    let slot_pos = rlp_branch_slot_offset(node, node_len, target_nibble);
    assert(slot_pos + 33 <= node_len);
    assert(node[slot_pos] == 0xa0); // RLP 32-byte string prefix
    for j in 0..32 {
        assert(node[slot_pos + 1 + j] == child_hash[j]);
    }
}

fn verify_branch_empty_slot(node: [u8; MAX_NODE_LEN], node_len: u32, target_nibble: u8) {
    let slot_pos = rlp_branch_slot_offset(node, node_len, target_nibble);
    assert(slot_pos < node_len);
    assert(node[slot_pos] == 0x80); // Canonical empty RLP string = 0x0 storage slot
}

fn verify_leaf_hp_path(
    leaf: [u8; MAX_NODE_LEN],
    leaf_len: u32,
    key_hash: [u8; 32],
    start_nibble: u32,
) -> u32 {
    // Outer 2-item RLP list: [hp_encoded_key_suffix, rlp_value_bytes]
    let mut pos = rlp_list_payload_start(leaf);
    let hp_tag = leaf[pos];
    assert((hp_tag >= 0x81) & (hp_tag <= 0xb7));
    let hp_len = hp_tag as u32 - 0x80;
    let hp_start = pos + 1;
    assert(hp_start + hp_len < leaf_len);

    let first_byte = leaf[hp_start];
    let flag = (first_byte >> 4) & 0x0f;
    assert((flag == 2) | (flag == 3)); // Strictly a LEAF node (flag 2=even, 3=odd)
    let is_odd = flag == 3;

    let remaining_nibbles = 64 - start_nibble;
    let expected_hp_len = if is_odd {
        (remaining_nibbles + 1) / 2
    } else {
        1 + (remaining_nibbles / 2)
    };
    assert(hp_len == expected_hp_len);

    let mut nib_cursor = start_nibble;
    if is_odd {
        let low_nib = first_byte & 0x0f;
        assert(low_nib == get_nibble(key_hash, nib_cursor));
        nib_cursor += 1;
    } else {
        assert((first_byte & 0x0f) == 0);
    }

    for byte_idx in 1..33 {
        if byte_idx < hp_len {
            let b = leaf[hp_start + byte_idx];
            assert(((b >> 4) & 0x0f) == get_nibble(key_hash, nib_cursor));
            assert((b & 0x0f) == get_nibble(key_hash, nib_cursor + 1));
            nib_cursor += 2;
        }
    }
    assert(nib_cursor == 64);

    // Return offset of item 1 (RLP value byte string)
    hp_start + hp_len
}

fn verify_account_mpt_9(
    state_root: [u8; 32],
    address: [u8; 20],
    nodes: [[u8; MAX_NODE_LEN]; ACCT_DEPTH],
    lens: [u32; ACCT_DEPTH],
) -> ([u8; 32], [u8; 32]) {
    let key_hash = keccak256(address, 20);
    assert(keccak256(nodes[0], lens[0]) == state_root);

    // Hops 0..7: 8 consecutive RLP branch nodes indexed by nibbles 0..7 of keccak256(address)
    for d in 0..(ACCT_DEPTH - 1) {
        let child_hash = keccak256(nodes[d + 1], lens[d + 1]);
        let nib = get_nibble(key_hash, d);
        verify_branch_child(nodes[d], lens[d], nib, child_hash);
    }

    // Node 8: RLP account leaf matching nibbles 8..63
    let leaf = nodes[ACCT_DEPTH - 1];
    let leaf_len = lens[ACCT_DEPTH - 1];
    let val_pos = verify_leaf_hp_path(leaf, leaf_len, key_hash, ACCT_DEPTH - 1);

    // Unwrap outer RLP byte string wrapping the account RLP list [nonce, balance, storageRoot, codeHash]
    let val_tag = leaf[val_pos];
    let inner_list_pos = if val_tag == 0xb8 {
        val_pos + 2
    } else {
        assert((val_tag >= 0x80) & (val_tag <= 0xb7));
        val_pos + 1
    };
    let inner_tag = leaf[inner_list_pos];
    let mut fld_pos = if inner_tag >= 0xf8 {
        inner_list_pos + 2
    } else {
        assert(inner_tag >= 0xc0);
        inner_list_pos + 1
    };

    // Skip item 0 (nonce) and item 1 (ETH/POL balance)
    fld_pos += rlp_item_len(leaf, fld_pos);
    fld_pos += rlp_item_len(leaf, fld_pos);

    // Item 2: storageRoot (0xa0 || 32 bytes)
    assert(fld_pos + 33 <= leaf_len);
    assert(leaf[fld_pos] == 0xa0);
    let mut storage_root: [u8; 32] = [0; 32];
    for j in 0..32 {
        storage_root[j] = leaf[fld_pos + 1 + j];
    }
    fld_pos += 33;

    // Item 3: codeHash (0xa0 || 32 bytes)
    assert(fld_pos + 33 <= leaf_len);
    assert(leaf[fld_pos] == 0xa0);
    let mut code_hash: [u8; 32] = [0; 32];
    for j in 0..32 {
        code_hash[j] = leaf[fld_pos + 1 + j];
    }

    (storage_root, code_hash)
}

fn decode_rlp_storage_u64(leaf: [u8; MAX_NODE_LEN], val_pos: u32) -> u64 {
    // Ethereum storage leaf value is RLP(RLP(uint256_be))
    let outer = leaf[val_pos];
    let inner_pos = if outer < 0x80 {
        // Single-byte value < 0x80 directly encoded without double-wrap
        val_pos
    } else {
        assert(outer <= 0xb7);
        val_pos + 1
    };
    let inner = leaf[inner_pos];
    if inner < 0x80 {
        inner as u64
    } else {
        assert((inner >= 0x81) & (inner <= 0x88)); // 1..8 bytes fits u64
        let n = inner as u32 - 0x80;
        let mut acc: u64 = 0;
        for i in 0..8 {
            if i < n {
                acc = acc * 256 + (leaf[inner_pos + 1 + i] as u64);
            }
        }
        acc
    }
}

fn main(
    // =========================================================================
    // PUBLIC INPUTS (Independently verified live on Polygon Mainnet RPC in CI)
    // =========================================================================
    finalized_block_number: pub u64,
    finalized_state_root: pub [u8; 32],
    usdc_contract_address: pub [u8; 20],
    wallet_commitment: pub [u8; 32],
    proven_usdc_balance_micro: pub u64,

    // =========================================================================
    // PRIVATE WITNESSES (Strictly veiled - NEVER published)
    // =========================================================================
    veiled_wallet: [u8; 20],
    wallet_salt: [u8; 32],

    // 1. USDC.e Contract Account State-MPT (9 nodes)
    usdc_acct_nodes: [[u8; MAX_NODE_LEN]; ACCT_DEPTH],
    usdc_acct_lens: [u32; ACCT_DEPTH],

    // 2. Veiled Proxy Account State-MPT (9 nodes)
    proxy_acct_nodes: [[u8; MAX_NODE_LEN]; ACCT_DEPTH],
    proxy_acct_lens: [u32; ACCT_DEPTH],

    // 3. USDC.e Storage-MPT for slot = keccak256(abi.encode(veiled_wallet, 0))
    stor_depth: u32,
    stor_is_exclusion: bool,
    stor_nodes: [[u8; MAX_NODE_LEN]; MAX_STOR_DEPTH],
    stor_lens: [u32; MAX_STOR_DEPTH],
) {
    assert(finalized_block_number > 0);

    // 1. Bind exact same veiled wallet commitment as Phase 3A & Phase 5A
    let mut commit_in: [u8; 52] = [0; 52];
    for i in 0..20 {
        commit_in[i] = veiled_wallet[i];
    }
    for i in 0..32 {
        commit_in[20 + i] = wallet_salt[i];
    }
    assert(keccak256(commit_in, 52) == wallet_commitment);

    // 2. Verify Veiled Proxy Account State-MPT (deployed smart contract)
    let (_proxy_storage_root, proxy_code_hash) = verify_account_mpt_9(
        finalized_state_root,
        veiled_wallet,
        proxy_acct_nodes,
        proxy_acct_lens,
    );
    let empty_code_hash: [u8; 32] = [
        0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c,
        0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
        0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b,
        0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
    ];
    let mut code_differs = false;
    for i in 0..32 {
        if proxy_code_hash[i] != empty_code_hash[i] {
            code_differs = true;
        }
    }
    assert(code_differs);

    // 3. Verify USDC.e Contract Account State-MPT & extract canonical storageRoot
    let (usdc_storage_root, _usdc_code_hash) = verify_account_mpt_9(
        finalized_state_root,
        usdc_contract_address,
        usdc_acct_nodes,
        usdc_acct_lens,
    );

    // 4. Derive balanceOf[veiled_wallet] storage slot = keccak256(abi.encode(veiled_wallet, 0)) IN-CIRCUIT
    let mut slot_preimage: [u8; 64] = [0; 64];
    for i in 0..20 {
        slot_preimage[12 + i] = veiled_wallet[i];
    }
    // mapping slot index = 0 (bytes 32..64 stay 0x00)
    let balance_slot = keccak256(slot_preimage, 64);
    let storage_key = keccak256(balance_slot, 32);

    // 5. Verify USDC.e Storage-MPT from `usdc_storage_root` down to depth `stor_depth`
    assert((stor_depth >= 1) & (stor_depth <= MAX_STOR_DEPTH));
    assert(keccak256(stor_nodes[0], stor_lens[0]) == usdc_storage_root);

    for d in 0..(MAX_STOR_DEPTH - 1) {
        if d + 1 < stor_depth {
            let child_hash = keccak256(stor_nodes[d + 1], stor_lens[d + 1]);
            let nib = get_nibble(storage_key, d);
            verify_branch_child(stor_nodes[d], stor_lens[d], nib, child_hash);
        }
    }

    let term_idx = stor_depth - 1;
    let term_node = stor_nodes[term_idx];
    let term_len = stor_lens[term_idx];

    if stor_is_exclusion {
        // Zero balance: terminal branch node has canonical empty slot 0x80 at nibble `term_idx`
        assert(proven_usdc_balance_micro == 0);
        let term_nib = get_nibble(storage_key, term_idx);
        verify_branch_empty_slot(term_node, term_len, term_nib);
    } else {
        // Non-zero balance: terminal leaf node matches full suffix and decodes exact u64 balance
        assert(proven_usdc_balance_micro > 0);
        let val_pos = verify_leaf_hp_path(term_node, term_len, storage_key, term_idx);
        let decoded = decode_rlp_storage_u64(term_node, val_pos);
        assert(decoded == proven_usdc_balance_micro);
    }
}
