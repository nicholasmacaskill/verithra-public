use keccak256::keccak256;
use sha256::sha256_var;
use std::ecdsa_secp256k1::verify_signature;

// [EXPERIMENTAL DRAFT SPECIFICATION — NOT YET IN CI RECEIPTS OR PAPER 3 CLAIMS]
// Verithra Phase 3B-v2.2: Domain-Blind Reclaim Protocol Decentralized zkTLS Circuit Draft
// Proving System: Noir 1.0 GA + Barretenberg 6.0 UltraHonk (-t evm, full ZK)
//
// Hardened v2.2 binding invariants:
//   1. Derives Attestor Ethereum address IN-CIRCUIT from `(attestor_pubkey_x || attestor_pubkey_y)`.
//   2. Verifies Reclaim's EIP-191 Ethereum Signed Message digest over `eip191_message` via secp256k1 ECDSA.
//   3. Explicitly binds ALL attested fields INTO `eip191_message` (closing under-constrained witness gaps):
//        - `claim_identifier_hash == sha256(eip191_message[claim_id_off .. +66])`
//        - `server_hostname` bytes appear verbatim inside `eip191_message[host_off .. +host_len]`
//        - ASCII decimal `attestation_timestamp` appears verbatim inside `eip191_message[ts_off .. +10]`
//        - `attested_payload_hash` (committing to metrics + redacted_transcript_hash) appears as 64-byte
//          ASCII hex inside `eip191_message[payload_hex_off .. +64]`
//   4. Proves `sha256(server_hostname)` is a member of the public 16-venue SHA-256 Merkle Allowlist
//      while keeping `server_hostname` private.

global MAX_HOST_LEN: u32 = 64;
global ALLOWLIST_DEPTH: u32 = 4;
global MAX_SIGN_DATA_LEN: u32 = 384;

fn verify_sha256_merkle(
    leaf: [u8; 32],
    siblings: [[u8; 32]; ALLOWLIST_DEPTH],
    index_bits: [bool; ALLOWLIST_DEPTH],
    expected_root: [u8; 32],
) {
    let mut cur = leaf;
    for d in 0..ALLOWLIST_DEPTH {
        let mut pair: [u8; 64] = [0; 64];
        if index_bits[d] {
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
        cur = sha256_var(pair, 64);
    }
    assert(cur == expected_root);
}

fn nibble_to_lower_hex(n: u8) -> u8 {
    if n < 10 {
        0x30 + n
    } else {
        0x61 + (n - 10)
    }
}

fn main(
    // =========================================================================
    // PUBLIC INPUTS
    // =========================================================================
    registered_attestor_address: pub [u8; 20],
    venue_allowlist_root: pub [u8; 32],
    epoch_ts_min: pub u64,
    epoch_ts_max: pub u64,
    proven_trade_count: pub u32,
    proven_net_milli_r: pub u32,
    proven_pf_bps: pub u32,
    proven_max_dd_mr: pub u32,
    claim_identifier_hash: pub [u8; 32],
    transcript_commitment: pub [u8; 32],

    // =========================================================================
    // PRIVATE WITNESSES (Strictly veiled - NEVER published)
    // =========================================================================
    attestor_pubkey_x: [u8; 32],
    attestor_pubkey_y: [u8; 32],
    attestor_signature: [u8; 64],
    eip191_message: [u8; MAX_SIGN_DATA_LEN],
    eip191_message_len: u32,
    claim_id_offset_in_msg: u32,
    host_offset_in_msg: u32,
    ts_offset_in_msg: u32,
    payload_hex_offset_in_msg: u32,

    server_hostname: [u8; MAX_HOST_LEN],
    server_hostname_len: u32,
    venue_siblings: [[u8; 32]; ALLOWLIST_DEPTH],
    venue_index_bits: [bool; ALLOWLIST_DEPTH],

    attestation_timestamp: u64,
    redacted_transcript_hash: [u8; 32],
    account_blind_commit: [u8; 32],
    blinding_salt: [u8; 32],
) {
    // 1. Bind Attestor secp256k1 pubkey -> registered Ethereum Attestor address IN-CIRCUIT
    let mut pub_uncompressed: [u8; 64] = [0; 64];
    for i in 0..32 {
        pub_uncompressed[i] = attestor_pubkey_x[i];
        pub_uncompressed[32 + i] = attestor_pubkey_y[i];
    }
    let pub_keccak = keccak256(pub_uncompressed, 64);
    for i in 0..20 {
        assert(pub_keccak[12 + i] == registered_attestor_address[i]);
    }

    // 2. Verify EIP-191 Ethereum Signed Message prefix ("\x19Ethereum Signed Message:\n")
    assert(eip191_message_len > 28);
    assert(eip191_message_len <= MAX_SIGN_DATA_LEN);
    let prefix: [u8; 26] = [
        0x19, 0x45, 0x74, 0x68, 0x65, 0x72, 0x65, 0x75,
        0x6d, 0x20, 0x53, 0x69, 0x67, 0x6e, 0x65, 0x64,
        0x20, 0x4d, 0x65, 0x73, 0x73, 0x61, 0x67, 0x65,
        0x3a, 0x0a,
    ];
    for i in 0..26 {
        assert(eip191_message[i] == prefix[i]);
    }

    // 3. Verify decentralized Reclaim Attestor secp256k1 ECDSA signature over Keccak-256(eip191_message)
    let eth_digest = keccak256(eip191_message, eip191_message_len);
    let sig_ok = verify_signature(
        attestor_pubkey_x,
        attestor_pubkey_y,
        attestor_signature,
        eth_digest,
    );
    assert(sig_ok);

    // 4. Bind claim_identifier ASCII hex (66 bytes "0x...") inside signed eip191_message
    assert(claim_id_offset_in_msg >= 28);
    assert(claim_id_offset_in_msg + 66 <= eip191_message_len);
    let mut claim_id_ascii: [u8; 66] = [0; 66];
    for i in 0..66 {
        claim_id_ascii[i] = eip191_message[claim_id_offset_in_msg + i];
    }
    assert(sha256_var(claim_id_ascii, 66) == claim_identifier_hash);

    // 5. Bind server_hostname verbatim inside signed eip191_message AND 16-venue Merkle allowlist
    assert(server_hostname_len > 0);
    assert(server_hostname_len <= MAX_HOST_LEN);
    assert(host_offset_in_msg >= 28);
    assert(host_offset_in_msg + server_hostname_len <= eip191_message_len);
    for i in 0..MAX_HOST_LEN {
        if i < server_hostname_len {
            assert(eip191_message[host_offset_in_msg + i] == server_hostname[i]);
        }
    }
    let hostname_hash = sha256_var(server_hostname, server_hostname_len);
    verify_sha256_merkle(
        hostname_hash,
        venue_siblings,
        venue_index_bits,
        venue_allowlist_root,
    );

    // 6. Bind 10-digit Unix timestamp verbatim inside signed eip191_message + epoch range bounds
    assert(attestation_timestamp >= 1_000_000_000);
    assert(attestation_timestamp <= 9_999_999_999);
    assert(attestation_timestamp >= epoch_ts_min);
    assert(attestation_timestamp <= epoch_ts_max);
    assert(ts_offset_in_msg >= 28);
    assert(ts_offset_in_msg + 10 <= eip191_message_len);
    let mut rem: u64 = attestation_timestamp;
    for rev in 0..10 {
        let digit: u8 = (rem % 10) as u8;
        rem /= 10;
        let idx = ts_offset_in_msg + (9 - rev);
        assert(eip191_message[idx] == 0x30 + digit);
    }

    // 7. Bind attested metrics + redacted_transcript_hash digest verbatim inside signed eip191_message
    assert(proven_trade_count > 0);
    assert(proven_net_milli_r > 0);
    assert(proven_pf_bps >= 15000);
    assert(proven_max_dd_mr <= 35000);

    let mut payload_pre: [u8; 48] = [0; 48];
    for i in 0..32 {
        payload_pre[i] = redacted_transcript_hash[i];
    }
    let tc_b: [u8; 4] = (proven_trade_count as Field).to_be_bytes();
    let nr_b: [u8; 4] = (proven_net_milli_r as Field).to_be_bytes();
    let pf_b: [u8; 4] = (proven_pf_bps as Field).to_be_bytes();
    let dd_b: [u8; 4] = (proven_max_dd_mr as Field).to_be_bytes();
    for i in 0..4 {
        payload_pre[32 + i] = tc_b[i];
        payload_pre[36 + i] = nr_b[i];
        payload_pre[40 + i] = pf_b[i];
        payload_pre[44 + i] = dd_b[i];
    }
    let payload_hash = sha256_var(payload_pre, 48);
    assert(payload_hex_offset_in_msg >= 28);
    assert(payload_hex_offset_in_msg + 64 <= eip191_message_len);
    for i in 0..32 {
        let hi_nib: u8 = payload_hash[i] / 16;
        let lo_nib: u8 = payload_hash[i] % 16;
        assert(eip191_message[payload_hex_offset_in_msg + 2 * i] == nibble_to_lower_hex(hi_nib));
        assert(eip191_message[payload_hex_offset_in_msg + 2 * i + 1] == nibble_to_lower_hex(lo_nib));
    }

    // 8. Blinded transcript commitment
    let mut commit_pre: [u8; 96] = [0; 96];
    for i in 0..32 {
        commit_pre[i] = redacted_transcript_hash[i];
        commit_pre[32 + i] = account_blind_commit[i];
        commit_pre[64 + i] = blinding_salt[i];
    }
    assert(sha256_var(commit_pre, 96) == transcript_commitment);
}
